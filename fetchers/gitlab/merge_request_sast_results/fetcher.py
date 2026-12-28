#!/usr/bin/env python3
"""
KSI-CMT-VTD: GitLab merge request SAST results.

For every merged merge request in the window, which SAST and secret-detection
jobs ran on the pipeline that preceded the merge, whether they finished before
it, and how many findings they reported.

Why the findings count and not just the job status: GitLab's SAST template jobs
(`semgrep-sast` and the other analyzers) run with `allow_failure: true` and do
not fail on findings, so the job reads `success` while reporting dozens. A
"job passed" check alone is misleading.

Why run this on a cadence: GitLab expires job artifacts (including
`gl-sast-report.json`) after 30 days by default. After that the report is gone
and only the job log remains, so the count is parsed from the analyzer's own
summary line. Running every few days captures it while it still exists.

Single-target per invocation; fanout across projects happens at the runner
layer (see fetcher.yaml: supports_targets: true).
"""

from __future__ import annotations

import json
import logging
import os
import re
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

import requests
from dotenv import load_dotenv

# The shared failure-reporting helper lives in fetchers/_lib/ — the same import
# mechanism as a category `_shared` module, one directory up.
SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))

from fetcher_status import report_failure  # noqa: E402

logger = logging.getLogger("gitlab_merge_request_sast_results")

TIMEOUT = 30
PER_PAGE = 100
# Traces run to megabytes on a verbose analyzer. The summary line we want is at
# the end, but we cap the read rather than stream the whole thing into memory.
MAX_TRACE_BYTES = 5 * 1024 * 1024
MAX_RETRIES = 3

# GitLab names each analyzer's report by its artifact file_type.
REPORT_FILENAMES = {
    "sast": "gl-sast-report.json",
    "secret_detection": "gl-secret-detection-report.json",
}

ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]|\x1b\][^\x07]*\x07")
# Semgrep prints "• Findings: 10 (10 blocking)". The GitLab analyzer prefixes
# the same line with "[INFO] [Semgrep] [...] ▶ ". Both end up here once the
# ANSI codes are stripped.
FINDINGS_RE = re.compile(r"Findings:\s*(\d+)\s*\((\d+)\s+blocking\)", re.IGNORECASE)
RULES_RUN_RE = re.compile(r"Rules run:\s*(\d+)", re.IGNORECASE)


def current_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_env(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        raise RuntimeError(f"Missing required env var: {name}")
    return value


def parse_datetime(s: Optional[str]) -> Optional[datetime]:
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None


def sanitize_for_filename(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_-]", "_", value.replace("/", "_").replace(" ", "_"))


class AuthError(RuntimeError):
    """401/403 on the project itself: a bad token, or one that cannot see it."""

    def __init__(self, message: str, status: int) -> None:
        super().__init__(message)
        self.code = "auth_failed" if status == 401 else "not_authorized"


class GitLab:
    """Thin REST client. Records non-fatal read failures instead of raising."""

    def __init__(self, base_url: str, token: str) -> None:
        self.api = f"{base_url.rstrip('/')}/api/v4"
        self.headers = {"PRIVATE-TOKEN": token}
        self.failures: List[Dict[str, Any]] = []

    def _request(self, path: str, params: Optional[Dict[str, Any]] = None,
                 raw: bool = False) -> requests.Response:
        url = f"{self.api}{path}"
        for attempt in range(MAX_RETRIES):
            response = requests.get(url, headers=self.headers, params=params,
                                    timeout=TIMEOUT, stream=raw)
            if response.status_code != 429:
                return response
            # Respect Retry-After; fall back to a short fixed wait.
            wait = response.headers.get("Retry-After")
            try:
                delay = float(wait) if wait is not None else 2.0
            except (TypeError, ValueError):
                delay = 2.0
            if attempt == MAX_RETRIES - 1:
                return response
            logger.warning("429 from %s; waiting %ss", path, delay)
            time.sleep(min(delay, 60.0))
        return response

    def note_failure(self, what: str, status: Optional[int], detail: str = "") -> None:
        self.failures.append({"call": what, "status_code": status, "message": detail[:200]})
        logger.warning("read failed: %s (%s) %s", what, status, detail[:200])

    def get_json(self, path: str, what: str,
                 params: Optional[Dict[str, Any]] = None,
                 fatal_auth: bool = False,
                 quiet: Tuple[int, ...] = ()) -> Tuple[Optional[Any], Optional[int]]:
        """Returns (parsed, status). parsed is None when the read failed.

        quiet lists the statuses for which not getting the body is ordinary
        rather than a fault — an expired or role-gated job artifact — so they
        do not count as failed reads. The status still comes back, and the
        caller records which one it was in the evidence.
        """
        try:
            response = self._request(path, params=params)
        except requests.RequestException as exc:
            self.note_failure(what, None, str(exc))
            return None, None
        if response.status_code in (401, 403) and fatal_auth:
            raise AuthError(f"{what}: {response.status_code} {response.text[:200]}", response.status_code)
        if response.status_code in quiet:
            return None, response.status_code
        if response.status_code != 200:
            self.note_failure(what, response.status_code, response.text)
            return None, response.status_code
        try:
            return response.json(), 200
        except ValueError as exc:
            self.note_failure(what, 200, f"response is not JSON: {exc}")
            return None, 200

    def get_paged(self, path: str, what: str, params: Optional[Dict[str, Any]] = None,
                  cap: Optional[int] = None,
                  fatal_auth: bool = False) -> Tuple[Optional[List[Any]], Optional[int]]:
        """Walks x-next-page. A failed page fails the whole read: a short list
        would otherwise read as 'that is all there was'."""
        out: List[Any] = []
        page_params = dict(params or {})
        page_params.setdefault("per_page", PER_PAGE)
        page_params["page"] = 1
        while True:
            try:
                response = self._request(path, params=page_params)
            except requests.RequestException as exc:
                self.note_failure(what, None, str(exc))
                return None, None
            if response.status_code in (401, 403) and fatal_auth:
                raise AuthError(f"{what}: {response.status_code} {response.text[:200]}", response.status_code)
            if response.status_code != 200:
                self.note_failure(what, response.status_code, response.text)
                return None, response.status_code
            try:
                page = response.json()
            except ValueError as exc:
                self.note_failure(what, 200, f"response is not JSON: {exc}")
                return None, 200
            if not isinstance(page, list):
                self.note_failure(what, 200, "expected a list")
                return None, 200
            out.extend(page)
            if cap is not None and len(out) >= cap:
                return out[:cap], 200
            nxt = response.headers.get("x-next-page") or response.headers.get("X-Next-Page")
            if not nxt:
                return out, 200
            try:
                page_params["page"] = int(nxt)
            except (TypeError, ValueError):
                return out, 200

    def get_text(self, path: str, what: str) -> Optional[str]:
        try:
            response = self._request(path, raw=True)
        except requests.RequestException as exc:
            self.note_failure(what, None, str(exc))
            return None
        if response.status_code != 200:
            self.note_failure(what, response.status_code, "")
            return None
        chunks: List[bytes] = []
        total = 0
        try:
            for chunk in response.iter_content(chunk_size=65536):
                if not chunk:
                    continue
                chunks.append(chunk)
                total += len(chunk)
                if total >= MAX_TRACE_BYTES:
                    break
        except requests.RequestException as exc:
            self.note_failure(what, None, str(exc))
            return None
        return b"".join(chunks).decode("utf-8", errors="replace")


def parse_findings_from_log(trace: str) -> Tuple[Optional[int], Optional[int], Optional[int]]:
    """(findings, blocking, rules_run) from the analyzer's summary line."""
    clean = ANSI_RE.sub("", trace)
    findings = blocking = rules_run = None
    matches = FINDINGS_RE.findall(clean)
    if matches:
        # A retried or multi-config run prints the line more than once; the last
        # one is the final scan's summary.
        findings, blocking = int(matches[-1][0]), int(matches[-1][1])
    rules = RULES_RUN_RE.findall(clean)
    if rules:
        rules_run = int(rules[-1])
    return findings, blocking, rules_run


def count_report_findings(report: Any) -> Tuple[Optional[int], Optional[Dict[str, int]]]:
    if not isinstance(report, dict):
        return None, None
    vulns = report.get("vulnerabilities")
    if not isinstance(vulns, list):
        return None, None
    by_severity: Dict[str, int] = {}
    for v in vulns:
        sev = (v or {}).get("severity") or "Unknown"
        by_severity[sev] = by_severity.get(sev, 0) + 1
    return len(vulns), by_severity


def job_findings(gl: GitLab, project: str, job: Dict[str, Any]) -> Dict[str, Any]:
    """Artifact first, then the log, then unavailable."""
    job_id = job.get("id")
    findings = blocking = rules_run = None
    by_severity = None
    source = "unavailable"

    detail, _ = gl.get_json(f"/projects/{project}/jobs/{job_id}", f"job {job_id}")
    # Null, not "not_published": without the job detail there is no artifact
    # list to conclude anything from.
    artifact_status = None if detail is None else "not_published"
    # GitLab's cleanup removes expired artifacts from the job's list, so an
    # empty list on a job past its expiry says nothing about what it published.
    expires_at = parse_datetime((detail or {}).get("artifacts_expire_at"))
    if expires_at is not None and expires_at < datetime.now(timezone.utc):
        artifact_status = "expired"
    artifacts = (detail or {}).get("artifacts") or []
    types = {a.get("file_type") for a in artifacts if isinstance(a, dict)}
    report_name = REPORT_FILENAMES.get(
        "sast" if "sast" in types else ("secret_detection" if "secret_detection" in types else "")
    )
    if report_name:
        # Two statuses here mean "the report is out of reach", not "the read
        # broke". 404 is the ordinary expiry case. 403 is the GitLab SAST
        # template, which publishes its report with `artifacts: access:
        # developer`: a Reporter token that can read the project's pipelines,
        # jobs and traces is still refused this one file. Either way the log
        # fallback below is the designed path, so neither fails the run —
        # artifact_status records which it was, and a forbidden report costs
        # findings_by_severity, which only the report carries.
        report, status = gl.get_json(
            f"/projects/{project}/jobs/{job_id}/artifacts/{report_name}",
            f"artifact {report_name} for job {job_id}",
            quiet=(403, 404),
        )
        if status == 200 and report is not None:
            artifact_status = "read"
        elif status == 403:
            artifact_status = "forbidden"
        elif status == 404:
            artifact_status = "expired"
        else:
            artifact_status = "unreadable"
        if report is not None:
            findings, by_severity = count_report_findings(report)
            if findings is not None:
                source = "sast_report"

    if findings is None:
        trace = gl.get_text(f"/projects/{project}/jobs/{job_id}/trace", f"trace for job {job_id}")
        if trace is not None:
            findings, blocking, rules_run = parse_findings_from_log(trace)
            if findings is not None:
                source = "job_log"

    return {
        "id": job_id,
        "name": job.get("name"),
        "stage": job.get("stage"),
        "status": job.get("status"),
        "allow_failure": job.get("allow_failure"),
        "started_at": job.get("started_at"),
        "finished_at": job.get("finished_at"),
        "ref": job.get("ref"),
        "commit_sha": ((job.get("commit") or {}).get("id")),
        "web_url": job.get("web_url"),
        "findings_count": findings,
        "findings_blocking": blocking,
        "findings_by_severity": by_severity,
        "rules_run": rules_run,
        "findings_source": source,
        "artifact_status": artifact_status,
    }


def job_passed(job: Dict[str, Any]) -> Optional[bool]:
    """None means unknown, and unknown must never read as passed or failed.

    A job that does not allow failure gates the pipeline, so `success` already
    means it was clean. A job that allows failure reports `success` whatever it
    found, so its verdict depends on the findings count — and when that count
    could not be read, there is no verdict to give.
    """
    if job.get("status") != "success":
        return False
    if not job.get("allow_failure"):
        return True
    count = job.get("findings_count")
    if count is None:
        return None
    return count == 0


def _all_or_none(values: List[Optional[bool]]) -> Optional[bool]:
    """False if any is False, None if any is unknown, else True. Empty is None."""
    if not values:
        return None
    if any(v is False for v in values):
        return False
    if any(v is None for v in values):
        return None
    return True


def finished_before(jobs: List[Dict[str, Any]], merged_at: Optional[datetime]) -> Optional[bool]:
    if not jobs or merged_at is None:
        return None
    verdicts: List[Optional[bool]] = []
    for job in jobs:
        finished = parse_datetime(job.get("finished_at"))
        verdicts.append(None if finished is None else finished < merged_at)
    return _all_or_none(verdicts)


def collect(gl: GitLab, project: str, days_back: int, max_results: int,
            target_branch: Optional[str], sast_re: "re.Pattern[str]",
            secret_re: "re.Pattern[str]") -> Dict[str, Any]:
    window_start = datetime.now(timezone.utc) - timedelta(days=days_back)

    mrs, _ = gl.get_paged(
        f"/projects/{project}/merge_requests",
        "merge request list",
        params={
            "state": "merged",
            "order_by": "updated_at",
            "sort": "desc",
            "updated_after": window_start.isoformat().replace("+00:00", "Z"),
        },
        fatal_auth=True,
    )
    if mrs is None:
        return {"results": None, "summary": None}

    in_window: List[Tuple[datetime, Dict[str, Any]]] = []
    for mr in mrs:
        merged_at = parse_datetime(mr.get("merged_at"))
        if merged_at is None or merged_at < window_start:
            continue
        if target_branch and mr.get("target_branch") != target_branch:
            continue
        in_window.append((merged_at, mr))
    # GitLab returns these by updated_at. Sort first, so a cut keeps the most
    # recently merged.
    in_window.sort(key=lambda pair: pair[0], reverse=True)
    selected = [mr for _, mr in in_window[:max_results]]
    truncated = len(selected) < len(in_window)
    if truncated:
        logger.warning("max_results kept %d of %d merged merge requests", len(selected), len(in_window))

    results: List[Dict[str, Any]] = []
    for mr in selected:
        iid = mr.get("iid")
        merged_at = parse_datetime(mr.get("merged_at"))

        pipelines, _ = gl.get_paged(
            f"/projects/{project}/merge_requests/{iid}/pipelines",
            f"pipelines for merge request {iid}",
        )

        chosen = None
        pipeline_read_failed = pipelines is None
        if pipelines:
            eligible = [
                (created, p) for p in pipelines
                if (created := parse_datetime(p.get("created_at"))) is not None
                and merged_at is not None and created <= merged_at
            ]
            if eligible:
                chosen = max(eligible, key=lambda pair: pair[0])[1]

        sast_jobs: List[Dict[str, Any]] = []
        secret_jobs: List[Dict[str, Any]] = []
        jobs_read_failed = False
        if chosen:
            jobs, _ = gl.get_paged(
                f"/projects/{project}/pipelines/{chosen.get('id')}/jobs",
                f"jobs for pipeline {chosen.get('id')}",
                params={"include_retried": "false"},
            )
            if jobs is None:
                jobs_read_failed = True
            else:
                for job in jobs:
                    name = job.get("name") or ""
                    if sast_re.search(name):
                        sast_jobs.append(job_findings(gl, project, job))
                    elif secret_re.search(name):
                        secret_jobs.append(job_findings(gl, project, job))

        unreadable = pipeline_read_failed or jobs_read_failed
        scan_present = None if unreadable else bool(sast_jobs)
        passed = None if unreadable else _all_or_none([job_passed(j) for j in sast_jobs])
        counts = [j["findings_count"] for j in sast_jobs]
        if unreadable or not sast_jobs:
            with_findings = None
        elif any(c is None for c in counts):
            with_findings = True if any((c or 0) > 0 for c in counts) else None
        else:
            with_findings = any(c > 0 for c in counts)

        results.append({
            "mr_iid": iid,
            "mr_id": mr.get("id"),
            "title": mr.get("title"),
            "web_url": mr.get("web_url"),
            "author": (mr.get("author") or {}).get("username"),
            "merged_by": (mr.get("merged_by") or {}).get("username") if mr.get("merged_by") else None,
            "merged_at": mr.get("merged_at"),
            "target_branch": mr.get("target_branch"),
            "merge_commit_sha": mr.get("merge_commit_sha"),
            "mr_head_sha": mr.get("sha"),
            "pipeline": None if not chosen else {
                "id": chosen.get("id"),
                "status": chosen.get("status"),
                "source": chosen.get("source"),
                "ref": chosen.get("ref"),
                "sha": chosen.get("sha"),
                "created_at": chosen.get("created_at"),
            },
            "pipeline_read_failed": unreadable,
            "sast_jobs": sast_jobs,
            "secret_jobs": secret_jobs,
            "sast_scan_present": scan_present,
            "sast_finished_before_merge": None if unreadable else finished_before(sast_jobs, merged_at),
            "sast_passed": passed,
            "merged_with_findings": with_findings,
        })

    def count(pred) -> int:
        return sum(1 for r in results if pred(r))

    summary = {
        "merged_mrs_in_window": len(in_window),
        "merged_mrs": len(results),
        "truncated": truncated,
        "with_sast_scan": count(lambda r: r["sast_scan_present"] is True),
        "sast_finished_before_merge": count(lambda r: r["sast_finished_before_merge"] is True),
        "sast_passed": count(lambda r: r["sast_passed"] is True),
        "merged_with_findings": count(lambda r: r["merged_with_findings"] is True),
        "no_pipeline_before_merge": count(
            lambda r: r["pipeline"] is None and not r["pipeline_read_failed"]
        ),
        "pipeline_read_failed": count(lambda r: r["pipeline_read_failed"]),
        "findings_unavailable": count(
            lambda r: any(j["findings_source"] == "unavailable" for j in r["sast_jobs"])
        ),
        "sast_reports_forbidden": count(
            lambda r: any(j["artifact_status"] == "forbidden" for j in r["sast_jobs"])
        ),
        "with_secret_scan": count(lambda r: bool(r["secret_jobs"])),
    }
    return {"results": results, "summary": summary}


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    # Interim v0.x: fetcher loads .env itself. The framework's runner + secret
    # resolver will pass resolved values in and this block goes away.
    load_dotenv()

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    output_dir.mkdir(parents=True, exist_ok=True)

    try:
        gitlab_url = get_env("GITLAB_URL")
        api_token = get_env("GITLAB_API_TOKEN")
        project_id = get_env("GITLAB_PROJECT_ID")
        days_back = int(os.environ.get("GITLAB_MR_DAYS_BACK", "30"))
        max_results = int(os.environ.get("GITLAB_MR_MAX_RESULTS", "200"))
        sast_pattern = os.environ.get("GITLAB_SAST_JOB_PATTERN") or "sast|semgrep"
        secret_pattern = os.environ.get("GITLAB_SECRET_JOB_PATTERN") or "secret"
        sast_re = re.compile(sast_pattern, re.IGNORECASE)
        secret_re = re.compile(secret_pattern, re.IGNORECASE)
    except (RuntimeError, ValueError, re.error) as exc:
        report_failure(str(exc), "bad_config")
        return 1

    target_branch = os.environ.get("GITLAB_MR_TARGET_BRANCH") or None
    encoded = quote(project_id, safe="")
    gl = GitLab(gitlab_url, api_token)

    try:
        collected = collect(gl, encoded, days_back, max_results, target_branch, sast_re, secret_re)
        auth_error: Optional[AuthError] = None
    except AuthError as exc:
        collected = {"results": None, "summary": None}
        auth_error = exc

    partial = bool(gl.failures) or collected["results"] is None
    document = {
        "status": "success" if collected["results"] is not None and not partial else (
            "error" if collected["results"] is None else "partial_failure"
        ),
        "metadata": {
            "project": project_id,
            "url": gitlab_url.rstrip("/"),
            "window_days": days_back,
            "max_results": max_results,
            "target_branch": target_branch,
            "sast_job_pattern": sast_pattern,
            "secret_job_pattern": secret_pattern,
            "datetime": current_timestamp(),
            "partial_failure": partial,
            "api_failures": gl.failures,
        },
        "summary": collected["summary"],
        "results": collected["results"],
    }

    output_path = output_dir / f"gitlab_merge_request_sast_results_{sanitize_for_filename(project_id)}.json"
    with open(output_path, "w") as handle:
        json.dump(document, handle, indent=2, default=str)
    logger.info("Evidence saved to %s", output_path)

    # Last line on stderr wins: the runner reads its tail into metadata.error.
    if auth_error:
        report_failure(str(auth_error), auth_error.code)
        return 1
    if collected["results"] is None:
        # Nothing came back at all, so say which kind of nothing. A transport
        # error — a self-hosted instance that does not answer — is the host
        # being unreachable, not a read that returned something unusable, and
        # an operator triages the two differently. status_code is None only
        # for a requests exception, and the merge request list is the first
        # read, so a failure here is that read's.
        last = gl.failures[-1] if gl.failures else None
        report_failure(
            "could not read the merge request list",
            "target_unreachable" if last and last["status_code"] is None else "partial_failure",
        )
        return 1
    if gl.failures:
        first = gl.failures[0]
        report_failure(
            f"{len(gl.failures)} read(s) failed; first: {first['call']} ({first['status_code']})",
            "partial_failure",
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
