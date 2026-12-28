#!/usr/bin/env python3
"""Build provenance for one GitLab project: pipelines and jobs, deployments, pushed images and packages, attestations."""

import json
import logging
import os
import re
import sys
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Tuple
from urllib.parse import quote

import requests
from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))

from fetcher_status import error_text, report_failure  # noqa: E402

logger = logging.getLogger("gitlab_build_provenance")

# The runner kills a fetcher at 600 seconds and its evidence is lost, so no call or wait starts after this.
COLLECTION_BUDGET_SECONDS = 480
RATE_LIMIT_RETRIES = 3
PER_PAGE = 100
MAX_PAGES = 100
# GitLab's security report types. A job that uploads one of these reports, or whose name holds one, is a scan job.
SCAN_REPORT_TYPES = (
    "sast", "dependency_scanning", "container_scanning", "secret_detection", "dast",
    "api_fuzzing", "coverage_fuzzing", "cluster_image_scanning",
)
SCAN_NAME_PATTERNS = {t: re.compile(rf"(?<![a-z0-9]){t}(?![a-z0-9])") for t in SCAN_REPORT_TYPES}
# Every job can have these artifact types; they say nothing about what the job did.
PLAIN_ARTIFACT_TYPES = {"archive", "metadata", "trace"}
# cosign keeps a signature, attestation or SBOM for an image digest as a tag named after the digest.
COSIGN_TAG = re.compile(r"^sha256-([0-9a-f]{64})\.(sig|att|sbom)$")
FAILURE_CODES = {
    "Unauthorized": "auth_failed",
    "PermissionDenied": "not_authorized",
    "RateLimited": "rate_limited",
    "ConnectionError": "target_unreachable",
    "Timeout": "target_unreachable",
}


class Settings(NamedTuple):
    days_back: int = 30
    max_pipelines: int = 100
    max_deployments: int = 100
    max_tag_details: int = 200
    collect_deployment_approvals: bool = True
    collect_attestations: bool = True


def current_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"Missing required env var: {name}")
    return value


def parse_datetime(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def retry_after_seconds(response: requests.Response, attempt: int) -> float:
    try:
        return max(0.0, float(response.headers.get("Retry-After", "")))
    except ValueError:
        return 5.0 * 2 ** attempt


def failure_type(status: int) -> str:
    return {401: "Unauthorized", 403: "PermissionDenied", 404: "NotFound", 429: "RateLimited"}.get(status, "HTTPError")


class GitLab:
    """GET calls on one project, with a ledger of the calls that failed."""

    def __init__(self, gitlab_url: str, token: str, project_id: str, deadline: float) -> None:
        self.base = f"{gitlab_url.rstrip('/')}/api/v4/projects/{quote(project_id, safe='')}"
        self.headers = {"PRIVATE-TOKEN": token}
        self.deadline = deadline
        self.failures: List[Dict[str, str]] = []
        self.out_of_time = False

    def fail(self, operation: str, kind: str, message: str) -> None:
        self.failures.append({"operation": operation, "type": kind, "message": message[:500]})

    def request(self, operation: str, path: str, params: Optional[Dict[str, Any]] = None,
                allow: Tuple[int, ...] = ()) -> Tuple[Optional[int], Any, Dict[str, str]]:
        """(status, body, headers). A status not 200 and not in `allow` is a failure, and its body is None."""
        where = f"project{path}"
        if time.monotonic() >= self.deadline:
            if not self.out_of_time:  # one entry covers every call skipped from here on
                self.out_of_time = True
                self.fail(operation, "TimeBudgetExceeded",
                          f"stopped after {COLLECTION_BUDGET_SECONDS} seconds; lower days_back or the max_ settings")
            return None, None, {}
        try:
            for attempt in range(RATE_LIMIT_RETRIES + 1):
                response = requests.get(f"{self.base}{path}", headers=self.headers, params=params, timeout=30)
                if response.status_code != 429 or attempt == RATE_LIMIT_RETRIES:
                    break
                wait = retry_after_seconds(response, attempt)
                if time.monotonic() + wait >= self.deadline:
                    break
                logger.warning("GitLab rate limit reached; retrying in %.0fs", wait)
                time.sleep(wait)
        except requests.exceptions.RequestException as e:
            kind = "Timeout" if isinstance(e, requests.exceptions.Timeout) else (
                "ConnectionError" if isinstance(e, requests.exceptions.ConnectionError) else type(e).__name__)
            self.fail(operation, kind, f"{where}: {error_text(e)}")
            return None, None, {}
        status = response.status_code
        if status in allow:
            return status, None, dict(response.headers)
        if status != 200:
            self.fail(operation, failure_type(status), f"{where}: HTTP {status} {response.text[:200]}")
            return status, None, {}
        try:
            return status, response.json(), dict(response.headers)
        except ValueError as e:
            self.fail(operation, "ValueError", f"{where}: response is not JSON: {e}")
            return status, None, {}

    def get(self, operation: str, path: str, params: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
        """One object, or None when the call failed."""
        _, body, _ = self.request(operation, path, params)
        if body is not None and not isinstance(body, dict):
            self.fail(operation, "TypeError", f"{path}: expected an object")
            return None
        return body

    def pages(self, operation: str, path: str, params: Optional[Dict[str, Any]] = None, limit: Optional[int] = None,
              stop: Optional[Callable[[Dict[str, Any]], bool]] = None) -> Tuple[Optional[List[Dict[str, Any]]], bool]:
        """(items, more): every page up to `limit` items or the first item where `stop` is true. `more` is true when
        the limit left items unread. items is None when a page could not be read."""
        items: List[Dict[str, Any]] = []
        page = 1
        while True:
            if page > MAX_PAGES:
                self.fail(operation, "PageLimitExceeded", f"{path}: more than {MAX_PAGES} pages")
                return None, False
            _, body, headers = self.request(operation, path, {**(params or {}), "per_page": PER_PAGE, "page": page})
            if body is None:
                return None, False
            if not isinstance(body, list) or not all(isinstance(i, dict) for i in body):
                self.fail(operation, "TypeError", f"{path}: expected a list of objects")
                return None, False
            next_page = headers.get("X-Next-Page") or headers.get("x-next-page")
            for item in body:
                if stop and stop(item):
                    return items, False
                if limit is not None and len(items) >= limit:
                    return items, True
                items.append(item)
            if not next_page:
                return items, False
            if limit is not None and len(items) >= limit:
                return items, True
            page = int(next_page)


def username(obj: Any) -> Optional[str]:
    return (obj or {}).get("username") if isinstance(obj, dict) else None


def scan_types(job: Dict[str, Any]) -> Tuple[List[str], List[str]]:
    """The security report types a job uploaded, and those its name holds."""
    uploaded = sorted({a.get("file_type") for a in job.get("artifacts") or []} & set(SCAN_REPORT_TYPES))
    name = re.sub(r"[\s-]+", "_", (job.get("name") or "").lower())
    named = sorted(t for t, pattern in SCAN_NAME_PATTERNS.items() if pattern.search(name))
    return uploaded, named


def job_record(job: Dict[str, Any]) -> Dict[str, Any]:
    uploaded, named = scan_types(job)
    matched_by = (["artifact_report"] if uploaded else []) + (["job_name"] if named else [])
    return {
        "id": job.get("id"),
        "name": job.get("name"),
        "stage": job.get("stage"),
        "status": job.get("status"),
        "allow_failure": job.get("allow_failure"),
        "started_at": job.get("started_at"),
        "finished_at": job.get("finished_at"),
        "failure_reason": job.get("failure_reason"),
        "user": username(job.get("user")),
        "artifact_types": sorted({a.get("file_type") for a in job.get("artifacts") or [] if a.get("file_type")}
                                 - PLAIN_ARTIFACT_TYPES),
        "is_security_scan": bool(matched_by),
        "scan_report_types": sorted(set(uploaded) | set(named)),
        "scan_matched_by": matched_by,
    }


def collect_pipelines(gl: GitLab, since: str,
                      settings: Settings) -> Tuple[Optional[List[Dict[str, Any]]], Optional[bool]]:
    """GitLab leaves child pipelines out of the list unless source=parent_pipeline is sent, so the fetcher lists them
    in a second call. The two lists share max_pipelines, newest first."""
    params = {"updated_after": since, "order_by": "id", "sort": "desc"}
    listed, more = gl.pages("list pipelines", "/pipelines", params, limit=settings.max_pipelines)
    children, children_more = gl.pages("list child pipelines", "/pipelines", {**params, "source": "parent_pipeline"},
                                       limit=settings.max_pipelines)
    if listed is None or children is None:
        return None, None
    joined = sorted({p.get("id"): p for p in listed + children}.values(), key=lambda p: p.get("id") or 0,
                    reverse=True)
    more = more or children_more or len(joined) > settings.max_pipelines
    listed = joined[:settings.max_pipelines]
    records = []
    for p in listed:
        pid = p.get("id")
        detail = gl.get("get pipeline", f"/pipelines/{pid}")
        jobs, _ = gl.pages("list pipeline jobs", f"/pipelines/{pid}/jobs", {"include_retried": "false"})
        records.append({
            "id": pid,
            "iid": p.get("iid"),
            "ref": p.get("ref"),
            "sha": p.get("sha"),
            "source": p.get("source"),
            "status": p.get("status"),
            "created_at": p.get("created_at"),
            "updated_at": p.get("updated_at"),
            "web_url": p.get("web_url"),
            "detail_status": "read" if detail is not None else "failed",
            "tag": None if detail is None else detail.get("tag"),
            "user": None if detail is None else username(detail.get("user")),
            "started_at": None if detail is None else detail.get("started_at"),
            "finished_at": None if detail is None else detail.get("finished_at"),
            "duration": None if detail is None else detail.get("duration"),
            "jobs_status": "read" if jobs is not None else "failed",
            "jobs": None if jobs is None else [job_record(j) for j in jobs],
        })
    return records, more


def approval_list(entries: Any) -> List[Dict[str, Any]]:
    return [{"user": username(a.get("user")), "status": a.get("status"), "created_at": a.get("created_at")}
            for a in entries or [] if isinstance(a, dict)]


def read_approvals(gl: GitLab, deployment: Dict[str, Any], settings: Settings) -> Dict[str, Any]:
    """Approvals come only from the single-deployment call. GitLab Free returns neither field, and Premium returns
    approval_summary only when the environment has approval rules: both read not_returned."""
    source = deployment
    if "approval_summary" not in deployment:
        if not settings.collect_deployment_approvals:
            return {"approvals_status": "not_collected", "approvals": None, "approval_rules": None}
        source = gl.get("get deployment", f"/deployments/{deployment.get('id')}")
        if source is None:
            return {"approvals_status": "failed", "approvals": None, "approval_rules": None}
    if "approvals" not in source and "approval_summary" not in source:
        return {"approvals_status": "not_returned", "approvals": None, "approval_rules": None}
    rules = (source.get("approval_summary") or {}).get("rules")
    return {
        "approvals_status": "read",
        "approvals": approval_list(source.get("approvals")) if "approvals" in source else None,
        "approval_rules": None if rules is None else [{
            "user_id": r.get("user_id"),
            "group_id": r.get("group_id"),
            "access_level": r.get("access_level"),
            "access_level_description": r.get("access_level_description"),
            "required_approvals": r.get("required_approvals"),
            "approvals": approval_list(r.get("deployment_approvals")),
        } for r in rules if isinstance(r, dict)],
    }


def collect_deployments(gl: GitLab, since: str,
                        settings: Settings) -> Tuple[Optional[List[Dict[str, Any]]], Optional[bool]]:
    # GitLab answers 400 when updated_after is sent without order_by=updated_at.
    listed, more = gl.pages("list deployments", "/deployments",
                            {"updated_after": since, "order_by": "updated_at", "sort": "desc"},
                            limit=settings.max_deployments)
    if listed is None:
        return None, None
    records = []
    for d in listed:
        job = d.get("deployable") if isinstance(d.get("deployable"), dict) else None
        records.append({
            "id": d.get("id"),
            "iid": d.get("iid"),
            "environment": (d.get("environment") or {}).get("name"),
            "status": d.get("status"),
            "ref": d.get("ref"),
            "sha": d.get("sha"),
            "created_at": d.get("created_at"),
            "updated_at": d.get("updated_at"),
            "user": username(d.get("user")),
            "job_id": None if job is None else job.get("id"),
            "job_name": None if job is None else job.get("name"),
            "job_status": None if job is None else job.get("status"),
            "job_finished_at": None if job is None else job.get("finished_at"),
            "pipeline_id": None if job is None else (job.get("pipeline") or {}).get("id"),
            **read_approvals(gl, d, settings),
        })
    return records, more


def feature_disabled(project: Optional[Dict[str, Any]], level_key: str, enabled_key: str) -> bool:
    if not project:
        return False
    return project.get(level_key) == "disabled" or project.get(enabled_key) is False


def collect_registry(gl: GitLab, project: Optional[Dict[str, Any]], start: datetime, settings: Settings,
                     sha_to_pipelines: Dict[str, List[int]]) -> Dict[str, Any]:
    if feature_disabled(project, "container_registry_access_level", "container_registry_enabled"):
        return {"status": "disabled", "repositories": []}
    repos, _ = gl.pages("list container repositories", "/registry/repositories")
    if repos is None:
        return {"status": "failed", "repositories": None}
    budget = settings.max_tag_details
    records = []
    for repo in repos:
        rid = repo.get("id")
        tags, _ = gl.pages("list container tags", f"/registry/repositories/{rid}/tags")
        record: Dict[str, Any] = {
            "id": rid, "name": repo.get("name"), "path": repo.get("path"), "location": repo.get("location"),
            "created_at": repo.get("created_at"), "tags_status": "read" if tags is not None else "failed",
            "tags_listed": None, "tags_before_window": None, "tags_date_unknown": None, "tags_not_read": None,
            "tags_detail_failed": None, "cosign_tags": None, "tags": None,
        }
        if tags is None:
            records.append(record)
            continue
        cosign: Dict[str, List[str]] = {}
        images = []
        for t in tags:
            match = COSIGN_TAG.match(t.get("name") or "")
            if match:
                cosign.setdefault(f"sha256:{match.group(1)}", []).append(match.group(2))
            else:
                images.append(t)
        in_window, before, undated, failed = [], 0, 0, 0
        for t in images[:budget]:
            detail = gl.get("get container tag", f"/registry/repositories/{rid}/tags/{quote(t.get('name') or '', safe='')}")
            if detail is None:
                failed += 1
                continue
            # A multi-arch image index has no config, so GitLab gives its tag no created_at: counted apart.
            created = parse_datetime(detail.get("created_at"))
            if created is None:
                undated += 1
                continue
            if created < start:
                before += 1
                continue
            name, digest = detail.get("name"), detail.get("digest")
            in_window.append({
                "name": name,
                "digest": digest,
                "created_at": detail.get("created_at"),
                "total_size": detail.get("total_size"),
                "pipeline_ids_by_tag_name": sha_to_pipelines.get((name or "").lower(), []),
                "cosign": sorted(cosign.get(digest or "", [])),
            })
        not_read = max(0, len(images) - budget)
        budget = max(0, budget - len(images))
        record.update({
            "tags_listed": len(images), "tags_before_window": before, "tags_date_unknown": undated,
            "tags_not_read": not_read,
            "tags_detail_failed": failed, "cosign_tags": sum(len(v) for v in cosign.values()), "tags": in_window,
        })
        records.append(record)
    return {"status": "read", "repositories": records}


def collect_packages(gl: GitLab, project: Optional[Dict[str, Any]], start: datetime) -> Dict[str, Any]:
    if feature_disabled(project, "package_registry_access_level", "packages_enabled"):
        return {"status": "disabled", "items": []}

    def older(item: Dict[str, Any]) -> bool:
        created = parse_datetime(item.get("created_at"))
        return created is not None and created < start

    listed, _ = gl.pages("list packages", "/packages", {"order_by": "created_at", "sort": "desc"}, stop=older)
    if listed is None:
        return {"status": "failed", "items": None}
    items = []
    for p in listed:
        pipelines = [x for x in (p.get("pipelines") or []) + [p.get("pipeline")] if isinstance(x, dict)]
        seen: Dict[Any, Dict[str, Any]] = {x.get("id"): x for x in pipelines}
        items.append({
            "id": p.get("id"),
            "name": p.get("name"),
            "version": p.get("version"),
            "package_type": p.get("package_type"),
            "status": p.get("status"),
            "created_at": p.get("created_at"),
            "pipelines": [{"id": x.get("id"), "sha": x.get("sha"), "ref": x.get("ref"), "status": x.get("status"),
                           "user": username(x.get("user"))} for x in seen.values()],
        })
    return {"status": "read", "items": items}


def list_attestations(gl: GitLab, hex_digest: str) -> Tuple[str, Optional[List[Dict[str, Any]]]]:
    """(status, attestations) for one digest: read, not_found (404) or failed. Every page is read."""
    path = f"/attestations/{hex_digest}"
    items: List[Dict[str, Any]] = []
    page = 1
    while page <= MAX_PAGES:
        code, body, headers = gl.request("list attestations", path, {"per_page": PER_PAGE, "page": page},
                                         allow=(404,))
        if code == 404:
            if page == 1:
                return "not_found", []
            gl.fail("list attestations", "NotFound", f"project{path}: page {page} answered 404")
            return "failed", None
        if not isinstance(body, list):
            if body is not None:
                gl.fail("list attestations", "TypeError", f"project{path}: expected a list")
            return "failed", None
        items.extend(a for a in body if isinstance(a, dict))
        next_page = headers.get("X-Next-Page") or headers.get("x-next-page")
        if not next_page:
            return "read", items
        page = int(next_page)
    gl.fail("list attestations", "PageLimitExceeded", f"project{path}: more than {MAX_PAGES} pages")
    return "failed", None


def collect_attestations(gl: GitLab, registry: Dict[str, Any], settings: Settings,
                         job_to_pipeline: Dict[Any, Any]) -> Dict[str, Any]:
    """GitLab's attestations API (Ultimate, experiment, behind a feature flag). The attestations list came in 18.5 and
    the signing certificates call in 19.6, so a 404 from the certificates call alone does not prove that the API is
    missing. The fetcher then asks for each digest too. The API is available when one call answers 200, and unknown
    (not_confirmed) when every call answers 404."""
    if not settings.collect_attestations:
        return {"status": "not_collected", "api_available": None, "digests_checked": None}
    status, _, _ = gl.request("probe attestations API", "/attestations/signing_certificates",
                              {"per_page": 1}, allow=(404,))
    if status not in (200, 404):
        return {"status": "failed", "api_available": None, "digests_checked": None}
    available = status == 200
    results: Dict[str, Dict[str, Any]] = {}  # one call for each digest, shared by every tag of that digest
    tagged = []
    for repo in registry.get("repositories") or []:
        for tag in repo.get("tags") or []:
            digest = tag.get("digest") or ""
            if not digest.startswith("sha256:"):
                tag["gitlab_attestations"] = None
                continue
            if digest not in results:
                found, body = list_attestations(gl, digest.split(":", 1)[1])
                available = available or found == "read"
                jobs = None if body is None else sorted({a.get("build_id") for a in body if a.get("build_id")})
                results[digest] = {
                    "status": found,
                    "count": None if body is None else len(body),
                    "predicate_types": None if body is None else sorted(
                        {a.get("predicate_type") for a in body if a.get("predicate_type")}),
                    "job_ids": jobs,
                    "pipeline_ids": None if jobs is None else sorted(
                        {job_to_pipeline[j] for j in jobs if j in job_to_pipeline}),
                }
            tagged.append((tag, digest))
    if not available:
        # Every call answered 404: this GitLab may have no attestations API, so a 404 does not mean "none".
        for result in results.values():
            if result["status"] == "not_found":
                result.update(count=None, predicate_types=None, job_ids=None, pipeline_ids=None)
    for tag, digest in tagged:
        tag["gitlab_attestations"] = dict(results[digest])
    return {"status": "read" if available else "not_confirmed", "api_available": True if available else None,
            "digests_checked": len(results)}


def count(values: List[Any]) -> Dict[str, int]:
    return dict(sorted(Counter(str(v) for v in values).items()))


def summarize(pipelines, pipelines_more, deployments, deployments_more, registry, packages, attestations):
    jobs_known = pipelines is not None and all(p["jobs"] is not None for p in pipelines)
    scan_jobs = [j for p in pipelines or [] for j in p["jobs"] or [] if j["is_security_scan"]]
    by_env: Dict[str, Dict[str, int]] = {}
    for d in deployments or []:
        env = by_env.setdefault(str(d["environment"]), {})
        env[str(d["status"])] = env.get(str(d["status"]), 0) + 1
    repos = registry["repositories"]
    # A tag whose detail call failed may be in the window, so the tag counts are null then.
    lists_known = repos is not None and all(r["tags"] is not None for r in repos)
    # A tag past max_tag_details is not read either, and the tag list is in name order, so it may be new.
    tags_known = lists_known and all(r["tags_detail_failed"] == 0 and r["tags_not_read"] == 0 for r in repos)
    tags = [t for r in repos or [] for t in r["tags"] or []]
    items = packages["items"]
    approval_states = ("read", "not_returned", "failed", "not_collected")
    return {
        "pipelines_total": None if pipelines is None else len(pipelines),
        "pipelines_truncated": pipelines_more,
        "pipelines_by_status": None if pipelines is None else count([p["status"] for p in pipelines]),
        "pipelines_by_source": None if pipelines is None else count([p["source"] for p in pipelines]),
        "pipelines_jobs_not_read": None if pipelines is None else sum(1 for p in pipelines if p["jobs"] is None),
        "jobs_total": sum(len(p["jobs"]) for p in pipelines) if jobs_known else None,
        "scan_jobs_total": len(scan_jobs) if jobs_known else None,
        "scan_jobs_by_status": count([j["status"] for j in scan_jobs]) if jobs_known else None,
        "scan_jobs_by_report_type": count([t for j in scan_jobs for t in j["scan_report_types"]])
        if jobs_known else None,
        "pipelines_with_scan_jobs": sum(1 for p in pipelines if any(j["is_security_scan"] for j in p["jobs"]))
        if jobs_known else None,
        "deployments_total": None if deployments is None else len(deployments),
        "deployments_truncated": deployments_more,
        "deployments_by_environment": None if deployments is None else dict(sorted(by_env.items())),
        "deployments_without_job": None if deployments is None else sum(1 for d in deployments if d["job_id"] is None),
        "deployment_approvals_status": None if deployments is None else {
            s: sum(1 for d in deployments if d["approvals_status"] == s) for s in approval_states},
        "container_registry_status": registry["status"],
        "container_repositories": None if repos is None else len(repos),
        "container_tags_in_window": len(tags) if tags_known else None,
        "container_tags_not_read": sum(r["tags_not_read"] for r in repos) if lists_known else None,
        "container_tags_with_pipeline_by_name": sum(1 for t in tags if t["pipeline_ids_by_tag_name"])
        if tags_known else None,
        "container_tags_with_cosign_attestation": sum(1 for t in tags if "att" in t["cosign"]) if tags_known else None,
        "container_tags_with_cosign_signature": sum(1 for t in tags if "sig" in t["cosign"]) if tags_known else None,
        "container_tags_date_unknown": sum(r["tags_date_unknown"] for r in repos) if tags_known else None,
        "container_tags_with_gitlab_attestation": sum(1 for t in tags if (t.get("gitlab_attestations") or {})
                                                      .get("count"))
        if tags_known and attestations["status"] == "read" and not any(
            (t.get("gitlab_attestations") or {}).get("status") == "failed" for t in tags) else None,
        "package_registry_status": packages["status"],
        "packages_in_window": None if items is None else len(items),
        "packages_with_pipeline": None if items is None else sum(1 for p in items if p["pipelines"]),
        "attestations_api_status": attestations["status"],
    }


def collect(gitlab_url: str, token: str, project_id: str, settings: Settings) -> Tuple[Dict[str, Any], List]:
    gl = GitLab(gitlab_url, token, project_id, time.monotonic() + COLLECTION_BUDGET_SECONDS)
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=settings.days_back)
    since = start.strftime("%Y-%m-%dT%H:%M:%SZ")

    project = gl.get("get project", "")
    pipelines, pipelines_more = collect_pipelines(gl, since, settings)
    deployments, deployments_more = collect_deployments(gl, since, settings)
    sha_to_pipelines: Dict[str, List[int]] = {}
    job_to_pipeline: Dict[Any, Any] = {}
    for p in pipelines or []:
        for key in {(p["sha"] or "").lower(), (p["sha"] or "")[:8].lower()} - {""}:
            sha_to_pipelines.setdefault(key, []).append(p["id"])
        for j in p["jobs"] or []:
            job_to_pipeline[j["id"]] = p["id"]
    registry = collect_registry(gl, project, start, settings, sha_to_pipelines)
    packages = collect_packages(gl, project, start)
    attestations = collect_attestations(gl, registry, settings, job_to_pipeline)

    evidence = {
        "project_id": project_id,
        "window": {"start": since, "end": end.strftime("%Y-%m-%dT%H:%M:%SZ"), "days_back": settings.days_back},
        "settings": settings._asdict(),
        "project_features": None if project is None else {
            k: project.get(k) for k in ("builds_access_level", "container_registry_access_level",
                                        "container_registry_enabled", "package_registry_access_level",
                                        "packages_enabled")},
        "summary": summarize(pipelines, pipelines_more, deployments, deployments_more, registry, packages,
                             attestations),
        "attestations_available": attestations["api_available"],
        "attestations": attestations,
        "pipelines": pipelines,
        "deployments": deployments,
        "container_registry": registry,
        "packages": packages,
    }
    return evidence, gl.failures


def read_int(name: str, default: int, minimum: int) -> int:
    raw = os.environ.get(name, "").strip() or str(default)
    if not raw.isdigit() or int(raw) < minimum:
        raise RuntimeError(f"{name} must be a whole number of at least {minimum}, not {raw!r}")
    return int(raw)


def read_bool(name: str) -> bool:
    raw = os.environ.get(name, "").strip().lower() or "true"
    if raw not in ("true", "false"):
        raise RuntimeError(f"{name} must be true or false, not {raw!r}")
    return raw == "true"


def read_settings() -> Settings:
    return Settings(
        days_back=read_int("GITLAB_PROVENANCE_DAYS_BACK", 30, 1),
        max_pipelines=read_int("GITLAB_PROVENANCE_MAX_PIPELINES", 100, 1),
        max_deployments=read_int("GITLAB_PROVENANCE_MAX_DEPLOYMENTS", 100, 1),
        max_tag_details=read_int("GITLAB_PROVENANCE_MAX_TAG_DETAILS", 200, 0),
        collect_deployment_approvals=read_bool("GITLAB_PROVENANCE_COLLECT_APPROVALS"),
        collect_attestations=read_bool("GITLAB_PROVENANCE_COLLECT_ATTESTATIONS"),
    )


def sanitize_for_filename(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_-]", "_", value.replace("/", "_").replace(" ", "_"))


def main() -> int:
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")
    load_dotenv()
    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    output_dir.mkdir(parents=True, exist_ok=True)
    try:
        gitlab_url = get_env("GITLAB_URL")
        token = get_env("GITLAB_API_TOKEN")
        project_id = get_env("GITLAB_PROJECT_ID")
        settings = read_settings()
    except RuntimeError as e:
        report_failure(str(e), "bad_config")
        return 1

    evidence, failures = collect(gitlab_url, token, project_id, settings)
    result = {
        "metadata": {
            "project_id": project_id,
            "gitlab_url": gitlab_url,
            "scan_timestamp": current_timestamp(),
            "partial_failure": bool(failures),
            "api_failures": failures,
        },
        **evidence,
    }
    output_path = output_dir / f"gitlab_build_provenance_{sanitize_for_filename(project_id)}.json"
    with open(output_path, "w") as f:
        json.dump(result, f, indent=2, default=str)
    logger.info("Evidence saved to %s", output_path)
    # Last line on stderr wins: the runner reads its tail into the envelope's metadata.error.
    if failures:
        first = failures[0]
        report_failure(f"{len(failures)} call(s) failed; the first: {first['operation']}, {first['message']}",
                       FAILURE_CODES.get(first["type"], "partial_failure"))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
