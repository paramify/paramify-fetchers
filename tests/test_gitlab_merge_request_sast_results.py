"""gitlab_merge_request_sast_results: which scan ran on each merged MR, and what it found.

No network and no credentials. `requests.get`, which every call in the fetcher
goes through, is replaced by a fake GitLab that serves a routing table of
responses and can be told to fail a specific path.

What this proves:
  - the pipeline chosen is the most recent one created at or before merged_at,
    and a pipeline created after the merge is ignored;
  - the findings count is parsed from both Semgrep log formats, with ANSI
    codes present: plain `semgrep ci` and the GitLab analyzer's prefixed line;
  - sast_passed is false for a successful allow_failure job that reported
    findings — the gap the GitLab SAST template leaves;
  - an expired artifact (404) falls back to the log and is not a failed read;
  - an MR with no pipeline before the merge is counted, not dropped;
  - an unreadable trace leaves findings null and the verdict null, never 0;
  - a failed MR list writes results: null, not an empty list.

What it cannot prove: that a live GitLab pages and shapes these endpoints
exactly as documented. That needs one run against a real project.
"""
from __future__ import annotations

import importlib.util
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
FETCHER_PY = REPO_ROOT / "fetchers" / "gitlab" / "merge_request_sast_results" / "fetcher.py"

# Relative to the real clock: the fetcher keeps only MRs merged within
# GITLAB_MR_DAYS_BACK (default 30) days of now, so a fixed date expires.
_MERGED = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(days=1)
_ISO = "%Y-%m-%dT%H:%M:%SZ"
MERGED_AT = _MERGED.strftime(_ISO)
BEFORE = (_MERGED - timedelta(hours=1)).strftime(_ISO)
AFTER = (_MERGED + timedelta(hours=1)).strftime(_ISO)

PLAIN_LOG = "\x1b[32m•\x1b[0m Findings: 0 (0 blocking)\n\x1b[1mRules run: 24\x1b[0m\n"
ANALYZER_LOG = (
    "[INFO] [Semgrep] [2026-11-20T11:30:00Z] ▶ \x1b[32m•\x1b[0m Findings: 10 (10 blocking)\n"
    "[INFO] [Semgrep] [2026-11-20T11:30:01Z] ▶ Rules run: 24\n"
)


@pytest.fixture(scope="module")
def mod():
    spec = importlib.util.spec_from_file_location("gl_sast_fetcher", FETCHER_PY)
    module = importlib.util.module_from_spec(spec)
    sys.modules["gl_sast_fetcher"] = module
    spec.loader.exec_module(module)
    return module


class FakeResponse:
    def __init__(self, status: int, body: Any = None, text: str = "",
                 headers: Optional[Dict[str, str]] = None) -> None:
        self.status_code = status
        self._body = body
        self.text = text if text else (json.dumps(body) if body is not None else "")
        self.headers = headers or {}

    def json(self) -> Any:
        if self._body is None:
            raise ValueError("no json")
        return self._body

    def iter_content(self, chunk_size: int = 65536):
        yield self.text.encode()


def _job(jid: int, name: str, *, status: str = "success", allow_failure: bool = True,
         finished_at: str = BEFORE, stage: str = "test") -> Dict[str, Any]:
    return {
        "id": jid, "name": name, "stage": stage, "status": status,
        "allow_failure": allow_failure, "started_at": BEFORE, "finished_at": finished_at,
        "ref": "refs/merge-requests/282/merge", "commit": {"id": "abc123"},
        "web_url": f"https://gl.example.invalid/jobs/{jid}",
    }


def _mr(iid: int = 282, merged_at: str = MERGED_AT, target: str = "main") -> Dict[str, Any]:
    return {
        "iid": iid, "id": 533524117, "title": "Add a thing",
        "web_url": f"https://gl.example.invalid/mr/{iid}",
        "author": {"username": "alice"}, "merged_by": {"username": "bob"},
        "merged_at": merged_at, "target_branch": target,
        "merge_commit_sha": "deadbeef", "sha": "cafebabe",
    }


class FakeGitLab:
    """Routes on the path suffix. `fail` maps a path fragment to a status."""

    def __init__(self, routes: Dict[str, Any], fail: Optional[Dict[str, int]] = None,
                 traces: Optional[Dict[str, str]] = None) -> None:
        self.routes = routes
        self.fail = fail or {}
        self.traces = traces or {}
        self.calls: List[str] = []

    def __call__(self, url: str, headers=None, params=None, timeout=None, stream=False):
        path = url.split("/api/v4", 1)[1]
        self.calls.append(path)
        for fragment, status in self.fail.items():
            if fragment in path:
                return FakeResponse(status, text=f"denied {path}")
        if path.endswith("/trace"):
            jid = path.split("/jobs/")[1].split("/")[0]
            if jid in self.traces:
                return FakeResponse(200, text=self.traces[jid])
            return FakeResponse(404, text="no trace")
        # Longest fragment wins: "/merge_requests" would otherwise also claim
        # "/merge_requests/282/pipelines".
        for fragment in sorted(self.routes, key=len, reverse=True):
            if path.endswith(fragment) or fragment in path:
                return FakeResponse(200, self.routes[fragment])
        return FakeResponse(404, text=f"unrouted {path}")


def run(mod, monkeypatch, tmp_path, fake, env=None) -> Dict[str, Any]:
    monkeypatch.setattr(mod.requests, "get", fake)
    monkeypatch.setattr(mod, "load_dotenv", lambda *a, **k: None)
    base = {
        "GITLAB_URL": "https://gl.example.invalid",
        "GITLAB_API_TOKEN": "t0ken",
        "GITLAB_PROJECT_ID": "group/project",
        "EVIDENCE_DIR": str(tmp_path / "evidence"),
        "FETCHER_STATUS_FILE": str(tmp_path / "status.json"),
    }
    for k in list(os.environ):
        if k.startswith("GITLAB_"):
            monkeypatch.delenv(k, raising=False)
    for k, v in {**base, **(env or {})}.items():
        monkeypatch.setenv(k, v)
    code = mod.main()
    out = tmp_path / "evidence" / "gitlab_merge_request_sast_results_group_project.json"
    return {"code": code, "doc": json.loads(out.read_text())}


# --- pipeline selection --------------------------------------------------------

def test_the_pipeline_chosen_is_the_last_one_before_the_merge(mod, monkeypatch, tmp_path):
    fake = FakeGitLab({
        "/merge_requests": [_mr()],
        "/merge_requests/282/pipelines": [
            {"id": 1, "status": "success", "source": "merge_request_event",
             "ref": "r", "sha": "s", "created_at": (_MERGED - timedelta(hours=3)).strftime(_ISO)},
            {"id": 2, "status": "success", "source": "merge_request_event",
             "ref": "r", "sha": "s", "created_at": BEFORE},
            {"id": 3, "status": "success", "source": "push",
             "ref": "r", "sha": "s", "created_at": AFTER},  # after the merge
        ],
        "/pipelines/2/jobs": [_job(99, "semgrep-sast")],
        "/jobs/99": {"artifacts": []},
    }, traces={"99": PLAIN_LOG})
    r = run(mod, monkeypatch, tmp_path, fake)
    mr = r["doc"]["results"][0]
    assert mr["pipeline"]["id"] == 2, "must pick the latest pipeline at or before merged_at"
    assert "/pipelines/3/jobs" not in "".join(fake.calls)


def test_no_pipeline_before_merge_is_counted_not_dropped(mod, monkeypatch, tmp_path):
    fake = FakeGitLab({
        "/merge_requests": [_mr()],
        "/merge_requests/282/pipelines": [
            {"id": 3, "status": "success", "source": "push", "ref": "r", "sha": "s",
             "created_at": AFTER},
        ],
    })
    r = run(mod, monkeypatch, tmp_path, fake)
    mr = r["doc"]["results"][0]
    assert mr["pipeline"] is None and mr["sast_scan_present"] is False
    assert r["doc"]["summary"]["no_pipeline_before_merge"] == 1
    assert r["doc"]["summary"]["merged_mrs"] == 1


# --- log parsing ---------------------------------------------------------------

@pytest.mark.parametrize("log,expected,rules", [
    (PLAIN_LOG, 0, 24),
    (ANALYZER_LOG, 10, 24),
])
def test_both_semgrep_log_formats_parse_with_ansi_present(mod, log, expected, rules):
    findings, blocking, rules_run = mod.parse_findings_from_log(log)
    assert findings == expected and rules_run == rules
    assert blocking == expected


def test_a_log_without_a_summary_line_yields_no_count(mod):
    assert mod.parse_findings_from_log("building...\ndone\n") == (None, None, None)


# --- the allow_failure gap -----------------------------------------------------

def test_a_successful_allow_failure_job_with_findings_is_not_passed(mod, monkeypatch, tmp_path):
    """The GitLab SAST template's jobs report success whatever they find."""
    fake = FakeGitLab({
        "/merge_requests": [_mr()],
        "/merge_requests/282/pipelines": [
            {"id": 2, "status": "success", "source": "merge_request_event",
             "ref": "r", "sha": "s", "created_at": BEFORE}],
        "/pipelines/2/jobs": [_job(99, "semgrep-sast", status="success", allow_failure=True)],
        "/jobs/99": {"artifacts": []},
    }, traces={"99": ANALYZER_LOG})
    r = run(mod, monkeypatch, tmp_path, fake)
    mr = r["doc"]["results"][0]
    job = mr["sast_jobs"][0]
    assert job["status"] == "success" and job["allow_failure"] is True
    assert job["findings_count"] == 10 and job["findings_source"] == "job_log"
    assert mr["sast_passed"] is False, "success + allow_failure + findings is not passed"
    assert mr["merged_with_findings"] is True
    assert r["doc"]["summary"]["sast_passed"] == 0
    assert r["doc"]["summary"]["merged_with_findings"] == 1


def test_a_blocking_job_with_no_findings_passes(mod, monkeypatch, tmp_path):
    fake = FakeGitLab({
        "/merge_requests": [_mr()],
        "/merge_requests/282/pipelines": [
            {"id": 2, "status": "success", "source": "merge_request_event",
             "ref": "r", "sha": "s", "created_at": BEFORE}],
        "/pipelines/2/jobs": [_job(99, "semgrep", allow_failure=False)],
        "/jobs/99": {"artifacts": []},
    }, traces={"99": PLAIN_LOG})
    r = run(mod, monkeypatch, tmp_path, fake)
    mr = r["doc"]["results"][0]
    assert mr["sast_passed"] is True and mr["merged_with_findings"] is False
    assert mr["sast_finished_before_merge"] is True
    assert r["doc"]["summary"]["sast_finished_before_merge"] == 1


# --- artifact vs log -----------------------------------------------------------

def test_the_artifact_is_used_while_it_exists(mod, monkeypatch, tmp_path):
    fake = FakeGitLab({
        "/merge_requests": [_mr()],
        "/merge_requests/282/pipelines": [
            {"id": 2, "status": "success", "source": "merge_request_event",
             "ref": "r", "sha": "s", "created_at": BEFORE}],
        "/pipelines/2/jobs": [_job(99, "semgrep-sast")],
        "/jobs/99": {"artifacts": [{"file_type": "sast", "filename": "gl-sast-report.json"}]},
        "gl-sast-report.json": {"vulnerabilities": [
            {"severity": "High"}, {"severity": "High"}, {"severity": "Low"}]},
    })
    r = run(mod, monkeypatch, tmp_path, fake)
    job = r["doc"]["results"][0]["sast_jobs"][0]
    assert job["findings_source"] == "sast_report"
    assert job["findings_count"] == 3
    assert job["findings_by_severity"] == {"High": 2, "Low": 1}
    assert job["artifact_status"] == "read"


def test_an_expired_artifact_falls_back_to_the_log_and_is_not_a_failure(mod, monkeypatch, tmp_path):
    """GitLab expires artifacts after 30 days; that is the normal path, not an error."""
    fake = FakeGitLab({
        "/merge_requests": [_mr()],
        "/merge_requests/282/pipelines": [
            {"id": 2, "status": "success", "source": "merge_request_event",
             "ref": "r", "sha": "s", "created_at": BEFORE}],
        "/pipelines/2/jobs": [_job(99, "semgrep-sast")],
        "/jobs/99": {"artifacts": [{"file_type": "sast", "filename": "gl-sast-report.json"}]},
    }, fail={"gl-sast-report.json": 404}, traces={"99": ANALYZER_LOG})
    r = run(mod, monkeypatch, tmp_path, fake)
    job = r["doc"]["results"][0]["sast_jobs"][0]
    assert job["findings_source"] == "job_log" and job["findings_count"] == 10
    assert job["artifact_status"] == "expired"
    assert r["doc"]["metadata"]["api_failures"] == [], "an expired artifact is not a failed read"
    assert r["code"] == 0


def test_a_forbidden_report_falls_back_to_the_log_and_is_not_a_failure(mod, monkeypatch, tmp_path):
    """The GitLab SAST template publishes gl-sast-report.json with
    `artifacts: access: developer`. A Reporter token reads the project's
    pipelines, jobs and traces but is refused that one file, so the count comes
    out of the log and the evidence is complete. Treating the 403 as a failed
    read exited 1 on a run that had collected everything it needed.
    """
    fake = FakeGitLab({
        "/merge_requests": [_mr()],
        "/merge_requests/282/pipelines": [
            {"id": 2, "status": "success", "source": "merge_request_event",
             "ref": "r", "sha": "s", "created_at": BEFORE}],
        "/pipelines/2/jobs": [_job(99, "semgrep-sast")],
        "/jobs/99": {"artifacts": [{"file_type": "sast", "filename": "gl-sast-report.json"}]},
    }, fail={"gl-sast-report.json": 403}, traces={"99": ANALYZER_LOG})
    r = run(mod, monkeypatch, tmp_path, fake)
    job = r["doc"]["results"][0]["sast_jobs"][0]
    assert job["findings_source"] == "job_log" and job["findings_count"] == 10
    assert job["artifact_status"] == "forbidden"
    assert job["findings_by_severity"] is None, "only the report carries severities"
    assert r["doc"]["results"][0]["sast_passed"] is False, "the log gave a real count, so a real verdict"
    assert r["doc"]["metadata"]["api_failures"] == [], "a refused report is not a failed read"
    assert r["doc"]["metadata"]["partial_failure"] is False
    assert r["doc"]["status"] == "success"
    assert r["doc"]["summary"]["sast_reports_forbidden"] == 1
    assert r["doc"]["summary"]["findings_unavailable"] == 0
    assert r["code"] == 0, "complete evidence must not exit 1"


@pytest.mark.parametrize("artifacts, fail, expected", [
    ([{"file_type": "sast", "filename": "gl-sast-report.json"}], {}, "read"),
    ([{"file_type": "sast", "filename": "gl-sast-report.json"}],
     {"gl-sast-report.json": 404}, "expired"),
    ([{"file_type": "sast", "filename": "gl-sast-report.json"}],
     {"gl-sast-report.json": 403}, "forbidden"),
    ([{"file_type": "archive", "filename": "artifacts.zip"}], {}, "not_published"),
    ([{"file_type": "sast", "filename": "gl-sast-report.json"}],
     {"gl-sast-report.json": 500}, "unreadable"),
])
def test_artifact_status_records_what_happened_to_the_report(
        mod, monkeypatch, tmp_path, artifacts, fail, expected):
    fake = FakeGitLab({
        "/merge_requests": [_mr()],
        "/merge_requests/282/pipelines": [
            {"id": 2, "status": "success", "source": "merge_request_event",
             "ref": "r", "sha": "s", "created_at": BEFORE}],
        "/pipelines/2/jobs": [_job(99, "semgrep-sast")],
        "/jobs/99": {"artifacts": artifacts},
        "gl-sast-report.json": {"vulnerabilities": []},
    }, fail=fail, traces={"99": ANALYZER_LOG})
    r = run(mod, monkeypatch, tmp_path, fake)
    assert r["doc"]["results"][0]["sast_jobs"][0]["artifact_status"] == expected


def test_an_unreadable_job_leaves_artifact_status_null_not_a_claim(mod, monkeypatch, tmp_path):
    """Without the job detail there is no artifact list, so "the job published
    no report" is not something the run may conclude."""
    fake = FakeGitLab({
        "/merge_requests": [_mr()],
        "/merge_requests/282/pipelines": [
            {"id": 2, "status": "success", "source": "merge_request_event",
             "ref": "r", "sha": "s", "created_at": BEFORE}],
        "/pipelines/2/jobs": [_job(99, "semgrep-sast")],
    }, fail={"/jobs/99": 500})
    r = run(mod, monkeypatch, tmp_path, fake)
    job = r["doc"]["results"][0]["sast_jobs"][0]
    assert job["artifact_status"] is None
    assert job["findings_source"] == "unavailable"
    assert r["code"] == 1, "the job read really did fail"


def test_an_unreadable_trace_leaves_the_count_and_verdict_null(mod, monkeypatch, tmp_path):
    fake = FakeGitLab({
        "/merge_requests": [_mr()],
        "/merge_requests/282/pipelines": [
            {"id": 2, "status": "success", "source": "merge_request_event",
             "ref": "r", "sha": "s", "created_at": BEFORE}],
        "/pipelines/2/jobs": [_job(99, "semgrep-sast", allow_failure=True)],
        "/jobs/99": {"artifacts": []},
    }, fail={"/trace": 403})
    r = run(mod, monkeypatch, tmp_path, fake)
    job = r["doc"]["results"][0]["sast_jobs"][0]
    assert job["findings_count"] is None and job["findings_source"] == "unavailable"
    assert r["doc"]["results"][0]["sast_passed"] is None, "unknown must not read as passed or failed"
    assert r["doc"]["summary"]["findings_unavailable"] == 1


# --- job matching and filters ---------------------------------------------------

def test_secret_jobs_are_matched_separately_from_sast(mod, monkeypatch, tmp_path):
    fake = FakeGitLab({
        "/merge_requests": [_mr()],
        "/merge_requests/282/pipelines": [
            {"id": 2, "status": "success", "source": "merge_request_event",
             "ref": "r", "sha": "s", "created_at": BEFORE}],
        "/pipelines/2/jobs": [
            _job(99, "semgrep-sast"), _job(100, "secret_detection"), _job(101, "build"),
        ],
        "/jobs/99": {"artifacts": []}, "/jobs/100": {"artifacts": []},
    }, traces={"99": PLAIN_LOG, "100": PLAIN_LOG})
    r = run(mod, monkeypatch, tmp_path, fake)
    mr = r["doc"]["results"][0]
    assert [j["name"] for j in mr["sast_jobs"]] == ["semgrep-sast"]
    assert [j["name"] for j in mr["secret_jobs"]] == ["secret_detection"]
    assert r["doc"]["summary"]["with_secret_scan"] == 1


def test_the_target_branch_filter_drops_other_branches(mod, monkeypatch, tmp_path):
    fake = FakeGitLab({
        "/merge_requests": [_mr(282, target="main"), _mr(283, target="develop")],
        "/merge_requests/282/pipelines": [],
    })
    r = run(mod, monkeypatch, tmp_path, fake, env={"GITLAB_MR_TARGET_BRANCH": "main"})
    assert [m["mr_iid"] for m in r["doc"]["results"]] == [282]


# --- failure handling -----------------------------------------------------------

def test_an_unreachable_host_is_target_unreachable_not_partial_failure(mod, monkeypatch, tmp_path):
    """A self-hosted instance that does not answer is the host being
    unreachable. Reporting that as partial_failure sends whoever triages it
    looking for a data problem instead of a network one."""
    def refuse(*a, **k):
        raise mod.requests.ConnectTimeout("connection timed out")

    r = run(mod, monkeypatch, tmp_path, refuse)
    assert r["doc"]["results"] is None and r["doc"]["summary"] is None
    assert r["code"] == 1
    assert json.loads((tmp_path / "status.json").read_text())["code"] == "target_unreachable"


def test_a_failed_mr_list_writes_null_not_an_empty_list(mod, monkeypatch, tmp_path):
    """results: [] would read as 'this project merges nothing'."""
    fake = FakeGitLab({}, fail={"/merge_requests": 500})
    r = run(mod, monkeypatch, tmp_path, fake)
    assert r["doc"]["results"] is None and r["doc"]["summary"] is None
    assert r["code"] == 1
    assert json.loads((tmp_path / "status.json").read_text())["code"] == "partial_failure", \
        "a server error is a read that answered badly, not an unreachable host"


def test_a_403_on_the_project_is_a_hard_not_authorized_failure(mod, monkeypatch, tmp_path):
    fake = FakeGitLab({}, fail={"/merge_requests": 403})
    r = run(mod, monkeypatch, tmp_path, fake)
    assert r["code"] == 1 and r["doc"]["results"] is None
    status = json.loads((tmp_path / "status.json").read_text())
    assert status["code"] == "not_authorized"


def test_a_missing_token_is_bad_config(mod, monkeypatch, tmp_path):
    monkeypatch.setattr(mod, "load_dotenv", lambda *a, **k: None)
    for k in ("GITLAB_URL", "GITLAB_PROJECT_ID"):
        monkeypatch.setenv(k, "x")
    monkeypatch.delenv("GITLAB_API_TOKEN", raising=False)
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path / "evidence"))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
    assert mod.main() == 1
    assert json.loads((tmp_path / "status.json").read_text())["code"] == "bad_config"


def test_an_unreadable_pipeline_list_leaves_that_mr_null_not_false(mod, monkeypatch, tmp_path):
    fake = FakeGitLab({"/merge_requests": [_mr()]}, fail={"/merge_requests/282/pipelines": 500})
    r = run(mod, monkeypatch, tmp_path, fake)
    mr = r["doc"]["results"][0]
    assert mr["pipeline_read_failed"] is True
    assert mr["sast_scan_present"] is None and mr["sast_passed"] is None
    assert r["doc"]["summary"]["pipeline_read_failed"] == 1
    assert r["doc"]["summary"]["no_pipeline_before_merge"] == 0
    assert r["code"] == 1


def test_a_429_is_retried_after_retry_after(mod, monkeypatch, tmp_path):
    waits: List[float] = []
    monkeypatch.setattr(mod.time, "sleep", lambda s: waits.append(s))
    state = {"n": 0}
    inner = FakeGitLab({
        "/merge_requests": [_mr()],
        "/merge_requests/282/pipelines": [],
    })

    def flaky(url, headers=None, params=None, timeout=None, stream=False):
        if "/merge_requests" in url and state["n"] == 0:
            state["n"] = 1
            return FakeResponse(429, text="slow down", headers={"Retry-After": "7"})
        return inner(url, headers=headers, params=params, timeout=timeout, stream=stream)

    r = run(mod, monkeypatch, tmp_path, flaky)
    assert waits == [7.0]
    assert r["code"] == 0 and len(r["doc"]["results"]) == 1


def test_every_summary_field_is_documented(mod, monkeypatch, tmp_path, assert_summary_documented):
    """The instructions' Summary fields block and the code's summary must agree."""
    fake = FakeGitLab({
        "/merge_requests": [_mr()],
        "/merge_requests/282/pipelines": [
            {"id": 2, "status": "success", "source": "merge_request_event",
             "ref": "r", "sha": "s", "created_at": BEFORE}],
        "/pipelines/2/jobs": [_job(99, "semgrep-sast"), _job(100, "secret_detection")],
        "/jobs/99": {"artifacts": []}, "/jobs/100": {"artifacts": []},
    }, traces={"99": PLAIN_LOG, "100": PLAIN_LOG})
    r = run(mod, monkeypatch, tmp_path, fake)
    assert_summary_documented("gitlab/merge_request_sast_results", r["doc"]["summary"])


# --- expired and cleaned up, max_results, paging, 401 -----------------------------

@pytest.mark.parametrize("expires_in_days,expected", [(-1, "expired"), (5, "not_published"), (None, "not_published")])
def test_a_report_missing_from_an_expired_job_is_expired_not_unpublished(
        mod, monkeypatch, tmp_path, expires_in_days, expected):
    """GitLab's cleanup removes expired artifacts from the job's own list."""
    expires = None if expires_in_days is None else (
        datetime.now(timezone.utc) + timedelta(days=expires_in_days)).strftime(_ISO)
    fake = FakeGitLab({
        "/merge_requests": [_mr()],
        "/merge_requests/282/pipelines": [{"id": 2, "status": "success", "created_at": BEFORE}],
        "/pipelines/2/jobs": [_job(99, "semgrep-sast")],
        "/jobs/99": {"artifacts": [], "artifacts_expire_at": expires},
    }, traces={"99": PLAIN_LOG})
    r = run(mod, monkeypatch, tmp_path, fake)
    job = r["doc"]["results"][0]["sast_jobs"][0]
    assert job["artifact_status"] == expected
    assert job["findings_count"] == 0 and r["code"] == 0


@pytest.mark.parametrize("cap,kept,truncated", [("2", [3, 1], True), ("3", [3, 1, 2], False)])
def test_max_results_keeps_the_latest_merged_and_says_what_it_cut(
        mod, monkeypatch, tmp_path, cap, kept, truncated):
    def merged(hours: int) -> str:
        return (_MERGED - timedelta(hours=hours)).strftime(_ISO)

    # GitLab's order is by updated_at: the oldest merge was updated last.
    fake = FakeGitLab({
        "/merge_requests": [_mr(2, merged(9)), _mr(1, merged(5)), _mr(3, merged(1))],
        "/pipelines": [],
    })
    r = run(mod, monkeypatch, tmp_path, fake, env={"GITLAB_MR_MAX_RESULTS": cap})
    summary = r["doc"]["summary"]
    assert [m["mr_iid"] for m in r["doc"]["results"]] == kept
    assert summary["merged_mrs_in_window"] == 3
    assert summary["merged_mrs"] == len(kept)
    assert summary["truncated"] is truncated
    assert r["doc"]["metadata"]["max_results"] == int(cap)


def test_a_scan_job_on_the_second_page_is_found(mod, monkeypatch, tmp_path):
    inner = FakeGitLab({
        "/merge_requests": [_mr()],
        "/merge_requests/282/pipelines": [{"id": 2, "status": "success", "created_at": BEFORE}],
        "/jobs/99": {"artifacts": []},
    }, traces={"99": PLAIN_LOG})

    def paged(url, headers=None, params=None, timeout=None, stream=False):
        if url.endswith("/pipelines/2/jobs"):
            if params["page"] == 1:
                return FakeResponse(200, [_job(98, "build")], headers={"x-next-page": "2"})
            return FakeResponse(200, [_job(99, "semgrep-sast")])
        return inner(url, headers=headers, params=params, timeout=timeout, stream=stream)

    r = run(mod, monkeypatch, tmp_path, paged)
    assert [j["id"] for j in r["doc"]["results"][0]["sast_jobs"]] == [99]


def test_a_401_is_auth_failed(mod, monkeypatch, tmp_path):
    r = run(mod, monkeypatch, tmp_path, FakeGitLab({}, fail={"/merge_requests": 401}))
    assert r["code"] == 1 and r["doc"]["results"] is None
    assert json.loads((tmp_path / "status.json").read_text())["code"] == "auth_failed"
