"""wiz_issues_report and wiz_vulnerability_findings: read-only issue reports.

Mocks only the HTTP boundary (requests.post in the shared Wiz client, and
requests.get for the report download), so the real client, its read-only
guard, paging and failure tracking all run.
"""

from __future__ import annotations

import csv
import gzip
import importlib.util
import io
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest
import requests

REPO_ROOT = Path(__file__).resolve().parent.parent
WIZ = REPO_ROOT / "fetchers" / "wiz"
AUTH = "https://auth.app.wiz.us/oauth/token"
API = "https://api.us2.app.wiz.us/graphql"
DOWNLOAD = "https://wiz-reports.s3.amazonaws.com/rep-1.csv?X-Amz-Signature=abc"
ISSUES_CSV = (b"Created At,Title,Severity,Status,Issue ID\n"
              b'2026-09-01T00:00:00Z,"Public bucket, 0",HIGH,OPEN,issue-0000\n')
PROJECT = "96a0d4ea-88bf-486c-8461-5952b83b4ad4"


def load(path: Path, name: str):
    sys.path.insert(0, str(WIZ / "_shared"))
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


issues = load(WIZ / "issues_report" / "fetcher.py", "wiz_issues_report_under_test")
vulns = load(WIZ / "vulnerability_findings" / "fetcher.py", "wiz_vuln_findings_under_test")
wiz_client = sys.modules["wiz_client"]
wiz_reports = sys.modules["wiz_reports"]


class Resp:
    def __init__(self, status: int, body: Any = None, content: bytes = b"", fail_midway: bool = False):
        self.status_code = status
        self._body = body
        self._content = content
        self._fail_midway = fail_midway
        self.headers: Dict[str, str] = {}
        self.text = json.dumps(body)

    def json(self):
        return self._body

    def iter_content(self, chunk_size=1):
        yield self._content[:10]
        if self._fail_midway:
            raise requests.exceptions.ConnectionError("connection reset")
        yield self._content[10:]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def iso(hours_ago: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(hours=hours_ago)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def vuln_node(i: int) -> dict:
    return {
        "id": f"vf-{i:05d}", "name": f"CVE-2024-{1000 + i}", "CVEDescription": "d",
        "CVSSSeverity": "HIGH", "score": 7.5, "severity": "HIGH", "nvdSeverity": "HIGH",
        "status": "OPEN", "hasExploit": False, "hasFix": True, "hasCisaKevExploit": False,
        "firstDetectedAt": "2026-08-01T00:00:00Z", "lastDetectedAt": "2026-09-30T00:00:00Z",
        "resolvedAt": None, "description": "d", "remediation": "upgrade",
        "detailedName": "openssl", "version": "1.1.1", "fixedVersion": "3.0.0",
        "detectionMethod": "PACKAGE", "link": "https://nvd", "portalUrl": "https://app.wiz.us/x",
        "epssSeverity": "LOW", "epssPercentile": 0.5, "epssProbability": 0.01,
        "isInternetReachable": True, "internetReachableReason": "ASSET_ACCESSIBLE_FROM_INTERNET",
        "cisaKevDueDate": None, "isSsvcCisaAdpAutomatable": False, "ssvcCisaAdpTechnicalImpact": "PARTIAL",
        "exploitabilityValidationStatus": "UNKNOWN", "hasInitialAccessPotential": False,
        "reachability": "UNCHECKED", "effectiveAttackVector": "NETWORK",
        "relatedIssueAnalytics": {"issueCount": 1, "criticalSeverityCount": 0, "highSeverityCount": 1,
                                  "mediumSeverityCount": 0, "lowSeverityCount": 0},
        "vulnerableAsset": {"id": f"asset-{i % 7}", "type": "VIRTUAL_MACHINE", "name": f"vm-{i % 7}",
                            "region": "us-east-1", "providerUniqueId": f"i-{i % 7}", "cloudPlatform": "AWS",
                            "status": "Active", "subscriptionName": "prod", "subscriptionExternalId": "1",
                            "tags": {"env": "prod"}, "hasWideInternetExposure": False,
                            "hasLimitedInternetExposure": True,
                            "operatingSystem": "Linux", "ipAddresses": ["10.0.0.1"]},
    }


def selected(node: dict, query: str) -> dict:
    """Only the fields the query selects, as real GraphQL returns."""
    def keep(d: dict) -> dict:
        return {k: v for k, v in d.items() if re.search(rf"\b{k}\b", query)}
    out = keep(node)
    if isinstance(out.get("vulnerableAsset"), dict):
        out["vulnerableAsset"] = keep(out["vulnerableAsset"])
    return out


class FakeWiz:
    def __init__(self) -> None:
        self.reports: List[Dict[str, Any]] = [{"id": "rep-1", "name": "Paramify-Wiz-Issues"}]
        self.last_run: Optional[Dict[str, Any]] = {"status": "COMPLETED", "url": DOWNLOAD, "runAt": iso(2)}
        self.report_missing = False
        self.errors: Dict[str, str] = {}
        self.download = Resp(200, content=ISSUES_CSV)
        self.downloads: List[Dict[str, Any]] = []
        self.vuln_count = 250
        self.vuln_break_page = 0
        self.vuln_error_page = 0
        self.vuln_filters: List[Any] = []
        self.page_sizes: List[int] = []
        self.queries: List[str] = []
        # Introspection answers: type -> field names, or None for "no such type".
        self.schema: Dict[str, Optional[List[str]]] = {
            t: sorted({name for tt, name, _ in vulns.SLA_FIELDS if tt == t}) for t in
            {t for t, _, _ in vulns.SLA_FIELDS}}
        self.introspection_error = False
        # Managed reports: mutations seen, and the runs Wiz shows after one, in order.
        self.mutations: List[Dict[str, Any]] = []
        self.mutation_status = 200
        self.runs_after_mutation: List[Optional[Dict[str, Any]]] = []
        self._run_queue: List[Optional[Dict[str, Any]]] = []

    def post(self, url, data=None, json=None, headers=None, timeout=None, allow_redirects=True):
        if url == AUTH:
            if (data or {}).get("client_secret") != "s3cret":
                return Resp(401, {"error": "invalid_client"})
            return Resp(200, {"access_token": "tok", "expires_in": 900})
        assert url == API
        q = json["query"]
        v = json.get("variables") or {}
        assert headers["User-Agent"].startswith("WIN-Paramify-")
        if q.lstrip().startswith("mutation"):
            # The only mutations the client can send are its two report documents, byte for byte.
            assert q in wiz_client.REPORT_MUTATIONS.values()
            name = q.split("(", 1)[0].split()[-1]
            self.mutations.append({"name": name, "variables": v})
            if self.mutation_status != 200:
                return Resp(self.mutation_status, {})
            if name in self.errors:
                return Resp(200, {"data": None, "errors": [{"message": self.errors[name]}]})
            self._run_queue = list(self.runs_after_mutation)
            if name == "CreateReport":
                self.reports.append({"id": "rep-new", "name": v["input"]["name"]})
                return Resp(200, {"data": {"createReport": {"report": {"id": "rep-new"}}}})
            return Resp(200, {"data": {"rerunReport": {"report": {"id": v["reportId"]}}}})
        # Everything else this category sends is a query.
        assert q.lstrip().startswith(("query ", "{ __type"))
        self.queries.append(q)
        if "__type" in q:
            if self.introspection_error:
                return Resp(200, {"data": None, "errors": [{"message": "introspection disabled"}]})
            names = self.schema.get(q.split('"')[1])
            t = None if names is None else {"fields": [{"name": n, "type": {"name": "X"}} for n in names]}
            return Resp(200, {"data": {"__type": t}})
        for op, message in self.errors.items():
            if op in q:
                return Resp(200, {"data": None, "errors": [{"message": message}]})
        if "FindReports" in q:
            assert v["first"] >= 100, "WIN certification: page size of at least 100"
            nodes = [dict(r) for r in self.reports if v["filterBy"]["search"] in r["name"]]
            return Resp(200, {"data": {"reports": {"nodes": nodes,
                                                   "pageInfo": {"hasNextPage": False, "endCursor": None}}}})
        if "ReportFailedReason" in q:
            return Resp(200, {"data": {"report": {"lastRun": {"status": "FAILED",
                                                              "failedReason": "Reached Queue Limit"}}}})
        if "ReportDownloadUrl" in q:
            if self.report_missing:
                return Resp(200, {"data": {"report": None}})
            if self._run_queue:
                self.last_run = self._run_queue.pop(0)
            return Resp(200, {"data": {"report": {"lastRun": self.last_run}}})
        if "VulnerabilityFindingsPage" in q:
            self.page_sizes.append(v["first"])
            self.vuln_filters.append(v.get("filterBy"))
            start = int(v.get("after") or 0)
            page_no = start // v["first"] + 1
            # Keyed on the cursor, not the page size: the client halves the page
            # and retries the same cursor before it gives up.
            if self.vuln_error_page and start == (self.vuln_error_page - 1) * 100:
                return Resp(200, {"data": None, "errors": [{"message": "boom"}]})
            end = min(start + v["first"], self.vuln_count)
            more = end < self.vuln_count
            cursor = None if self.vuln_break_page == page_no else (str(end) if more else None)
            return Resp(200, {"data": {"vulnerabilityFindings": {
                "nodes": [selected(vuln_node(i), q) for i in range(start, end)],
                "pageInfo": {"hasNextPage": more, "endCursor": cursor}}}})
        raise AssertionError(f"unexpected query: {q[:60]}")

    def get(self, url, **kwargs):
        self.downloads.append({"url": url, **kwargs})
        return self.download


@pytest.fixture
def fake(monkeypatch, tmp_path):
    f = FakeWiz()
    monkeypatch.setattr(wiz_client.requests, "post", f.post)
    monkeypatch.setattr(requests, "get", f.get)
    monkeypatch.setattr(wiz_client.time, "sleep", lambda s: None)
    for k in [k for k in os.environ if k.startswith("WIZ_")]:
        monkeypatch.delenv(k)
    for k, val in {"WIZ_CLIENT_ID": "id", "WIZ_CLIENT_SECRET": "s3cret", "WIZ_API_ENDPOINT_URL": API,
                   "WIZ_AUTH_URL": AUTH, "WIZ_MIN_REQUEST_INTERVAL": "0",
                   "EVIDENCE_DIR": str(tmp_path / "issue-reports"),
                   "FETCHER_STATUS_FILE": str(tmp_path / "status.json")}.items():
        monkeypatch.setenv(k, val)
    return f


def files(tmp_path) -> List[str]:
    out = tmp_path / "issue-reports"
    return sorted(p.name for p in out.iterdir()) if out.exists() else []


def status(tmp_path) -> Optional[dict]:
    p = tmp_path / "status.json"
    return json.loads(p.read_text()) if p.exists() else None


# --------------------------------------------------------------------------- wiz_issues_report

ISSUES_OUT = "wiz_issues_report.csv"


def test_issues_downloads_the_last_run_byte_for_byte(fake, tmp_path):
    assert issues.main() == 0
    assert files(tmp_path) == [ISSUES_OUT]               # no .part left behind
    assert (tmp_path / "issue-reports" / ISSUES_OUT).read_bytes() == ISSUES_CSV
    assert status(tmp_path) is None
    # The presigned URL never receives the Wiz bearer token.
    assert len(fake.downloads) == 1 and "headers" not in fake.downloads[0]


def test_issues_never_creates_updates_or_reruns_a_report(fake, tmp_path):
    assert issues.main() == 0
    ops = [q.split("(", 1)[0].split()[-1] for q in fake.queries]
    assert ops == ["FindReports", "ReportDownloadUrl"]


def test_issues_report_id_skips_the_name_lookup(fake, tmp_path, monkeypatch):
    monkeypatch.setenv("WIZ_REPORT_ID", "rep-1")
    assert issues.main() == 0
    assert not any("FindReports" in q for q in fake.queries)


def test_issues_missing_report_says_to_create_it(fake, tmp_path):
    fake.reports = []
    assert issues.main() == 1
    assert files(tmp_path) == [] and fake.downloads == []
    assert status(tmp_path)["code"] == "bad_config"
    assert "Create it once in Wiz" in status(tmp_path)["error"]


def test_issues_name_must_match_exactly_not_as_a_substring(fake, tmp_path):
    fake.reports = [{"id": "rep-9", "name": "Paramify-Wiz-Issues-retired-2026"}]
    assert issues.main() == 1
    assert status(tmp_path)["code"] == "bad_config" and fake.downloads == []


def test_issues_two_reports_with_the_name_is_ambiguous(fake, tmp_path):
    fake.reports = [{"id": "rep-1", "name": "Paramify-Wiz-Issues"}, {"id": "rep-2", "name": "Paramify-Wiz-Issues"}]
    assert issues.main() == 1
    assert status(tmp_path)["code"] == "bad_config"
    assert "set report_id" in status(tmp_path)["error"]


def test_issues_report_id_that_does_not_exist(fake, tmp_path, monkeypatch):
    monkeypatch.setenv("WIZ_REPORT_ID", "rep-gone")
    fake.report_missing = True
    assert issues.main() == 1
    assert status(tmp_path)["code"] == "bad_config" and fake.downloads == []


def test_issues_report_that_never_ran(fake, tmp_path):
    fake.last_run = None
    assert issues.main() == 1
    assert status(tmp_path)["code"] == "bad_config"
    assert "never run" in status(tmp_path)["error"]


@pytest.mark.parametrize("run_status", ["IN_PROGRESS", "FAILED", "EXPIRED"])
def test_issues_last_run_not_completed_is_not_downloaded(fake, tmp_path, run_status):
    fake.last_run = {"status": run_status, "url": None, "runAt": iso(1)}
    assert issues.main() == 1
    assert files(tmp_path) == [] and fake.downloads == []
    assert status(tmp_path)["code"] == "partial_failure"
    assert run_status in status(tmp_path)["error"]


def test_issues_stale_last_run_is_refused(fake, tmp_path):
    fake.last_run = {"status": "COMPLETED", "url": DOWNLOAD, "runAt": iso(30)}
    assert issues.main() == 1
    assert files(tmp_path) == [] and fake.downloads == []
    assert "hours old" in status(tmp_path)["error"]


def test_issues_max_report_age_is_configurable(fake, tmp_path, monkeypatch):
    fake.last_run = {"status": "COMPLETED", "url": DOWNLOAD, "runAt": iso(30)}
    monkeypatch.setenv("WIZ_MAX_REPORT_AGE_HOURS", "48")
    assert issues.main() == 0
    assert files(tmp_path) == [ISSUES_OUT]


@pytest.mark.parametrize("value", ["soon", "0", "-5"])
def test_issues_bad_max_report_age_is_bad_config(fake, tmp_path, monkeypatch, value):
    monkeypatch.setenv("WIZ_MAX_REPORT_AGE_HOURS", value)
    assert issues.main() == 1
    assert status(tmp_path)["code"] == "bad_config" and fake.queries == []


def test_issues_unreadable_run_time_is_refused(fake, tmp_path):
    fake.last_run = {"status": "COMPLETED", "url": DOWNLOAD, "runAt": "yesterday"}
    assert issues.main() == 1
    assert fake.downloads == []


def test_issues_download_http_error_leaves_no_file(fake, tmp_path):
    fake.download = Resp(403, content=b"denied")
    assert issues.main() == 1
    assert files(tmp_path) == []
    assert "HTTP 403" in status(tmp_path)["error"]


def test_issues_download_cut_off_midway_leaves_no_partial_file(fake, tmp_path):
    fake.download = Resp(200, content=ISSUES_CSV, fail_midway=True)
    assert issues.main() == 1
    assert files(tmp_path) == []                          # no .part, no truncated CSV
    assert status(tmp_path)["code"] == "target_unreachable"
    assert "X-Amz-Signature" not in status(tmp_path)["error"]


def test_issues_plaintext_download_url_is_refused(fake, tmp_path):
    fake.last_run = {"status": "COMPLETED", "url": "http://wiz-reports.example/r.csv", "runAt": iso(1)}
    assert issues.main() == 1
    assert fake.downloads == [] and files(tmp_path) == []


def test_issues_header_only_report_is_refused(fake, tmp_path):
    fake.download = Resp(200, content=b"Created At,Title,Severity,Status,Issue ID\n")
    assert issues.main() == 1
    assert files(tmp_path) == []
    assert "no rows" in status(tmp_path)["error"]


def test_issues_allow_empty_accepts_a_header_only_report(fake, tmp_path, monkeypatch):
    fake.download = Resp(200, content=b"Created At,Title,Severity,Status,Issue ID\n")
    monkeypatch.setenv("WIZ_ALLOW_EMPTY", "true")
    assert issues.main() == 0
    assert files(tmp_path) == [ISSUES_OUT]


def test_issues_missing_scope_is_not_authorized(fake, tmp_path):
    fake.errors["FindReports"] = "You are not authorized to perform this action"
    assert issues.main() == 1
    assert status(tmp_path)["code"] == "not_authorized" and fake.downloads == []


def test_issues_non_wiz_auth_url_sends_nothing(fake, tmp_path, monkeypatch):
    monkeypatch.setenv("WIZ_AUTH_URL", "https://attacker.example/oauth/token")
    monkeypatch.setattr(wiz_client.requests, "post", lambda *a, **k: pytest.fail("network call made"))
    assert issues.main() == 1
    assert status(tmp_path)["code"] == "bad_config"


def test_issues_wrong_secret_is_an_auth_failure(fake, tmp_path, monkeypatch):
    monkeypatch.setenv("WIZ_CLIENT_SECRET", "wrong")
    assert issues.main() == 1
    assert status(tmp_path)["code"] == "auth_failed"
    assert "wrong" not in status(tmp_path)["error"]


# --------------------------------------------------------------------------- wiz_issues_report, manage_report=true

GZIPPED = gzip.compress(ISSUES_CSV)


@pytest.fixture
def managed(fake, monkeypatch):
    monkeypatch.setenv("WIZ_MANAGE_REPORT", "true")
    fake.download = Resp(200, content=GZIPPED)
    return fake


def run_at(days_ago: float) -> Dict[str, Any]:
    return {"status": "COMPLETED", "url": DOWNLOAD, "runAt": iso(days_ago * 24)}


def test_managed_creates_the_report_once_gzipped_and_downloads_its_first_run(managed, tmp_path):
    managed.reports = []
    managed.last_run = None
    managed.runs_after_mutation = [None, {"status": "QUEUED", "url": None, "runAt": iso(0)},
                                   {"status": "IN_PROGRESS", "url": None, "runAt": iso(0)}, run_at(0)]
    assert issues.main() == 0, status(tmp_path)
    assert [m["name"] for m in managed.mutations] == ["CreateReport"]
    assert managed.mutations[0]["variables"]["input"] == {
        "name": "Paramify-Wiz-Issues", "type": "ISSUES", "projectId": "*", "compressionMethod": "GZIP",
        "issueParams": {"type": "DETAILED", "issueFilters": {"status": ["OPEN", "IN_PROGRESS", "RESOLVED"]}}}
    # Decompressed: the file is Wiz's CSV, byte for byte, and no temporary file is left.
    assert files(tmp_path) == [ISSUES_OUT]
    assert (tmp_path / "issue-reports" / ISSUES_OUT).read_bytes() == ISSUES_CSV
    assert "headers" not in managed.downloads[0]


def test_managed_project_id_scopes_the_created_report(managed, tmp_path, monkeypatch):
    managed.reports, managed.last_run, managed.runs_after_mutation = [], None, [run_at(0)]
    monkeypatch.setenv("WIZ_PROJECT_ID", PROJECT)
    assert issues.main() == 0
    assert managed.mutations[0]["variables"]["input"]["projectId"] == PROJECT


def test_managed_reuses_a_full_run_inside_the_weekly_window(managed, tmp_path):
    managed.last_run = run_at(3)
    assert issues.main() == 0
    assert managed.mutations == []                      # no second full pull this week
    assert (tmp_path / "issue-reports" / ISSUES_OUT).read_bytes() == ISSUES_CSV


def test_managed_reruns_the_same_report_once_the_week_is_up(managed, tmp_path):
    old = run_at(8)
    managed.last_run = old
    # Wiz can keep showing the old completed run for a moment after a rerun.
    managed.runs_after_mutation = [old, {"status": "IN_PROGRESS", "url": None, "runAt": iso(0)}, run_at(0)]
    assert issues.main() == 0
    assert managed.mutations == [{"name": "RerunReport", "variables": {"reportId": "rep-1"}}]
    assert len(managed.reports) == 1                    # rerun, never a second report
    assert len(managed.downloads) == 1


@pytest.mark.parametrize("run_status", ["FAILED", "EXPIRED"])
def test_managed_reruns_a_failed_or_expired_run_even_inside_the_window(managed, tmp_path, run_status):
    managed.last_run = {"status": run_status, "url": None, "runAt": iso(24)}
    managed.runs_after_mutation = [run_at(0)]
    assert issues.main() == 0
    assert [m["name"] for m in managed.mutations] == ["RerunReport"]


def test_managed_waits_for_a_run_already_in_progress_without_stacking_another(managed, tmp_path):
    managed.last_run = {"status": "IN_PROGRESS", "url": None, "runAt": iso(0)}
    seen = {"n": 0}
    real = managed.post

    def finishes_on_third_look(url, data=None, json=None, headers=None, timeout=None, allow_redirects=True):
        if url == API and "ReportDownloadUrl" in json["query"]:
            seen["n"] += 1
            if seen["n"] == 3:
                managed.last_run = run_at(0)
        return real(url, data=data, json=json, headers=headers, timeout=timeout, allow_redirects=allow_redirects)

    wiz_client.requests.post = finishes_on_third_look
    assert issues.main() == 0
    assert managed.mutations == []


def test_managed_run_that_fails_reports_wiz_reason_and_writes_nothing(managed, tmp_path):
    managed.last_run = run_at(9)
    managed.runs_after_mutation = [{"status": "FAILED", "url": None, "runAt": iso(0)}]
    assert issues.main() == 1
    assert files(tmp_path) == [] and managed.downloads == []
    assert "Reached Queue Limit" in status(tmp_path)["error"]


def test_managed_run_still_generating_at_the_deadline_is_not_downloaded(managed, tmp_path, monkeypatch):
    managed.last_run = run_at(9)
    managed.runs_after_mutation = [{"status": "IN_PROGRESS", "url": None, "runAt": iso(0)}]
    monkeypatch.setenv("WIZ_REPORT_WAIT_SECONDS", "0.000001")
    assert issues.main() == 1
    assert managed.downloads == [] and "did not finish" in status(tmp_path)["error"]


@pytest.mark.parametrize("value", ["1", "6.9", "0", "weekly"])
def test_managed_full_pull_more_often_than_weekly_is_refused_before_any_call(managed, tmp_path, monkeypatch, value):
    monkeypatch.setenv("WIZ_FULL_SYNC_INTERVAL_DAYS", value)
    assert issues.main() == 1
    assert status(tmp_path)["code"] == "bad_config"
    assert managed.queries == [] and managed.mutations == []


def test_managed_longer_interval_is_allowed(managed, tmp_path, monkeypatch):
    managed.last_run = run_at(10)
    monkeypatch.setenv("WIZ_FULL_SYNC_INTERVAL_DAYS", "30")
    assert issues.main() == 0
    assert managed.mutations == []


def test_managed_missing_create_scope_names_the_scopes(managed, tmp_path):
    managed.reports, managed.last_run = [], None
    managed.errors["CreateReport"] = "You are not authorized to perform this action"
    assert issues.main() == 1
    assert status(tmp_path)["code"] == "not_authorized"
    assert "create:reports" in status(tmp_path)["error"] and "manage_report=false" in status(tmp_path)["error"]


def test_managed_create_is_sent_once_even_when_wiz_answers_with_a_server_error(managed, tmp_path):
    # A retried CreateReport could leave two reports in the customer's tenant.
    managed.reports, managed.last_run = [], None
    managed.mutation_status = 503
    assert issues.main() == 1
    assert len(managed.mutations) == 1 and files(tmp_path) == []


def test_managed_truncated_gzip_download_leaves_no_file(managed, tmp_path):
    managed.last_run = run_at(1)
    managed.download = Resp(200, content=GZIPPED[:-8])
    assert issues.main() == 1
    assert files(tmp_path) == []
    assert "GZIP" in status(tmp_path)["error"]


def test_managed_report_that_is_not_gzipped_is_still_downloaded(managed, tmp_path):
    # A report made by hand before the fetcher managed it.
    managed.last_run = run_at(1)
    managed.download = Resp(200, content=ISSUES_CSV)
    assert issues.main() == 0
    assert (tmp_path / "issue-reports" / ISSUES_OUT).read_bytes() == ISSUES_CSV


@pytest.mark.parametrize("content", [GZIPPED, ISSUES_CSV], ids=["gzipped", "plain"])
def test_managed_report_larger_than_the_cap_leaves_no_file(managed, tmp_path, monkeypatch, content):
    # The cap holds before and after decompression, so neither form fills the disk.
    monkeypatch.setattr(wiz_reports, "MAX_REPORT_BYTES", len(ISSUES_CSV) - 1)
    managed.last_run = run_at(1)
    managed.download = Resp(200, content=content)
    assert issues.main() == 1
    assert files(tmp_path) == []
    assert "larger than" in status(tmp_path)["error"]


def test_manage_report_must_be_true_or_false(fake, tmp_path, monkeypatch):
    monkeypatch.setenv("WIZ_MANAGE_REPORT", "sometimes")
    assert issues.main() == 1
    assert status(tmp_path)["code"] == "bad_config" and fake.queries == []


def test_unmanaged_report_gzipped_in_wiz_is_decompressed_too(fake, tmp_path):
    fake.download = Resp(200, content=GZIPPED)
    assert issues.main() == 0
    assert (tmp_path / "issue-reports" / ISSUES_OUT).read_bytes() == ISSUES_CSV
    assert fake.mutations == []


# --------------------------------------------------------------------------- shared client: WIN rules

def client():
    return wiz_client.WizClient(API, AUTH, "id", "s3cret", min_interval=0)


def test_client_sends_only_its_own_report_mutations(fake):
    c = client()
    with pytest.raises(ValueError):
        c.report_mutation("DeleteReport", {"reportId": "rep-1"})
    with pytest.raises(ValueError):
        c.graphql("x", wiz_client.REPORT_MUTATIONS["RerunReport"], {"reportId": "rep-1"})
    assert fake.mutations == []
    assert set(wiz_client.REPORT_MUTATIONS) == {"CreateReport", "RerunReport"}


def test_client_retries_a_mutation_only_when_wiz_did_not_act_on_it(fake):
    c = client()
    fake.mutation_status = 429                             # rate limited: not executed, safe to retry
    assert c.report_mutation("RerunReport", {"reportId": "rep-1"}) is None
    assert len(fake.mutations) == wiz_client.MAX_RETRIES + 1
    fake.mutations.clear()
    fake.mutation_status = 502                             # unknown outcome: never repeated
    assert c.report_mutation("RerunReport", {"reportId": "rep-1"}) is None
    assert len(fake.mutations) == 1


def test_client_mutation_is_not_repeated_after_a_dropped_connection(fake, monkeypatch):
    c = client()
    c.authenticate()
    calls = {"n": 0}

    def drops(url, **kwargs):
        calls["n"] += 1
        raise requests.exceptions.ConnectionError("reset")

    monkeypatch.setattr(wiz_client.requests, "post", drops)
    assert c.report_mutation("CreateReport", {"input": {}}) is None
    assert calls["n"] == 1


def test_auth_failure_shows_wiz_own_error_but_never_the_secret(fake, tmp_path, monkeypatch):
    real = fake.post

    def refused(url, data=None, json=None, headers=None, timeout=None, allow_redirects=True):
        if url == AUTH:
            return Resp(401, {"error": "access_denied", "error_description": "Unauthorized",
                              "echo": "client_secret=wrong"})
        return real(url, data=data, json=json, headers=headers, timeout=timeout, allow_redirects=allow_redirects)

    monkeypatch.setattr(wiz_client.requests, "post", refused)
    monkeypatch.setenv("WIZ_CLIENT_SECRET", "wrong")
    assert issues.main() == 1
    error = status(tmp_path)["error"]
    assert "Wiz said: access_denied: Unauthorized" in error and "wrong" not in error


def test_auth_error_field_that_reflects_the_secret_is_dropped(fake, monkeypatch):
    monkeypatch.setattr(wiz_client.requests, "post",
                        lambda url, **k: Resp(401, {"error": "invalid_client", "error_description": "bad s3cret"}))
    with pytest.raises(wiz_client.WizAuthError) as e:
        client().authenticate()
    assert "invalid_client" in str(e.value) and "s3cret" not in str(e.value)


def test_paginate_never_asks_for_fewer_than_the_win_minimum(fake):
    fake.vuln_count = 250
    fake.vuln_error_page = 2                               # page 2 fails at every size
    c = wiz_client.WizClient(API, AUTH, "id", "s3cret", min_interval=0, page_size=25)
    c.paginate("vulnerabilityFindings", vulns.VULNERABILITIES_QUERY, "vulnerabilityFindings",
               {"filterBy": {}}, min_page_size=wiz_client.WIN_MIN_PAGE_SIZE)
    assert c.api_failures                                  # the failure is kept, not hidden by a tiny page
    sizes = {int(q_first) for q_first in fake.page_sizes}
    assert sizes == {100}


# --------------------------------------------------------------------------- wiz_vulnerability_findings

VULN_OUT = "wiz_vulnerability_findings.csv"


def vuln_rows(tmp_path) -> List[Dict[str, str]]:
    text = (tmp_path / "issue-reports" / VULN_OUT).read_text(encoding="utf-8")
    return list(csv.DictReader(io.StringIO(text)))


def test_vulns_every_page_lands_in_the_legacy_columns(fake, tmp_path):
    fake.vuln_count = 250                                   # 3 pages of 100
    assert vulns.main() == 0
    assert files(tmp_path) == [VULN_OUT]
    rows = vuln_rows(tmp_path)
    assert len(rows) == 250
    assert rows[0]["ID"] == "vf-00000" and rows[-1]["ID"] == "vf-00249"
    assert list(rows[0]) == vulns.CSV_COLUMNS
    assert rows[0]["Asset Tags"] == '{"env": "prod"}'
    assert rows[0]["Asset IP Addresses"] == "10.0.0.1"


LEGACY_COLUMNS = vulns.CSV_COLUMNS[:-len(vulns.SLA_FIELDS)]


def vuln_page_queries(fake) -> List[str]:
    return [q for q in fake.queries if "VulnerabilityFindingsPage" in q]


def test_vulns_sla_columns_follow_the_legacy_columns(fake, tmp_path):
    fake.vuln_count = 3
    assert vulns.main() == 0
    rows = vuln_rows(tmp_path)
    assert list(rows[0])[:len(LEGACY_COLUMNS)] == LEGACY_COLUMNS
    assert LEGACY_COLUMNS[-1] == "Asset IP Addresses"
    assert rows[0]["Is Internet Reachable"] == "True"
    assert rows[0]["Internet Reachable Reason"] == "ASSET_ACCESSIBLE_FROM_INTERNET"
    assert rows[0]["Asset Has Limited Internet Exposure"] == "True"
    assert rows[0]["CISA SSVC Automatable"] == "False"
    assert rows[0]["CISA SSVC Technical Impact"] == "PARTIAL"
    assert rows[0]["CISA KEV Due Date"] == ""                # null is blank, not "None"
    assert rows[0]["Attack Vector"] == "NETWORK"
    q = vuln_page_queries(fake)[0]
    assert "isInternetReachable" in q and "hasLimitedInternetExposure" in q


def test_vulns_sla_field_missing_from_schema_is_blank_not_queried(fake, tmp_path):
    fake.vuln_count = 3
    fake.schema["VulnerabilityFinding"].remove("reachability")
    assert vulns.main() == 0
    assert "reachability" not in vuln_page_queries(fake)[0]
    rows = vuln_rows(tmp_path)
    assert rows[0]["Code Reachability"] == ""
    assert rows[0]["Is Internet Reachable"] == "True"


def test_vulns_unreadable_schema_sends_the_legacy_query_unchanged(fake, tmp_path):
    fake.vuln_count = 3
    fake.introspection_error = True
    assert vulns.main() == 0
    assert vuln_page_queries(fake)[0] == vulns.VULNERABILITIES_QUERY
    rows = vuln_rows(tmp_path)
    assert list(rows[0]) == vulns.CSV_COLUMNS
    assert all(rows[0][column] == "" for _, _, column in vulns.SLA_FIELDS)


def test_vulns_missing_cursor_fails_with_no_file(fake, tmp_path):
    fake.vuln_break_page = 2                                # hasNextPage with no endCursor
    assert vulns.main() == 1
    assert files(tmp_path) == []
    assert status(tmp_path)["code"] == "partial_failure"
    assert "no report written" in status(tmp_path)["error"]


def test_vulns_graphql_error_midway_fails_with_no_file(fake, tmp_path):
    fake.vuln_error_page = 2
    assert vulns.main() == 1
    assert files(tmp_path) == []
    assert "after 100 findings" in status(tmp_path)["error"]


def test_vulns_zero_findings_is_refused_by_default(fake, tmp_path):
    fake.vuln_count = 0
    assert vulns.main() == 1
    assert files(tmp_path) == [] and status(tmp_path)["code"] == "partial_failure"


def test_vulns_allow_empty_writes_a_header_only_file(fake, tmp_path, monkeypatch):
    fake.vuln_count = 0
    monkeypatch.setenv("WIZ_ALLOW_EMPTY", "true")
    assert vulns.main() == 0
    lines = (tmp_path / "issue-reports" / VULN_OUT).read_text().splitlines()
    assert len(lines) == 1 and lines[0].startswith("ID,Name,")


@pytest.mark.parametrize("project, sent", [("", {}), ("*", {}), (PROJECT, {"projectId": [PROJECT]})])
def test_vulns_project_filter_rides_every_page(fake, tmp_path, monkeypatch, project, sent):
    if project:
        monkeypatch.setenv("WIZ_PROJECT_ID", project)
    assert vulns.main() == 0
    assert len(fake.vuln_filters) == 3
    assert all(f == sent for f in fake.vuln_filters)


def test_vulns_unverified_filter_field_is_flagged_in_source():
    assert "UNVERIFIED against real Wiz schema" in (WIZ / "vulnerability_findings" / "fetcher.py").read_text()


def test_vulns_missing_endpoint_fails_before_any_request(fake, tmp_path, monkeypatch):
    monkeypatch.delenv("WIZ_API_ENDPOINT_URL")
    assert vulns.main() == 1
    assert status(tmp_path)["code"] == "bad_config" and fake.queries == []
