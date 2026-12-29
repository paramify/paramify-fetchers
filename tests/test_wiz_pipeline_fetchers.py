"""wiz_issues_report and wiz_vulnerability_findings: read-only issue reports.

Mocks only the HTTP boundary (requests.post in the shared Wiz client, and
requests.get for the report download), so the real client, its read-only
guard, paging and failure tracking all run.
"""

from __future__ import annotations

import csv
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
        self.vuln_tags = None   # i -> asset tags map, to vary tags by finding
        self.queries: List[str] = []
        # Introspection answers: type -> field names, or None for "no such type".
        self.schema: Dict[str, Optional[List[str]]] = {
            t: sorted({name for tt, name, _ in vulns.SLA_FIELDS if tt == t}) for t in
            {t for t, _, _ in vulns.SLA_FIELDS}}
        self.introspection_error = False

    def post(self, url, data=None, json=None, headers=None, timeout=None, allow_redirects=True):
        if url == AUTH:
            if (data or {}).get("client_secret") != "s3cret":
                return Resp(401, {"error": "invalid_client"})
            return Resp(200, {"access_token": "tok", "expires_in": 900})
        assert url == API
        q = json["query"]
        # Read-only: every document this category sends is a query.
        assert q.lstrip().startswith(("query ", "{ __type"))
        self.queries.append(q)
        v = json.get("variables") or {}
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
            nodes = [{**r, "type": {"id": "ISSUES"}} for r in self.reports if v["search"] in r["name"]]
            return Resp(200, {"data": {"reports": {"nodes": nodes}}})
        if "ReportDownloadUrl" in q:
            if self.report_missing:
                return Resp(200, {"data": {"report": None}})
            return Resp(200, {"data": {"report": {"lastRun": self.last_run}}})
        if "VulnerabilityFindingsPage" in q:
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
                "nodes": [selected(self._vuln(i), q) for i in range(start, end)],
                "pageInfo": {"hasNextPage": more, "endCursor": cursor}}}})
        raise AssertionError(f"unexpected query: {q[:60]}")

    def _vuln(self, i: int) -> dict:
        node = vuln_node(i)
        if self.vuln_tags is not None:
            node["vulnerableAsset"]["tags"] = self.vuln_tags(i)
        return node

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


# --------------------------------------------------------------------------- wiz_vulnerability_findings

VULN_OUT = "wiz_vulnerability_findings.csv"


def notice(capsys) -> List[str]:
    """The stdout lines `paramify run` shows."""
    return [line for line in capsys.readouterr().out.splitlines() if line.startswith("NOTICE: ")]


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


@pytest.mark.parametrize("project, sent", [("", {}), ("*", {}),
                                           (PROJECT, {"projectIdV2": {"equals": [PROJECT]}})])
def test_vulns_project_filter_rides_every_page(fake, tmp_path, monkeypatch, project, sent):
    if project:
        monkeypatch.setenv("WIZ_PROJECT_ID", project)
    assert vulns.main() == 0
    assert len(fake.vuln_filters) == 3
    assert all(f == sent for f in fake.vuln_filters)


def test_vulns_inclusions_are_sent_to_wiz_with_case_kept(fake, tmp_path, monkeypatch):
    monkeypatch.setenv("WIZ_FINDING_TAG_INCLUSIONS", "tag:env=prod,tag:Data-Tier=T1")
    fake.vuln_tags = lambda i: {"env": "prod", "Data-Tier": "T1"}
    assert vulns.main() == 0
    sent = {"assetTags": {"containsAny": [{"key": "env", "value": "prod"},
                                          {"key": "Data-Tier", "value": "T1"}]}}
    assert len(fake.vuln_filters) == 3 and all(f == sent for f in fake.vuln_filters)
    assert len(vuln_rows(tmp_path)) == 250


def test_vulns_exclusions_inclusions_and_project_combine_in_one_filter(fake, tmp_path, monkeypatch):
    monkeypatch.setenv("WIZ_PROJECT_ID", PROJECT)
    monkeypatch.setenv("WIZ_FINDING_TAG_INCLUSIONS", "tag:env=prod")
    monkeypatch.setenv("WIZ_FINDING_TAG_EXCLUSIONS", 'tag:"Cost Center"="R&D, lab"')
    assert vulns.main() == 0
    assert fake.vuln_filters[0] == {
        "projectIdV2": {"equals": [PROJECT]},
        "assetTags": {"containsAny": [{"key": "env", "value": "prod"}],
                      "doesNotContainAny": [{"key": "Cost Center", "value": "R&D, lab"}]}}


def test_vulns_recheck_drops_rows_with_an_excluded_tag(fake, tmp_path, monkeypatch, capsys):
    # The fake does not filter, as a Wiz that matched differently would not.
    monkeypatch.setenv("WIZ_FINDING_TAG_INCLUSIONS", "tag:env=prod")
    monkeypatch.setenv("WIZ_FINDING_TAG_EXCLUSIONS", "tag:Team=LAB")          # case differs: still left out
    fake.vuln_tags = lambda i: {"env": "prod", "team": "lab"} if i % 10 == 0 else {"env": "prod"}
    assert vulns.main() == 0
    rows = vuln_rows(tmp_path)
    assert len(rows) == 225
    assert all(json.loads(r["Asset Tags"]) == {"env": "prod"} for r in rows)
    assert notice(capsys) == ["NOTICE: Wiz tag scope: 225 of 250 findings kept, 25 left out for an excluded tag"]


@pytest.mark.parametrize("allow_empty", ["", "true"])
@pytest.mark.parametrize("outside", [1, 250])
def test_vulns_row_matching_no_inclusion_fails_the_run_with_no_file(fake, tmp_path, monkeypatch, outside, allow_empty):
    # Wiz and the row disagree: a file without the row would close its finding as fixed.
    monkeypatch.setenv("WIZ_FINDING_TAG_INCLUSIONS", "tag:env=prod")
    monkeypatch.setenv("WIZ_ALLOW_EMPTY", allow_empty)
    fake.vuln_tags = lambda i: {"env": "dev"} if i < outside else {"env": "prod"}
    assert vulns.main() == 1
    assert status(tmp_path)["code"] == "partial_failure"
    assert f"{outside} of 250 findings" in status(tmp_path)["error"]
    assert files(tmp_path) == []


def test_vulns_ignores_the_inventorys_scope(fake, monkeypatch):
    monkeypatch.setenv("WIZ_RESOURCE_INCLUSIONS", "tag:Boundary,tag:env=prod*")
    monkeypatch.setenv("WIZ_RESOURCE_EXCLUSIONS", "tag:env=dev")
    assert vulns.main() == 0
    assert all(f == {} for f in fake.vuln_filters)


def test_vulns_wiz_wide_lists_reach_only_the_inventory():
    """A list under platforms.wiz.config goes to each fetcher that declares its name, and `manifest exclude wiz` to
    the one exclusion list that takes the pattern. Neither may reach the findings, whose matching is stricter."""
    from framework import api
    from framework.config_loader import discover_fetchers, discover_platforms

    root = WIZ.parent.parent
    fetchers, platforms = discover_fetchers(root), discover_platforms(root)
    schema = fetchers["wiz_vulnerability_findings"].config_schema
    assert not {n for n, d in schema.items() if d.type == "patterns"} & set(fetchers["wiz_inventory"].config_schema)
    where, fields, mixed = api.pattern_fields("wiz", fetchers, platforms)
    assert (where, set(fields), mixed) == ("platform", {"resource_exclusions"}, [])
    assert api.pick_pattern_field(fields, "tag:env=dev", None) == "resource_exclusions"
    for name in ("finding_tag_inclusions", "finding_tag_exclusions"):
        assert schema[name].globs is False       # so validate refuses a wildcard before the run


@pytest.mark.parametrize("tags", [None, {}])
def test_vulns_row_with_no_asset_tags_is_kept_on_wiz_filter_alone(fake, tmp_path, monkeypatch, capsys, tags):
    # Wiz matched it; the row shows nothing to check, and a dropped finding reads as fixed.
    monkeypatch.setenv("WIZ_FINDING_TAG_INCLUSIONS", "tag:env=prod")
    monkeypatch.setenv("WIZ_FINDING_TAG_EXCLUSIONS", "tag:team=lab")
    fake.vuln_count = 10
    fake.vuln_tags = lambda i: tags if i < 4 else {"env": "prod"}
    assert vulns.main() == 0
    assert len(vuln_rows(tmp_path)) == 10
    assert "4 kept have no asset tags to check" in notice(capsys)[0]


def test_vulns_patterns_differing_only_in_case_are_both_sent(fake, tmp_path, monkeypatch):
    monkeypatch.setenv("WIZ_FINDING_TAG_INCLUSIONS", "tag:env=prod,tag:Env=PROD,tag:env=prod")
    fake.vuln_tags = lambda i: {"env": "prod"} if i % 2 else {"Env": "PROD"}
    assert vulns.main() == 0
    assert fake.vuln_filters[0] == {"assetTags": {"containsAny": [
        {"key": "env", "value": "prod"}, {"key": "Env", "value": "PROD"}]}}


@pytest.mark.parametrize("tags", [
    {"env": "prod"},
    # Wiz returned the asset for env=prod. Its other tag differs in case, so Wiz's filter missed every asset that
    # carries only that one.
    {"env": "prod", "Boundary": "FedRAMP"},
])
def test_vulns_inclusion_no_finding_matches_fails_the_run_with_no_file(fake, tmp_path, monkeypatch, capsys, tags):
    monkeypatch.setenv("WIZ_FINDING_TAG_INCLUSIONS", "tag:env=prod,tag:Boundary=fedramp")
    fake.vuln_tags = lambda i: tags
    assert vulns.main() == 1
    assert status(tmp_path)["code"] == "partial_failure"
    assert status(tmp_path)["error"].startswith("no finding matches tag:Boundary=fedramp;")
    assert files(tmp_path) == []
    assert notice(capsys)[0].endswith("; no finding matches tag:Boundary=fedramp")


def test_vulns_allow_empty_accepts_an_inclusion_no_finding_matches(fake, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("WIZ_FINDING_TAG_INCLUSIONS", "tag:env=prod,tag:Data-Tier=T1")
    monkeypatch.setenv("WIZ_ALLOW_EMPTY", "true")
    assert vulns.main() == 0
    assert len(vuln_rows(tmp_path)) == 250
    assert "no finding matches tag:Data-Tier=T1" in notice(capsys)[0]


def test_vulns_an_inclusion_found_only_on_excluded_assets_still_matched(fake, tmp_path, monkeypatch):
    monkeypatch.setenv("WIZ_FINDING_TAG_INCLUSIONS", "tag:env=prod,tag:tier=t1")
    monkeypatch.setenv("WIZ_FINDING_TAG_EXCLUSIONS", "tag:team=lab")
    fake.vuln_tags = lambda i: {"tier": "t1", "Team": "Lab"} if i == 0 else {"env": "prod"}
    assert vulns.main() == 0
    assert len(vuln_rows(tmp_path)) == 249


def test_vulns_no_tag_scope_prints_no_notice(fake, capsys):
    assert vulns.main() == 0
    assert notice(capsys) == []


@pytest.mark.parametrize("by_reference", [False, True])
@pytest.mark.parametrize("field", ["finding_tag_inclusions", "finding_tag_exclusions"])
def test_vulns_framework_hands_over_both_spellings_of_a_tag(monkeypatch, field, by_reference):
    """Wiz matches with case, so assets tagged Environment=PRD and environment=prd need both patterns."""
    from framework import patterns
    from framework.config_loader import discover_fetchers
    from framework.contract import ManifestEntry
    from framework.runner.executor import merged_config

    fetcher = discover_fetchers(WIZ.parent.parent)["wiz_vulnerability_findings"]

    def resolve(*tags):
        monkeypatch.setenv("MY_TAGS", ",".join(tags))
        value = "${env:MY_TAGS}" if by_reference else list(tags)
        return merged_config(fetcher, None, None, ManifestEntry(use=fetcher.name, config={field: value}))

    both = ("tag:Environment=PRD", "tag:environment=prd")
    assert field not in resolve(*both).errors
    assert patterns.to_env(resolve(*both).values[field]) == ",".join(both)
    assert "'tag:Environment=PRD' is listed twice" in resolve(*both, both[0]).errors[field]


def test_vulns_inclusion_that_matches_nothing_is_refused_as_empty(fake, tmp_path, monkeypatch):
    monkeypatch.setenv("WIZ_FINDING_TAG_INCLUSIONS", "tag:env=staging")
    fake.vuln_count = 0                                       # as Wiz answers a pattern that matches nothing
    assert vulns.main() == 1
    assert files(tmp_path) == [] and status(tmp_path)["code"] == "partial_failure"
    assert "with case" in status(tmp_path)["error"]


def test_vulns_zero_findings_without_patterns_has_no_case_hint(fake, tmp_path):
    fake.vuln_count = 0
    assert vulns.main() == 1
    assert "with case" not in status(tmp_path)["error"]


@pytest.mark.parametrize("env, value, says", [
    ("WIZ_FINDING_TAG_INCLUSIONS", "env=prod", "is not a tag pattern"),
    ("WIZ_FINDING_TAG_INCLUSIONS", "tag:env", "without a value"),
    ("WIZ_FINDING_TAG_INCLUSIONS", "tag:env=", "without a value"),
    ("WIZ_FINDING_TAG_INCLUSIONS", "tag:=prod", "is not a tag pattern"),
    ("WIZ_FINDING_TAG_INCLUSIONS", "['tag:env=prod', 'tag:a=b']", "is not a tag pattern"),
    ("WIZ_FINDING_TAG_INCLUSIONS", "tag:env=prod*", "glob"),
    ("WIZ_FINDING_TAG_EXCLUSIONS", 'tag:"Cost Center=lab', "is not a tag pattern"),
])
def test_vulns_bad_pattern_fails_before_any_request(fake, tmp_path, monkeypatch, env, value, says):
    monkeypatch.setenv(env, value)
    assert vulns.main() == 1
    assert status(tmp_path)["code"] == "bad_config" and says in status(tmp_path)["error"]
    assert fake.queries == [] and files(tmp_path) == []


def test_vulns_no_patterns_sends_the_legacy_empty_filter(fake, tmp_path, monkeypatch):
    monkeypatch.setenv("WIZ_FINDING_TAG_INCLUSIONS", " , ")
    assert vulns.main() == 0
    assert all(f == {} for f in fake.vuln_filters)


def test_vulns_missing_endpoint_fails_before_any_request(fake, tmp_path, monkeypatch):
    monkeypatch.delenv("WIZ_API_ENDPOINT_URL")
    assert vulns.main() == 1
    assert status(tmp_path)["code"] == "bad_config" and fake.queries == []
