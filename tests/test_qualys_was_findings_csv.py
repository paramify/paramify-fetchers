"""Synthetic HTTP-boundary tests for qualys_was_findings_csv."""

from __future__ import annotations

import csv
import importlib.util
import io
import json
import logging
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
QUALYS = ROOT / "fetchers/qualys"
sys.path.insert(0, str(QUALYS / "_shared"))
import qualys_was as qw  # noqa: E402

spec = importlib.util.spec_from_file_location("qualys_was_findings_csv_test", QUALYS / "was_findings_csv/fetcher.py")
wc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wc)

BASE = "https://qualysapi.qualys.com"
# The download's 50 columns, written out so a change to COLUMNS cannot change them too.
HEADER = (
    "Status,QID,Finding Type,Name/Title,Group,Last Detected,Age,Severity,Web Application,URL,QDS,"
    "Time to remediate,Application Type,CISA Known Exploits,CISA KEV Due Date,CISA KEV Added Date,Comment,"
    "Criticality,Customer ID,CVE IDs,CWE IDs,First Detection Date,Fixed Date,Group Title,ID,Ignored By,"
    "Ignored Comment,Ignored Date,Ignored Reactivate Date,Ignored Reason,Is Found,Is Ignored,"
    "Last Tested Date,OWASP Top Ten,OWASP API Top Ten,Parameter,Parameter Type,Reference Number,"
    "Retest Status,Serial Number,Code,Original Severity,Times Detected,Type Detected,Updated,Update Reason,"
    "UUID,History ID,Endpoint ID,Is Custom Vulnerability"
)


def finding(fid=1, qid=150001, **fields):
    """A finding as the search returns it: no group."""
    return {
        "id": fid, "uniqueId": f"00000000-0000-0000-0000-{fid:012d}", "qid": qid, "detectionScore": 40,
        "name": "Example weakness", "type": "VULNERABILITY", "potential": "false", "findingType": "QUALYS",
        "cwe": {"count": 2, "list": [88, 79]},
        "owasp": {"count": 1, "list": [{"OWASP": {"name": "A05: 2025 Injection", "url": "https://example.com", "code": 5}}]},
        "resultList": {"count": 1, "list": [{"Result": {}}]}, "severity": "3", "url": f"https://app.example.com/{fid}",
        "status": "ACTIVE", "firstDetectedDate": "2025-06-04T13:18:59Z", "lastDetectedDate": "2025-07-01T00:05:00Z",
        "lastTestedDate": "2025-07-02T12:00:00Z", "updatedDate": "2025-07-03T23:59:00Z", "timesDetected": 4,
        "webApp": {"id": 7, "name": "Example App", "url": "https://app.example.com"}, "isIgnored": "false", **fields,
    }


class Resp:
    def __init__(self, status=200, headers=None, **fields):
        self.status_code = status
        self.headers = headers or {}
        self._raw = json.dumps({"ServiceResponse": {"responseCode": "SUCCESS", **fields}}).encode()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def iter_content(self, _size):
        yield self._raw


class Qualys:
    """Answers count, search and get-one for `findings`; `groups` maps a QID, or a finding id, to its group code."""

    def __init__(self, findings, groups=None, gets=None):
        self.findings, self.groups = findings, {150001: "XSS"} if groups is None else groups
        self.gets = list(gets or [])
        self.posts, self.got, self.get_headers = [], [], []
        self.headers, self.auth = {}, None

    def post(self, url, data, **_kw):
        self.posts.append((url, json.loads(data)))
        if url.endswith(qw.COUNT):
            return Resp(count=len(self.findings))
        return Resp(count=len(self.findings), hasMoreRecords="false", data=[{"Finding": f} for f in self.findings])

    def get(self, url, headers=None, **_kw):
        assert url.startswith(BASE + qw.GET_ONE)
        fid = int(url.rsplit("/", 1)[1])
        self.got.append(fid)
        self.get_headers.append(headers)
        if self.gets:
            return self.gets.pop(0)
        one = dict(next(f for f in self.findings if f["id"] == fid))
        group = self.groups.get(fid, self.groups.get(one["qid"]))
        if group is not None:
            one["group"] = group
        return Resp(count=1, data=[{"Finding": one}])

    def close(self):
        pass


def run_main(tmp_path, monkeypatch, session, **env):
    """Run main() against `session`; the status file's record on failure, None on success."""
    out = tmp_path / "out"
    tmp_path.mkdir(exist_ok=True)
    before = list(out.iterdir()) if out.exists() else []
    status_file = tmp_path / "status.json"
    monkeypatch.setattr(qw.requests, "Session", lambda: session)
    for name in (*qw.HOST_LIMITS, "QUALYS_ALLOW_EMPTY", "QUALYS_PAGE_SIZE", "QUALYS_WAS_STATUSES",
                 "QUALYS_WAS_FINDING_TYPES", "QUALYS_WAS_INCLUDE_IGNORED", "QUALYS_WAS_TAG_IDS"):
        monkeypatch.delenv(name, raising=False)
    for key, val in {"QUALYS_API_URL": BASE, "QUALYS_USERNAME": "u", "QUALYS_PASSWORD": "p",
                     "EVIDENCE_DIR": str(out), "QUALYS_MIN_REQUEST_INTERVAL": "0", "QUALYS_RETRIES": "2",
                     "FETCHER_STATUS_FILE": str(status_file), **env}.items():
        monkeypatch.setenv(key, val)
    monkeypatch.setattr(qw.time, "sleep", lambda _s: None)
    if wc.main() == 0:
        return None
    assert (list(out.iterdir()) if out.exists() else []) == before, "a failed run left a file"
    return json.loads(status_file.read_text())


def report(tmp_path):
    return (tmp_path / "out" / wc.OUTPUT).read_bytes().decode("utf-8")


def rows(tmp_path):
    """Read the report as an intake preset does: the header is on line 12, columns go by name."""
    return list(csv.DictReader(io.StringIO(report(tmp_path).split("\n", 11)[11], newline="")))


def collected(tmp_path, monkeypatch, *findings, **env):
    groups = env.pop("groups", None)
    assert run_main(tmp_path, monkeypatch, Qualys(list(findings), groups), **env) is None
    return rows(tmp_path)


def test_layout_is_eleven_lines_then_the_header_on_line_twelve(tmp_path, monkeypatch):
    collected(tmp_path, monkeypatch, finding(1), finding(2))
    raw = (tmp_path / "out" / wc.OUTPUT).read_bytes()
    assert not raw.startswith(b"\xef\xbb\xbf") and b"\r" not in raw and raw.endswith(b"\n")
    lines = raw.decode().split("\n")
    assert lines[11] == HEADER
    assert all(line.strip() and "," not in line and '"' not in line for line in lines[:11])
    assert len(lines) == 11 + 1 + 2 + 1


def test_the_fifty_columns_are_in_the_download_order():
    assert wc.COLUMNS == HEADER.split(",")
    assert len(wc.COLUMNS) == len(set(wc.COLUMNS)) == 50
    assert {*wc.VALUES, *wc.DATES} < set(wc.COLUMNS)


def test_a_row_holds_the_api_values_and_leaves_the_rest_empty(tmp_path, monkeypatch):
    row, = collected(tmp_path, monkeypatch, finding(5, param="q", group="ignored in a search"))
    assert {k: v for k, v in row.items() if v} == {
        "Status": "ACTIVE", "QID": "150001", "Finding Type": "QUALYS", "Name/Title": "Example weakness",
        "Group": "Cross-Site Scripting", "Group Title": "XSS", "Last Detected": "01 Jul 2025 12:05 AM GMT",
        "Severity": "3", "Web Application": "Example App", "URL": "https://app.example.com/5", "QDS": "40",
        "First Detection Date": "04 Jun 2025 01:18 PM GMT", "ID": "5", "Is Ignored": "false",
        "Last Tested Date": "02 Jul 2025 12:00 PM GMT", "Original Severity": "3", "Parameter": "q", "Criticality": "MEDIUM", "Is Found": "true",
        "CWE IDs": "CWE-79,CWE-88", "OWASP Top Ten": "Injection", "Times Detected": "4",
        "Type Detected": "CONFIRMED_VULNERABILITY", "Updated": "03 Jul 2025 11:59 PM GMT",
        "UUID": "00000000-0000-0000-0000-000000000005",
    }


@pytest.mark.parametrize("name", ["=1+1", "+x", "-x", "@x", 'say "hi", twice', "two\nlines", "lone\rreturn", " padded ",
                                  "caf\u00e9 \u2028 x"])
def test_names_reach_the_file_exactly_as_qualys_gives_them(tmp_path, monkeypatch, name):
    row, = collected(tmp_path, monkeypatch, finding(name=name, webApp={"id": 7, "name": name}))
    assert row["Name/Title"] == row["Web Application"] == name


@pytest.mark.parametrize("code,group,title", [
    ("INFO", "Information Disclosure", "INFO"), ("PATH", "Path Disclosure", "PATH"),
    ("XSS", "Cross-Site Scripting", "XSS"), ("SQL", "SQL Injection", "SQL"),
    ("IG_DIAG", "Scan Diagnostics", "DIAG"), ("IG_WEAK", "Security Weaknesses", "WEAK"),
    ("IG-DIAG", "Scan Diagnostics", "DIAG"), ("IG-WEAK", "Security Weaknesses", "WEAK")])
def test_group_codes_become_the_names_in_the_download(tmp_path, monkeypatch, code, group, title):
    row, = collected(tmp_path, monkeypatch, finding(), groups={150001: code})
    assert (row["Group"], row["Group Title"]) == (group, title)


def test_one_finding_is_read_for_each_qid(tmp_path, monkeypatch):
    session = Qualys([finding(9, 150002), finding(3), finding(1), finding(4, 150002)], {150001: "XSS", 150002: "INFO"})
    assert run_main(tmp_path, monkeypatch, session) is None
    assert session.got == [1, 4]
    assert session.get_headers == [{"Content-Type": None}] * 2
    assert [(r["ID"], r["Group"]) for r in rows(tmp_path)] == [
        ("1", "Cross-Site Scripting"), ("3", "Cross-Site Scripting"),
        ("4", "Information Disclosure"), ("9", "Information Disclosure")]


def test_imported_findings_are_read_one_by_one_because_they_share_qid_0(tmp_path, monkeypatch):
    burp = [finding(1, 0, findingType="BURP"), finding(2, 0, findingType="BURP"), finding(3, 9, findingType="BUGCROWD"),
            finding(4, 9, findingType="BUGCROWD")]
    session = Qualys(burp, {1: "XSS", 2: "SQL", 3: "INFO", 4: "PATH"})
    assert run_main(tmp_path, monkeypatch, session) is None
    assert session.got == [1, 2, 3, 4]
    assert [r["Group Title"] for r in rows(tmp_path)] == ["XSS", "SQL", "INFO", "PATH"]


def test_qualys_findings_with_qid_0_are_read_one_by_one_too(tmp_path, monkeypatch):
    session = Qualys([finding(1, 0), finding(2, 0), finding(3, None)], {1: "XSS", 2: "SQL", 3: "INFO"})
    assert run_main(tmp_path, monkeypatch, session) is None
    assert session.got == [1, 2, 3]
    assert [r["Group Title"] for r in rows(tmp_path)] == ["XSS", "SQL", "INFO"]


def test_an_unknown_group_is_written_as_its_code_with_a_warning(tmp_path, monkeypatch, caplog):
    with caplog.at_level(logging.WARNING):
        row, = collected(tmp_path, monkeypatch, finding(), groups={150001: "SSN-US"})
    assert (row["Group"], row["Group Title"]) == ("SSN-US", "SSN-US")
    assert "SSN-US" in caplog.text


def test_a_qid_without_a_group_stays_empty_with_a_warning(tmp_path, monkeypatch, caplog):
    with caplog.at_level(logging.WARNING):
        first, second = collected(tmp_path, monkeypatch, finding(1), finding(2, 150002))
    assert first["Group"] == "Cross-Site Scripting"
    assert (second["Group"], second["Group Title"]) == ("", "")
    assert "no group for 1 of 2 QIDs" in caplog.text and "QID 150002" in caplog.text


def test_no_group_on_any_qid_fails(tmp_path, monkeypatch):
    status = run_main(tmp_path, monkeypatch, Qualys([finding(1), finding(2, 150002)], {}))
    assert status["code"] == "partial_failure" and "no group for any of 2 QIDs" in status["error"]


@pytest.mark.parametrize("groups", [{}, {3: "XSS"}])
def test_an_imported_finding_does_not_hide_that_no_qid_has_a_group(tmp_path, monkeypatch, groups):
    session = Qualys([finding(1), finding(2, 150002), finding(3, 0, findingType="BURP")], groups)
    status = run_main(tmp_path, monkeypatch, session)
    assert status["code"] == "partial_failure" and "no group for any of 2 QIDs" in status["error"]


@pytest.mark.parametrize("answers,code", [
    ([Resp(500)] * 3, "partial_failure"), ([Resp(401)], "auth_failed"), ([Resp(403)], "not_authorized"),
    ([Resp(404)], "partial_failure"), ([Resp(responseCode="NOT_FOUND")], "partial_failure"),
    ([Resp(responseCode="INVALID_CREDENTIALS")], "auth_failed"),
    ([Resp(429, headers={"Retry-After": "600"})], "rate_limited"),
    ([Resp(count=0)], "partial_failure"), ([Resp(count=0, data=[])], "partial_failure"),
    ([Resp(data=[{"Finding": {"id": 2, "qid": 150001, "group": "XSS"}}])], "partial_failure"),
    ([Resp(data=[{"Finding": {"id": 1, "qid": 150009, "group": "XSS"}}])], "partial_failure"),
])
def test_a_failed_group_read_fails_the_run_and_writes_nothing(tmp_path, monkeypatch, answers, code):
    session = Qualys([finding()], gets=answers)
    status = run_main(tmp_path, monkeypatch, session, QUALYS_ALLOW_EMPTY="true")
    assert status["code"] == code and "QID 150001" in status["error"]
    assert len(session.got) == len(answers)


def test_the_time_limit_is_the_timeout_in_the_contract():
    assert yaml.safe_load((QUALYS / "was_findings_csv/fetcher.yaml").read_text())["runtime"]["timeout"] == wc.TIMEOUT


@pytest.mark.parametrize("interval,reads", [("1", 6), ("2", 3), ("3", 2)])
def test_group_reads_that_cannot_finish_in_time_are_refused_before_the_first(tmp_path, monkeypatch, interval, reads):
    monkeypatch.setattr(wc, "TIMEOUT", 6)
    session = Qualys([finding(i, 0, findingType="BURP") for i in range(1, reads + 1)])
    status = run_main(tmp_path, monkeypatch, session, QUALYS_MIN_REQUEST_INTERVAL=interval)
    assert status["code"] == "bad_config" and session.got == []
    assert f"the group of {reads} findings takes at least 6 seconds with min_request_interval {interval}," in status["error"]
    settings = yaml.safe_load((QUALYS / "was_findings_csv/fetcher.yaml").read_text())["config_schema"]
    platform = yaml.safe_load((ROOT / "fetchers/_categories/qualys.yaml").read_text())["config_schema"]
    for name in ("statuses", "finding_types", "webapp_tag_ids", "min_request_interval"):
        assert name in status["error"] and name in {**settings, **platform}


@pytest.mark.parametrize("interval,findings", [
    ("1", [finding(i, 0, findingType="BURP") for i in range(1, 6)]), ("0", [finding(i, 0) for i in range(1, 9)]),
    ("1", [finding(i) for i in range(1, 9)])])
def test_group_reads_that_fit_in_the_time_go_ahead(tmp_path, monkeypatch, interval, findings):
    monkeypatch.setattr(wc, "TIMEOUT", 6)
    session = Qualys(findings, {i: "XSS" for i in range(1, 9)})
    assert run_main(tmp_path, monkeypatch, session, QUALYS_MIN_REQUEST_INTERVAL=interval) is None
    assert len(rows(tmp_path)) == len(findings)


def test_a_rate_limited_group_read_is_retried_after_the_wait_qualys_asks_for(tmp_path, monkeypatch):
    sleeps = []
    session = Qualys([finding()], gets=[Resp(429, headers={"Retry-After": "17"})])
    client = qw.WasClient(BASE, "u", "p", session=session, interval=0, sleep=sleeps.append)
    assert wc.read_groups(client, [finding()]) == {"QID 150001": "XSS"}
    assert 17 in sleeps and session.got == [1, 1]


@pytest.mark.parametrize("raw,written", [("true", "true"), ("false", "false"), (True, "true"), ("TRUE", "true")])
def test_is_ignored_is_lower_case(tmp_path, monkeypatch, raw, written):
    row, = collected(tmp_path, monkeypatch, finding(isIgnored=raw, ignoredComment="ok", ignoredDate="2025-08-09T10:11:12Z",
                                                   ignoredReason="RISK_ACCEPTED"))
    assert row["Is Ignored"] == written
    assert (row["Ignored Comment"], row["Ignored Date"], row["Ignored Reason"]) == (
        "ok", "09 Aug 2025 10:11 AM GMT", "RISK_ACCEPTED")


def test_ignored_findings_can_be_left_out_and_cost_no_group_read(tmp_path, monkeypatch):
    session = Qualys([finding(1), finding(2, 150002, isIgnored="true")])
    assert run_main(tmp_path, monkeypatch, session, QUALYS_WAS_INCLUDE_IGNORED="false") is None
    assert [r["ID"] for r in rows(tmp_path)] == ["1"] and session.got == [1]
    assert "Findings read from Qualys: 2\n" in report(tmp_path) and "Findings in this file: 1\n" in report(tmp_path)


def test_fixed_date_is_written_for_fixed_findings_only(tmp_path, monkeypatch):
    fixed, reopened = collected(
        tmp_path, monkeypatch, finding(1, status="FIXED", fixedDate="2025-09-01T08:00:00Z"),
        finding(2, status="REOPENED", fixedDate="2025-09-01T08:00:00Z"), QUALYS_WAS_STATUSES="FIXED,REOPENED")
    assert fixed["Fixed Date"] == "01 Sep 2025 08:00 AM GMT"
    assert reopened["Fixed Date"] == ""


def test_a_fixed_finding_without_a_date_is_refused_before_any_group_read(tmp_path, monkeypatch):
    session = Qualys([finding(1), finding(2, status="FIXED")])
    status = run_main(tmp_path, monkeypatch, session, QUALYS_WAS_STATUSES="ACTIVE,FIXED")
    assert status["code"] == "bad_config" and "take FIXED out of statuses" in status["error"]
    assert session.got == []


@pytest.mark.parametrize("field,value", [
    ("name", None), ("name", " "), ("isIgnored", None), ("isIgnored", "maybe"), ("severity", None), ("severity", "0"),
    ("severity", "High"), ("webApp", None), ("webApp", {"id": 7}), ("url", {"a": 1}), ("cwe", [79]), ("cwe", {"list": ["x"]}), ("owasp", "x"), ("firstDetectedDate", "yesterday"),
    ("firstDetectedDate", "2025-06-04"), ("firstDetectedDate", "2025-06-04T13:18:00")])
def test_a_value_the_preset_cannot_use_fails_the_run(tmp_path, monkeypatch, field, value):
    session = Qualys([finding(42, **{field: value})])
    status = run_main(tmp_path, monkeypatch, session)
    assert status["code"] == "partial_failure" and "finding 42" in status["error"]
    assert session.got == []


@pytest.mark.parametrize("raw,written", [
    ("2025-01-02T00:00:00Z", "02 Jan 2025 12:00 AM GMT"), ("2025-12-31T12:00:59Z", "31 Dec 2025 12:00 PM GMT"),
    ("2025-06-04T09:18:00-04:00", "04 Jun 2025 01:18 PM GMT"), ("2025-06-04T13:18:00.123Z", "04 Jun 2025 01:18 PM GMT")])
def test_dates_follow_the_download_in_utc(raw, written):
    assert wc.date_text({"id": 1, "d": raw}, "d") == written


@pytest.mark.parametrize("fields,written", [
    ({"potential": "true"}, "POTENTIAL_VULNERABILITY"), ({"potential": "false"}, "CONFIRMED_VULNERABILITY"),
    ({"potential": None}, ""), ({"type": "INFORMATION_GATHERED"}, "INFORMATION_GATHERED"), ({"type": "SENSITIVE_CONTENT"}, "")])
def test_type_detected_uses_the_words_of_the_download(fields, written):
    assert wc.type_detected(finding(**fields)) == written


@pytest.mark.parametrize("cwe,written", [
    (None, ""), ({"count": 0}, ""), ({"count": 1, "list": [79]}, "CWE-79"), ({"list": [1021, 88, 79]}, "CWE-79,CWE-88,CWE-1021")])
def test_cwe_ids_are_in_number_order(cwe, written):
    assert wc.cwe_ids(finding(cwe=cwe)) == written


@pytest.mark.parametrize("names,written", [
    ([], ""), (["A03: 2025 Software Supply Chain Failures"], "Software Supply Chain Failures"),
    (["Cross-Site Scripting (XSS)"], "Cross-Site Scripting (XSS)"), (["A01: 2025 One", "A02: 2025 Two"], "")])
def test_owasp_name_loses_its_number_and_year(names, written):
    assert wc.owasp_name(finding(owasp={"list": [{"OWASP": {"name": name}} for name in names]})) == written


@pytest.mark.parametrize("user,written", [
    (None, ""), ({"id": 1, "username": "example_ab", "firstName": "Alex", "lastName": "Example"}, "Alex Example (example_ab)"),
    ({"id": 1, "username": "example_ab"}, "")])
def test_ignored_by_is_a_name_and_a_login(user, written):
    assert wc.ignored_by(finding(ignoredBy=user)) == written


def test_original_severity_is_the_edited_one_or_the_severity(tmp_path, monkeypatch):
    edited, plain = collected(tmp_path, monkeypatch, finding(1, severity="2", originalSeverity="5"), finding(2, severity="2"))
    assert (edited["Severity"], edited["Original Severity"]) == ("2", "5")
    assert (plain["Severity"], plain["Original Severity"]) == ("2", "2")


@pytest.mark.parametrize("severity,written", [("1", "LOW"), ("2", "LOW"), ("3", "MEDIUM"), ("4", ""), ("5", "HIGH")])
def test_criticality_follows_the_severity_and_is_empty_for_4(severity, written):
    assert wc.row(finding(severity=severity))["Criticality"] == written


@pytest.mark.parametrize("status,written", [("NEW", "true"), ("ACTIVE", "true"), ("REOPENED", "true"), ("FIXED", "false"),
                                            ("PROTECTED", ""), (None, "")])
def test_is_found_follows_the_status_and_is_empty_for_protected(status, written):
    assert wc.row(finding(status=status))["Is Found"] == written


def test_empty_criticality_and_is_found_are_counted_in_one_warning_each(tmp_path, monkeypatch, caplog):
    with caplog.at_level(logging.WARNING):
        collected(tmp_path, monkeypatch, finding(1, severity="4"), finding(2, severity="4", status="PROTECTED"),
                  finding(3, status="PROTECTED"), finding(4, status=None), finding(5, status="PAUSED"), finding(6))
    assert [r.getMessage() for r in caplog.records] == [
        "Criticality is empty for 2 finding(s), because the download's value is not known for Severity 4 (2)",
        "Is Found is empty for 4 finding(s), because the download's value is not known for no Status (1), "
        "Status PAUSED (1), Status PROTECTED (2)"]


def test_no_warning_when_every_criticality_and_is_found_is_known(tmp_path, monkeypatch, caplog):
    with caplog.at_level(logging.WARNING):
        collected(tmp_path, monkeypatch, finding(1), finding(2, severity="5", status="NEW"))
    assert caplog.records == []


def test_empty_read_writes_a_header_only_when_allowed(tmp_path, monkeypatch):
    status = run_main(tmp_path / "a", monkeypatch, Qualys([]))
    assert status["code"] == "bad_config" and "counted and returned 0" in status["error"]
    assert run_main(tmp_path / "b", monkeypatch, Qualys([]), QUALYS_ALLOW_EMPTY="true") is None
    assert rows(tmp_path / "b") == [] and report(tmp_path / "b").split("\n")[11].startswith("Status,QID,")


def test_an_existing_report_is_never_overwritten(tmp_path, monkeypatch):
    (tmp_path / "out").mkdir()
    (tmp_path / "out" / wc.OUTPUT).write_text("old")
    assert "already exists" in run_main(tmp_path, monkeypatch, Qualys([finding()]))["error"]
    assert report(tmp_path) == "old"


def test_the_requests_for_findings_are_those_of_the_json_fetcher(tmp_path, monkeypatch):
    json_spec = importlib.util.spec_from_file_location("qualys_was_findings_same", QUALYS / "was_findings/fetcher.py")
    was = importlib.util.module_from_spec(json_spec)
    json_spec.loader.exec_module(was)
    env = {"QUALYS_WAS_STATUSES": "NEW,FIXED", "QUALYS_WAS_TAG_IDS": "12, 7", "QUALYS_PAGE_SIZE": "5000"}
    ours, theirs = Qualys([finding()]), Qualys([finding()])
    assert run_main(tmp_path / "a", monkeypatch, ours, **env) is None
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path / "b"))
    monkeypatch.setattr(qw.requests, "Session", lambda: theirs)
    assert was.main() == 0
    assert ours.posts == theirs.posts and theirs.got == []


def test_contract_has_the_same_settings_as_the_json_fetcher():
    ours, theirs = (yaml.safe_load((QUALYS / name / "fetcher.yaml").read_text()) for name in ("was_findings_csv", "was_findings"))
    assert ours["output"] == {"type": "csv", "path": wc.OUTPUT}
    pick = ("type", "required", "env", "default")
    assert {k: {p: v.get(p) for p in pick} for k, v in ours["config_schema"].items()} == {
        k: {p: v.get(p) for p in pick} for k, v in theirs["config_schema"].items()}


def test_the_readme_lists_the_columns_that_stay_empty():
    empty = [c for c in wc.COLUMNS if c not in {*wc.row(finding()), "Group", "Group Title"}]
    readme = (QUALYS / "was_findings_csv/README.md").read_text()
    listed = readme.split("columns are always empty**", 1)[1].split("## Group", 1)[0]
    assert re.findall(r"`([^`]+)`", listed) == empty
    assert f"**These {len(empty)} columns" in readme


def test_the_lines_above_the_header_say_what_was_read():
    query = qw.Query(["ACTIVE", "NEW"], ["VULNERABILITY"], ["7", "12"], True)
    lines = wc.preamble(3, 4, query, datetime(2026, 1, 2, 3, 4, tzinfo=timezone.utc))
    assert len(lines) == 11
    assert "Made: 02 Jan 2026 03:04 AM GMT" in lines and "Web application tag IDs: 7 12" in lines
