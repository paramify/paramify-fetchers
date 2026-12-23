"""Synthetic HTTP-boundary tests for qualys_was_findings."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest
import requests
import yaml

ROOT = Path(__file__).resolve().parents[1]
QUALYS = ROOT / "fetchers/qualys"
sys.path.insert(0, str(QUALYS / "_shared"))
import qualys_was as qw  # noqa: E402
from qualys_client import QualysError  # noqa: E402

spec = importlib.util.spec_from_file_location("qualys_was_findings_test", QUALYS / "was_findings/fetcher.py")
was = importlib.util.module_from_spec(spec)
spec.loader.exec_module(was)

BASE = "https://qualysapi.qualys.com"
FILTERS = qw.criteria(["ACTIVE", "NEW"], ["VULNERABILITY"], [])


def finding(fid, status="ACTIVE", ignored=False, webapp=7):
    return {"Finding": {"id": fid, "qid": 150001, "status": status, "severity": 5, "isIgnored": ignored,
                        "url": f"https://app.example.com/{fid}", "webApp": {"id": webapp, "name": "Example"}}}


class Resp:
    def __init__(self, status=200, body=None, headers=None):
        self.status_code = status
        self.headers = headers or {}
        self._raw = body if isinstance(body, bytes) else json.dumps(body or {}).encode()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def iter_content(self, _size):
        yield self._raw


class Session:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []
        self.headers = {}
        self.auth = None

    def post(self, url, data, **_kw):
        self.calls.append((url, json.loads(data)))
        nxt = self.responses.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt

    def close(self):
        pass


def ok(**fields):
    return Resp(body={"ServiceResponse": {"responseCode": "SUCCESS", **fields}})


def client(responses, sleeps=None):
    session = Session(responses)
    c = qw.WasClient(BASE, "user", "pass", session=session, retries=2, interval=0,
                      sleep=(sleeps.append if sleeps is not None else lambda _s: None))
    return c, session


def test_collects_every_page_and_sorts_by_id():
    c, session = client([
        ok(count=3),
        ok(count=2, hasMoreRecords="true", lastId=20, data=[finding(20), finding(10)]),
        ok(count=1, hasMoreRecords="false", data=[finding(30)]),
    ])
    findings, expected = qw.collect(c, FILTERS, 2, 10, 100)
    assert expected == 3
    assert [f["Finding"]["id"] for f in findings] == [10, 20, 30]
    assert session.calls[0][0].endswith(qw.COUNT)
    page2 = session.calls[2][1]["ServiceRequest"]["filters"]["Criteria"]
    assert {"field": "id", "operator": "GREATER", "value": "20"} in page2
    assert session.calls[1][1]["ServiceRequest"]["preferences"]["limitResults"] == "2"


def test_count_mismatch_fails():
    c, _ = client([ok(count=2), ok(count=1, hasMoreRecords="false", data=[finding(1)])])
    with pytest.raises(QualysError, match="counted 2"):
        qw.collect(c, FILTERS, 10, 10, 100)


def test_cursor_must_advance():
    c, _ = client([ok(count=4), ok(hasMoreRecords="true", lastId=5, data=[finding(5)]),
                   ok(hasMoreRecords="true", lastId=5, data=[finding(6)])])
    with pytest.raises(QualysError, match="did not advance"):
        qw.collect(c, FILTERS, 1, 10, 100)


def test_duplicate_finding_fails():
    c, _ = client([ok(count=2), ok(hasMoreRecords="true", lastId=5, data=[finding(5)]),
                   ok(hasMoreRecords="false", data=[finding(5)])])
    with pytest.raises(QualysError, match="twice"):
        qw.collect(c, FILTERS, 1, 10, 100)


def test_page_limit_writes_nothing():
    c, _ = client([ok(count=9), ok(hasMoreRecords="true", lastId=1, data=[finding(1)])])
    with pytest.raises(QualysError, match="page limit"):
        qw.collect(c, FILTERS, 1, 1, 100)


def test_rate_limit_waits_for_qualys_hint():
    sleeps = []
    c, _ = client([Resp(409, headers={"X-RateLimit-ToWait-Sec": "17"}), ok(count=0)], sleeps)
    assert c.post(qw.COUNT, {})["count"] == 0
    assert 17 in sleeps


def test_long_rate_limit_fails_for_a_later_run():
    c, _ = client([Resp(409, headers={"X-RateLimit-ToWait-Sec": "600"})])
    with pytest.raises(QualysError, match="exceeds 60"):
        c.post(qw.COUNT, {})


@pytest.mark.parametrize("code,status", [("INVALID_CREDENTIALS", "auth_failed"),
                                         ("UNAUTHORIZED", "not_authorized"),
                                         ("INVALID_REQUEST", "bad_config"),
                                         ("INVALID_URL", "bad_config"),
                                         ("OTHER_ERROR", "partial_failure")])
def test_response_codes_map_to_statuses(code, status):
    c, _ = client([Resp(body={"ServiceResponse": {"responseCode": code}})])
    with pytest.raises(QualysError) as err:
        c.post(qw.COUNT, {})
    assert err.value.code == status


def test_network_errors_retry_then_fail():
    c, session = client([requests.ConnectionError("boom")] * 3)
    with pytest.raises(QualysError) as err:
        c.post(qw.COUNT, {})
    assert err.value.code == "target_unreachable"
    assert len(session.calls) == 3


def test_non_json_response_fails():
    c, _ = client([Resp(body=b"<html>login</html>")])
    with pytest.raises(QualysError, match="not ServiceResponse JSON"):
        c.post(qw.COUNT, {})


def test_web_ui_and_foreign_hosts_are_refused_before_credentials_leave():
    for url in ("https://qualysguard.qualys.com", "https://example.com", "http://qualysapi.qualys.com"):
        with pytest.raises(QualysError):
            qw.WasClient(url, "u", "p", session=Session([]))


def test_report_keeps_the_api_shape_and_is_stable(tmp_path):
    dest = tmp_path / was.OUTPUT
    was.write_report(dest, [finding(1), finding(2)], allow_empty=False)
    body = json.loads(dest.read_text())
    assert body["ServiceResponse"]["count"] == 2
    assert body["ServiceResponse"]["hasMoreRecords"] == "false"
    assert body["ServiceResponse"]["data"][0]["Finding"]["id"] == 1
    again = tmp_path / "again" / was.OUTPUT
    again.parent.mkdir()
    was.write_report(again, [finding(1), finding(2)], allow_empty=False)
    assert again.read_bytes() == dest.read_bytes()
    assert not list(tmp_path.glob(".*.part"))


def test_asset_id_field_resolves_for_every_finding_in_the_report(tmp_path):
    """The pipeline's asset ID path, walked through a written report, names each finding's web app."""
    spec = yaml.safe_load((QUALYS / "was_findings/fetcher.yaml").read_text())
    assert spec["pipeline"]["id_scheme"] == "qualys-webapp-id"
    dest = tmp_path / was.OUTPUT
    was.write_report(dest, [finding(1, webapp=7), finding(2, webapp=8), finding(3, webapp=7)], allow_empty=False)
    values = [json.loads(dest.read_text())]
    for key in spec["pipeline"]["asset_id_field"].split("."):
        values = [v for value in values for v in (value if isinstance(value, list) else [value])]
        values = [value[key] for value in values]
    assert values == [7, 8, 7]


def test_empty_report_refused_unless_allowed(tmp_path):
    with pytest.raises(QualysError, match="counted and returned 0") as err:
        was.write_report(tmp_path / was.OUTPUT, [], allow_empty=False)
    assert err.value.code == "bad_config"
    assert not (tmp_path / was.OUTPUT).exists()
    with pytest.raises(QualysError, match="all 3 findings read are ignored"):
        was.write_report(tmp_path / was.OUTPUT, [], allow_empty=False, read=3)
    was.write_report(tmp_path / was.OUTPUT, [], allow_empty=True)
    assert json.loads((tmp_path / was.OUTPUT).read_text())["ServiceResponse"]["count"] == 0


def test_existing_report_is_never_overwritten(tmp_path):
    (tmp_path / was.OUTPUT).write_text("old")
    with pytest.raises(QualysError, match="already exists"):
        was.write_report(tmp_path / was.OUTPUT, [finding(1)], allow_empty=False)
    assert (tmp_path / was.OUTPUT).read_text() == "old"


def test_config_validation():
    with pytest.raises(QualysError):
        qw.keyword_list("S", "ACTIVE,BOGUS", qw.STATUSES)
    with pytest.raises(QualysError):
        qw.tag_list("1,x")
    assert qw.keyword_list("S", "new, active", qw.STATUSES) == ["ACTIVE", "NEW"]
    assert qw.criteria(["ACTIVE"], ["VULNERABILITY"], ["4"])[-1]["field"] == "webApp.tags.id"


@pytest.mark.parametrize("raw,tags", [("", []), ("4", ["4"]), ("4,5", ["4", "5"]), ("5, 4", ["4", "5"]),
                                      (" 4 ,5,4, ", ["4", "5"])])
def test_tag_ids_accept_spaces_like_the_other_lists(raw, tags):
    assert qw.tag_list(raw) == tags


@pytest.mark.parametrize("raw", [",", "4, x", "0", "4 5", "-4"])
def test_tag_ids_refuse_anything_but_ids(raw):
    with pytest.raises(QualysError) as err:
        qw.tag_list(raw)
    assert err.value.code == "bad_config"


def test_tag_ids_with_spaces_reach_both_calls(tmp_path, monkeypatch):
    session = Session([ok(count=1), ok(count=1, hasMoreRecords="false", data=[finding(1)])])
    assert run_main(tmp_path, monkeypatch, session, QUALYS_WAS_TAG_IDS="12, 7") is None
    for _url, body in session.calls:
        assert {"field": "webApp.tags.id", "operator": "IN", "value": "7,12"} in body["ServiceRequest"]["filters"]["Criteria"]


def test_main_end_to_end_without_ignored(tmp_path, monkeypatch):
    session = Session([ok(count=2), ok(hasMoreRecords="false", data=[finding(1), finding(2, ignored=True)])])
    assert run_main(tmp_path, monkeypatch, session, QUALYS_WAS_INCLUDE_IGNORED="false") is None
    body = json.loads((tmp_path / was.OUTPUT).read_text())
    assert [d["Finding"]["id"] for d in body["ServiceResponse"]["data"]] == [1]


def test_main_failure_writes_no_file(tmp_path, monkeypatch):
    session = Session([Resp(body={"ServiceResponse": {"responseCode": "UNAUTHORIZED"}})])
    assert run_main(tmp_path, monkeypatch, session) is not None
    assert not list(tmp_path.iterdir())


def test_page_count_must_match_its_findings():
    c, _ = client([ok(count=2), ok(count=2, hasMoreRecords="false", data=[finding(1)])])
    with pytest.raises(QualysError, match="says 2 findings but holds 1") as err:
        qw.collect(c, FILTERS, 10, 10, 100)
    assert err.value.code == "partial_failure"


@pytest.mark.parametrize("data", [None, {"Finding": {"id": 1}}, "x"])
def test_page_without_a_findings_list_fails(data):
    c, _ = client([ok(count=1), ok(hasMoreRecords="false", data=data)])
    with pytest.raises(QualysError, match="no list of findings"):
        qw.collect(c, FILTERS, 10, 10, 100)


@pytest.mark.parametrize("count", [None, "", "x", -1, True])
def test_count_must_be_a_number(count):
    c, _ = client([ok(count=count)])
    with pytest.raises(QualysError, match="no numeric count"):
        qw.collect(c, FILTERS, 10, 10, 100)


def test_full_page_without_paging_flag_fails():
    c, _ = client([ok(count=2), ok(count=2, data=[finding(1), finding(2)])])
    with pytest.raises(QualysError, match="is full but does not say"):
        qw.collect(c, FILTERS, 2, 10, 100)


def test_short_last_page_without_paging_flag_is_complete():
    c, _ = client([ok(count=1), ok(count=1, data=[finding(1)])])
    findings, expected = qw.collect(c, FILTERS, 2, 10, 100)
    assert expected == 1 and len(findings) == 1


def test_empty_account_reads_as_complete_and_empty():
    c, _ = client([ok(count=0), ok(count=0, hasMoreRecords="false")])
    assert qw.collect(c, FILTERS, 10, 10, 100) == ([], 0)


def test_short_read_fails_even_when_empty_is_allowed(tmp_path, monkeypatch):
    session = Session([ok(count=3), ok(count=0, hasMoreRecords="false", data=[])])
    run_main(tmp_path, monkeypatch, session, QUALYS_ALLOW_EMPTY="true")
    assert not list(tmp_path.glob(was.OUTPUT))


def test_empty_read_and_unreadable_read_fail_differently(tmp_path, monkeypatch):
    empty = Session([ok(count=0), ok(count=0, hasMoreRecords="false")])
    status = run_main(tmp_path / "a", monkeypatch, empty)
    assert status["code"] == "bad_config" and "counted and returned 0" in status["error"]
    broken = Session([ok(count=0), Resp(500), Resp(500), Resp(500)])
    status = run_main(tmp_path / "b", monkeypatch, broken)
    assert status["code"] == "partial_failure" and "after 3 attempt(s)" in status["error"] and "(HTTP 500)" in status["error"]


def test_empty_read_writes_an_empty_report_only_when_allowed(tmp_path, monkeypatch):
    session = Session([ok(count=0), ok(count=0, hasMoreRecords="false")])
    assert run_main(tmp_path, monkeypatch, session, QUALYS_ALLOW_EMPTY="true") is None
    assert json.loads((tmp_path / was.OUTPUT).read_text())["ServiceResponse"]["data"] == []


@pytest.mark.parametrize("name", qw.HOST_LIMITS)
def test_host_limits_are_refused_before_any_call(tmp_path, monkeypatch, name):
    session = Session([])
    status = run_main(tmp_path, monkeypatch, session, **{name: "101"})
    assert status["code"] == "bad_config"
    assert f"{qw.HOST_LIMITS[name]} ({name})" in status["error"] and 'Set each to ""' in status["error"]
    assert session.calls == []


def test_example_manifest_sets_the_host_limits_to_empty_on_the_was_entry_only(monkeypatch):
    """The README's way round the host-limit refusal: "" on the entry wins over the platform's limits."""
    sys.path.insert(0, str(ROOT))
    from framework import api
    from framework.contract import platform_for
    from framework.runner import manifest_loader
    from framework.runner.executor import _apply_config

    manifest = yaml.safe_load((ROOT / "examples/qualys_reports.yaml").read_text())
    root = api.find_repo_root()
    assert [p for p in api.validate(manifest, root) if "no assessment_id set" not in p] == []
    fetchers, platforms = api.discover_fetchers(root), api.discover_platforms(root)
    parsed = manifest_loader.parse_manifest(manifest)
    envs = {}
    for entry in parsed.entries:
        fetcher = fetchers[entry.use]
        envs[entry.use] = {}
        _apply_config(envs[entry.use], fetcher, platform_for(fetcher, platforms), parsed.platforms.get("qualys"), entry)
    assert {name: envs["qualys_was_findings"][name] for name in qw.HOST_LIMITS} == dict.fromkeys(qw.HOST_LIMITS, "")
    assert all(envs["qualys_vmdr_vulnerability_findings"][name] for name in qw.HOST_LIMITS)
    for name in qw.HOST_LIMITS:
        monkeypatch.setenv(name, envs["qualys_was_findings"][name])
    qw.refuse_host_limits()


@pytest.mark.parametrize("http,code", [(401, "auth_failed"), (403, "not_authorized")])
@pytest.mark.parametrize("at", ["count", "search"])
def test_http_401_and_403_fail_the_run_and_write_no_report(tmp_path, monkeypatch, http, code, at):
    """Not retried, and never an empty report: even after a zero count, with allow_empty on."""
    responses = [Resp(http)] if at == "count" else [ok(count=0), Resp(http)]
    session = Session(responses)
    status = run_main(tmp_path, monkeypatch, session, QUALYS_ALLOW_EMPTY="true")
    assert status["code"] == code
    assert len(session.calls) == len(responses)
    assert not list(tmp_path.iterdir())


def test_platform_page_size_above_the_was_limit_is_capped(tmp_path, monkeypatch):
    session = Session([ok(count=1), ok(count=1, hasMoreRecords="false", data=[finding(1)])])
    assert run_main(tmp_path, monkeypatch, session, QUALYS_PAGE_SIZE="5000") is None
    assert session.calls[1][1]["ServiceRequest"]["preferences"]["limitResults"] == "1000"


def run_main(tmp_path, monkeypatch, session, **env):
    """Run main() against `session`; the status file's record on failure, None on success."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    status_file = tmp_path.parent / f"{tmp_path.name}.status.json"
    monkeypatch.setattr(qw.requests, "Session", lambda: session)
    for name in (*qw.HOST_LIMITS, "QUALYS_ALLOW_EMPTY", "QUALYS_PAGE_SIZE"):
        monkeypatch.delenv(name, raising=False)
    for key, val in {"QUALYS_API_URL": BASE, "QUALYS_USERNAME": "u", "QUALYS_PASSWORD": "p",
                     "EVIDENCE_DIR": str(tmp_path), "QUALYS_MIN_REQUEST_INTERVAL": "0", "QUALYS_RETRIES": "2",
                     "FETCHER_STATUS_FILE": str(status_file), **env}.items():
        monkeypatch.setenv(key, val)
    monkeypatch.setattr(qw.time, "sleep", lambda _s: None)
    if was.main() == 0:
        return None
    return json.loads(status_file.read_text())
