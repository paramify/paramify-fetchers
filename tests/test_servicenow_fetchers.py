"""Offline tests for the servicenow Scripted REST engine and its fetchers.

A fake requests.Session answers each GET from a list of canned responses, so
these check the failure codes, retries, response checks and paging, not a live
instance.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest
import requests
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
SERVICENOW = REPO_ROOT / "fetchers" / "servicenow"
FETCHERS = ("cases", "changes", "cmdb_summary")
URL = "https://example.servicenowservices.com/api/x_scope/app/records"

sys.path.insert(0, str(SERVICENOW / "_shared"))

import scripted_rest  # noqa: E402
from scripted_rest import Endpoint, LimitOffset  # noqa: E402


class FakeResponse:
    def __init__(self, status: int, body=None, *, text: str | None = None, headers: dict | None = None):
        self.status_code = status
        self._body = body
        self.text = text if text is not None else json.dumps(body)
        self.headers = {"Content-Type": "application/json" if text is None else "text/html", **(headers or {})}

    def json(self):
        if self._body is None:
            raise ValueError("not JSON")
        return self._body


def ok(records=(), **extra):
    return FakeResponse(200, {"result": {"status": "success", "evidence": list(records), **extra}})


def load(name: str):
    spec = importlib.util.spec_from_file_location(f"servicenow_{name}", SERVICENOW / name / "fetcher.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


PLAIN = Endpoint(
    label="records",
    output="servicenow_records.json",
    url_env="SERVICENOW_RECORDS_API_URL",
    since_env="SERVICENOW_RECORDS_SINCE",
    since_param="since",
)
PAGED = Endpoint(
    label="records",
    output="servicenow_records.json",
    url_env="SERVICENOW_RECORDS_API_URL",
    paging=LimitOffset(limit=2),
    records_path=("result", "evidence"),
)


@pytest.fixture
def harness(monkeypatch, tmp_path):
    """Run an Endpoint against canned responses; return (exit, output, calls, status, sleeps)."""
    sleeps: list[float] = []
    monkeypatch.setattr("time.sleep", sleeps.append)
    for k, v in {
        "SERVICENOW_USERNAME": "svc",
        "SERVICENOW_PASSWORD": "pw",
        "SERVICENOW_RECORDS_API_URL": URL,
        "EVIDENCE_DIR": str(tmp_path / "evidence"),
        "FETCHER_STATUS_FILE": str(tmp_path / "status.json"),
    }.items():
        monkeypatch.setenv(k, v)

    def _run(responses, endpoint: Endpoint = PLAIN, env: dict | None = None):
        calls: list[dict] = []
        queue = list(responses)

        def fake_request(self, method, url, params=None, timeout=None, **kw):
            assert method == "GET"
            assert kw.get("allow_redirects") is False, "redirects must never be followed"
            assert self.auth == ("svc", "pw")
            calls.append({"url": url, "params": dict(params or {})})
            item = queue.pop(0)
            if isinstance(item, Exception):
                raise item
            return item

        monkeypatch.setattr(requests.Session, "request", fake_request)
        for k, v in (env or {}).items():
            if v is None:
                monkeypatch.delenv(k, raising=False)
            else:
                monkeypatch.setenv(k, v)

        code = scripted_rest.run(endpoint)
        out_path = tmp_path / "evidence" / endpoint.output
        out = json.loads(out_path.read_text()) if out_path.exists() else None
        status_path = tmp_path / "status.json"
        status = json.loads(status_path.read_text()) if status_path.exists() else None
        assert not queue, "every canned response should be used"
        return code, out, calls, status, sleeps

    return _run


# ---------- success ----------

def test_writes_the_parsed_body(harness):
    code, out, calls, status, _ = harness([ok([{"number": "R1"}], returned_count=1)])
    assert code == 0
    assert out == {"result": {"status": "success", "evidence": [{"number": "R1"}], "returned_count": 1}}
    assert calls == [{"url": URL, "params": {}}]
    assert status is None


def test_body_without_result_status_is_not_checked(harness):
    code, out, *_ = harness([FakeResponse(200, {"records": []})])
    assert code == 0
    assert out == {"records": []}


def test_watermark_is_sent_when_set(harness):
    code, _, calls, *_ = harness([ok()], env={"SERVICENOW_RECORDS_SINCE": "2026-08-01T00:00:00Z"})
    assert code == 0
    assert calls[0]["params"] == {"since": "2026-08-01T00:00:00Z"}


def test_trailing_slash_is_dropped(harness):
    _, _, calls, *_ = harness([ok()], env={"SERVICENOW_RECORDS_API_URL": URL + "/"})
    assert calls[0]["url"] == URL


# ---------- settings ----------

@pytest.mark.parametrize("env", ["SERVICENOW_USERNAME", "SERVICENOW_PASSWORD", "SERVICENOW_RECORDS_API_URL"])
def test_missing_setting_is_bad_config(harness, env):
    code, out, calls, status, _ = harness([], env={env: None})
    assert (code, out, calls) == (1, None, [])
    assert status == {"error": f"{env} is not set", "code": "bad_config"}


def test_plain_http_url_is_refused(harness):
    code, _, calls, status, _ = harness([], env={"SERVICENOW_RECORDS_API_URL": URL.replace("https", "http")})
    assert (code, calls) == (1, [])
    assert status["code"] == "bad_config"


def test_endpoint_rejects_half_a_watermark():
    with pytest.raises(ValueError):
        Endpoint(label="x", output="x.json", url_env="X", since_env="X_SINCE")


def test_paged_endpoint_needs_records_path():
    with pytest.raises(ValueError):
        Endpoint(label="x", output="x.json", url_env="X", paging=LimitOffset(limit=10))


# ---------- HTTP failures ----------

@pytest.mark.parametrize(
    ("status", "code"),
    [(401, "auth_failed"), (403, "not_authorized"), (400, "bad_config"), (404, "bad_config")],
)
def test_status_codes_that_are_not_retried(harness, status, code):
    result, out, calls, reported, sleeps = harness([FakeResponse(status, {"error": "x"})])
    assert (result, out, len(calls), sleeps) == (1, None, 1, [])
    assert reported["code"] == code


def test_redirect_is_not_followed(harness):
    resp = FakeResponse(302, None, text="", headers={"Location": "https://sso.example.com/login"})
    code, out, calls, status, _ = harness([resp])
    assert (code, out, len(calls)) == (1, None, 1)
    assert status["code"] == "bad_config"
    assert "sso.example.com" in status["error"]


@pytest.mark.parametrize(("status", "code"), [(429, "rate_limited"), (503, "target_unreachable")])
def test_retryable_status_gives_up_with_its_code(harness, status, code):
    responses = [FakeResponse(status, {})] * (scripted_rest.MAX_RETRIES + 1)
    result, out, calls, reported, sleeps = harness(responses)
    assert (result, out) == (1, None)
    assert len(calls) == scripted_rest.MAX_RETRIES + 1
    assert len(sleeps) == scripted_rest.MAX_RETRIES
    assert reported["code"] == code


def test_retry_recovers(harness):
    code, out, calls, _, sleeps = harness([FakeResponse(502, {}), ok([{"number": "R1"}])])
    assert code == 0
    assert out["result"]["evidence"] == [{"number": "R1"}]
    assert len(calls) == 2
    assert sleeps == [scripted_rest.BACKOFF_BASE_SECONDS]


def test_retry_after_header_is_used(harness):
    _, _, _, _, sleeps = harness([FakeResponse(429, {}, headers={"Retry-After": "7"}), ok()])
    assert sleeps == [7.0]


def test_connection_error_gives_up_as_unreachable(harness):
    errors = [requests.ConnectionError("dns")] * (scripted_rest.MAX_EXCEPTION_RETRIES + 1)
    code, out, calls, status, _ = harness(errors)
    assert (code, out) == (1, None)
    assert len(calls) == scripted_rest.MAX_EXCEPTION_RETRIES + 1
    assert status["code"] == "target_unreachable"


# ---------- 200 responses that are failures ----------

def test_html_body_is_a_failure(harness):
    code, out, _, status, _ = harness([FakeResponse(200, None, text="<html>Log in</html>")])
    assert (code, out) == (1, None)
    assert status["code"] == "bad_config"
    assert "text/html" in status["error"]


def test_error_status_in_body_is_a_failure(harness):
    resp = FakeResponse(200, {"result": {"status": "error", "message": "query failed"}})
    code, out, _, status, _ = harness([resp])
    assert (code, out) == (1, None)
    assert "query failed" in status["error"]


def test_write_error_is_internal_error(harness, tmp_path):
    (tmp_path / "file").write_text("")
    code, _, _, status, _ = harness([ok()], env={"EVIDENCE_DIR": str(tmp_path / "file")})
    assert code == 1
    assert status["code"] == "internal_error"


# ---------- paging ----------

def test_walks_pages_until_a_short_page(harness):
    pages = [ok([{"n": 1}, {"n": 2}]), ok([{"n": 3}, {"n": 4}]), ok([{"n": 5}])]
    code, out, calls, *_ = harness(pages, endpoint=PAGED)
    assert code == 0
    assert out == {"record_count": 5, "page_count": 3, "records": [{"n": i} for i in range(1, 6)]}
    assert [c["params"] for c in calls] == [
        {"limit": 2, "offset": 0},
        {"limit": 2, "offset": 2},
        {"limit": 2, "offset": 4},
    ]


def test_exact_multiple_ends_on_an_empty_page(harness):
    code, out, calls, *_ = harness([ok([{"n": 1}, {"n": 2}]), ok([])], endpoint=PAGED)
    assert code == 0
    assert out["record_count"] == 2
    assert len(calls) == 2


def test_failed_page_fails_the_whole_run(harness):
    pages = [ok([{"n": 1}, {"n": 2}])] + [FakeResponse(500, {})] * (scripted_rest.MAX_RETRIES + 1)
    code, out, _, status, _ = harness(pages, endpoint=PAGED)
    assert (code, out) == (1, None)
    assert status["code"] == "target_unreachable"


def test_page_without_a_record_list_is_a_failure(harness):
    code, out, _, status, _ = harness([FakeResponse(200, {"result": {"status": "success"}})], endpoint=PAGED)
    assert (code, out) == (1, None)
    assert status["code"] == "bad_config"


def test_endpoint_that_ignores_offset_is_a_failure(harness):
    same = [{"n": 1}, {"n": 2}]
    code, out, _, status, _ = harness([ok(same), ok(same)], endpoint=PAGED)
    assert (code, out) == (1, None)
    assert "offset" in status["error"]


# ---------- the fetchers ----------

@pytest.mark.parametrize("name", FETCHERS)
def test_fetcher_env_vars_are_declared_in_its_contract(name):
    endpoint = load(name).ENDPOINT
    contract = yaml.safe_load((SERVICENOW / name / "fetcher.yaml").read_text())
    secrets = {s["env"] for s in contract["secrets"]}
    config = {c["env"] for c in contract.get("config_schema", {}).values()}
    assert {scripted_rest.USERNAME_ENV, scripted_rest.PASSWORD_ENV, endpoint.url_env} <= secrets
    if endpoint.since_env:
        assert endpoint.since_env in config
    assert endpoint.output == contract["output"]["path"]


@pytest.mark.parametrize("name", FETCHERS)
def test_fetcher_runs_end_to_end(name, harness, monkeypatch):
    endpoint = load(name).ENDPOINT
    monkeypatch.setenv(endpoint.url_env, URL)
    code, out, *_ = harness([ok([{"number": "X1"}])], endpoint=endpoint)
    assert code == 0
    assert out["result"]["evidence"] == [{"number": "X1"}]


# ---------- servicenow_cases: a list that may be cut off ----------

SHAPES = {
    "result.evidence": lambda rows: {"result": {"status": "success", "evidence": rows}},
    "result.cases": lambda rows: {"result": {"warnings": [], "cases": rows}},
    "result": lambda rows: {"result": rows},
    "body": lambda rows: rows,
}


@pytest.fixture
def cases(harness, monkeypatch):
    endpoint = load("cases").ENDPOINT
    monkeypatch.setenv(endpoint.url_env, URL)
    monkeypatch.delenv(endpoint.since_env, raising=False)
    return lambda body: harness([FakeResponse(200, body)], endpoint=endpoint)


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("count", [0, 99])
def test_cases_below_the_limit_are_written_unchanged(cases, shape, count):
    body = SHAPES[shape]([{"number": f"CS{i}"} for i in range(count)])
    code, out, calls, status, _ = cases(body)
    assert (code, out, status) == (0, body, None)
    assert calls == [{"url": URL, "params": {"limit": 100}}]


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("count", [100, 101, 250])
def test_cases_at_or_over_the_limit_fail_the_run(cases, shape, count):
    code, out, calls, status, _ = cases(SHAPES[shape]([{"number": f"CS{i}"} for i in range(count)]))
    assert (code, out, len(calls)) == (1, None, 1)
    assert status["code"] == "partial_failure"
    assert f"returned {count} cases" in status["error"]
    assert "may be cut off" in status["error"]
    assert "SERVICENOW_CASES_LAST_RUN" in status["error"]


def test_a_long_list_inside_one_case_does_not_count(cases):
    code, *_ = cases({"result": {"evidence": [{"number": "CS1", "comments": ["x"] * 150}]}})
    assert code == 0


@pytest.mark.parametrize("body", [{"result": {"status": "success"}}, {}, None, "none"])
def test_cases_response_without_a_list_is_a_failure(cases, monkeypatch, body):
    monkeypatch.setattr(FakeResponse, "json", lambda self: self._body)
    code, out, _, status, _ = cases(body)
    assert (code, out) == (1, None)
    assert status["code"] == "bad_config"
    assert "no list of cases" in status["error"]


@pytest.mark.parametrize("name", ["changes", "cmdb_summary", "change_attachments"])
def test_other_fetchers_set_no_record_limit(name):
    endpoint = load(name).ENDPOINT
    assert endpoint.fail_at is None and endpoint.fixed_params == ()


@pytest.mark.parametrize("name", ["changes", "cmdb_summary"])
@pytest.mark.parametrize("body", [
    {"result": {"status": "success", "evidence": [{"n": i} for i in range(250)]}},
    {"result": {"status": "success"}},
])
def test_other_fetchers_write_any_number_of_records(name, body, harness, monkeypatch):
    endpoint = load(name).ENDPOINT
    monkeypatch.setenv(endpoint.url_env, URL)
    code, out, calls, status, _ = harness([FakeResponse(200, body)], endpoint=endpoint)
    assert (code, out, status) == (0, body, None)
    assert calls[0]["params"] == {}


@pytest.mark.parametrize("extra", [{"fail_at": 0}, {"fail_at": 5, "paging": LimitOffset(limit=2), "records_path": ("r",)}])
def test_endpoint_rejects_a_fail_at_that_cannot_work(extra):
    with pytest.raises(ValueError):
        Endpoint(label="x", output="x.json", url_env="X", **extra)


# ---------- servicenow_scripted_rest: one target per endpoint ----------

GENERIC_ENV = ("SERVICENOW_TARGET_NAME", "SERVICENOW_API_URL", "SERVICENOW_LAST_RUN",
               "SERVICENOW_PAGE_SIZE", "SERVICENOW_RECORDS_PATH", "SERVICENOW_TARGET_TITLE")


@pytest.fixture
def generic(monkeypatch, tmp_path, harness):
    """Run servicenow_scripted_rest's main() as the runner would for one target."""
    mod = load("scripted_rest")

    def _run(responses, target: dict):
        for env in GENERIC_ENV:
            monkeypatch.delenv(env, raising=False)
        for k, v in target.items():
            monkeypatch.setenv(k, v)
        calls: list[dict] = []
        queue = list(responses)

        def fake_request(self, method, url, params=None, timeout=None, **kw):
            calls.append({"url": url, "params": dict(params or {})})
            return queue.pop(0)

        monkeypatch.setattr(requests.Session, "request", fake_request)
        code = mod.main()
        files = sorted((tmp_path / "evidence").glob("*.json")) if (tmp_path / "evidence").exists() else []
        status_path = tmp_path / "status.json"
        status = json.loads(status_path.read_text()) if status_path.exists() else None
        assert not queue, "every canned response should be used"
        return code, {f.name: json.loads(f.read_text()) for f in files}, calls, status

    return _run


def test_generic_writes_one_file_named_for_the_target(generic):
    code, files, calls, status = generic(
        [ok([{"number": "CS1"}])],
        {"SERVICENOW_TARGET_NAME": "priority cases", "SERVICENOW_API_URL": URL},
    )
    assert code == 0 and status is None
    assert list(files) == ["servicenow_scripted_rest_priority_cases.json"]
    assert files["servicenow_scripted_rest_priority_cases.json"]["result"]["evidence"] == [{"number": "CS1"}]
    assert calls == [{"url": URL, "params": {}}]


def test_generic_writes_any_number_of_records(generic):
    code, files, _, status = generic([ok([{"n": i} for i in range(250)])], NAMED)
    assert code == 0 and status is None
    assert len(files["servicenow_scripted_rest_cases.json"]["result"]["evidence"]) == 250


def test_generic_sends_the_watermark(generic):
    _, _, calls, _ = generic(
        [ok()],
        {"SERVICENOW_TARGET_NAME": "cases", "SERVICENOW_API_URL": URL,
         "SERVICENOW_LAST_RUN": "2026-08-01 00:00:00"},
    )
    assert calls[0]["params"] == {"sysparm_last_run": "2026-08-01 00:00:00"}


def test_generic_pages_when_page_size_and_records_path_are_set(generic):
    code, files, calls, _ = generic(
        [ok([1, 2]), ok([3])],
        {"SERVICENOW_TARGET_NAME": "cases", "SERVICENOW_API_URL": URL,
         "SERVICENOW_PAGE_SIZE": "2", "SERVICENOW_RECORDS_PATH": "result.evidence"},
    )
    assert code == 0
    assert files["servicenow_scripted_rest_cases.json"] == {"record_count": 3, "page_count": 2, "records": [1, 2, 3]}
    assert [c["params"]["offset"] for c in calls] == [0, 2]


NAMED = {"SERVICENOW_TARGET_NAME": "cases", "SERVICENOW_API_URL": URL}


@pytest.mark.parametrize("target, reason", [
    ({"SERVICENOW_API_URL": URL}, "SERVICENOW_TARGET_NAME is not set"),
    ({**NAMED, "SERVICENOW_PAGE_SIZE": "lots"}, "page_size must be a whole number"),
    ({**NAMED, "SERVICENOW_PAGE_SIZE": "0", "SERVICENOW_RECORDS_PATH": "result"}, "page_size must be 1 or more"),
    ({**NAMED, "SERVICENOW_PAGE_SIZE": "100"}, "a paged endpoint needs records_path"),
    ({**NAMED, "SERVICENOW_RECORDS_PATH": "result.records"}, "records_path is used only by a paged endpoint"),
])
def test_generic_bad_target_is_bad_config(generic, target, reason):
    code, files, calls, status = generic([], target)
    assert code == 1 and files == {} and calls == []
    assert status["code"] == "bad_config"
    assert reason in status["error"]


def test_generic_target_env_vars_are_its_target_schema():
    contract = yaml.safe_load((SERVICENOW / "scripted_rest" / "fetcher.yaml").read_text())
    assert {f["env"] for f in contract["target_schema"].values()} == set(GENERIC_ENV)
    assert {s["env"] for s in contract["secrets"]} == {scripted_rest.USERNAME_ENV, scripted_rest.PASSWORD_ENV}


def test_generic_gives_each_target_its_own_evidence_set():
    from framework.config_loader import discover_fetchers
    from framework.targets import entry_evidence_sets

    fetchers = discover_fetchers(REPO_ROOT)
    fetcher = fetchers["servicenow_scripted_rest"]
    entry = {"use": "servicenow_scripted_rest", "targets": [
        {"name": "priority-cases", "title": "Priority Cases", "url": URL},
        {"name": "security cases", "url": URL},
        {"name": "cases", "url": URL},
    ]}
    assert [(s.reference_id, s.name) for s in entry_evidence_sets(entry, fetcher)] == [
        ("EVD-SERVICENOW-PRIORITY-CASES", "ServiceNow Priority Cases"),
        ("EVD-SERVICENOW-SECURITY-CASES", "ServiceNow security cases"),
        # The same set servicenow_cases uploads to, so moving to a target keeps its history.
        (fetchers["servicenow_cases"].evidence_set.reference_id, "ServiceNow cases"),
    ]
