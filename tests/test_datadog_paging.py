"""The Datadog fetchers' paging: a failed page is never reported as success.

No network and no credentials. `requests.request`, which the shared helper in
fetchers/datadog/_shared/datadog_paging.py makes every call through, is
replaced by a fake Datadog that serves a fixed number of records with each
endpoint's own paging scheme (page number, offset, start/count or cursor) and
fails on a chosen page.

What this proves, for every fetcher that pages:
  - a full walk collects every record and reports success (exit 0);
  - an error on a later page keeps the records collected so far, marks the
    evidence partial_failure with the page reached, and exits 1 with the
    partial_failure code;
  - a 401 on the first page is a failure (auth_failed, exit 1), never "empty";
  - a 200 page whose record list is missing or null is a failed page (an error
    on the first page, partial_failure later), never "none found";
  - a Cloud SIEM 403 or 404 on the first page reads as "not enabled" only when
    the content pack states report onboarding; otherwise it is a failure, and
    the same status on a later page is a partial failure;
  - after a later-page error, every summary figure counted from the list is
    null, not a number that looks complete;
  - a 429 is retried after the X-RateLimit-Reset wait;
  - a missing environment variable is a bad_config failure.

What it cannot prove: that a live Datadog tenant pages exactly the way the API
reference says it does. That needs one run against a real organization.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import pytest
import requests

REPO_ROOT = Path(__file__).resolve().parent.parent
DATADOG = REPO_ROOT / "fetchers" / "datadog"
sys.path.insert(0, str(DATADOG / "_shared"))

import datadog_paging  # noqa: E402

BASE_URL = "https://api.datadog.example.invalid"


# --- a fake Datadog ------------------------------------------------------------


class FakeResponse:
    def __init__(self, status: int, body: Any, headers: Optional[Dict[str, str]] = None) -> None:
        self.status_code = status
        self._body = body
        self.headers = headers or {}

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise requests.exceptions.HTTPError(f"{self.status_code} Error", response=self)  # type: ignore[arg-type]

    def json(self) -> Any:
        if isinstance(self._body, Exception):
            raise self._body
        return self._body


class Scheme:
    """How one endpoint pages, and how it shapes a page body."""

    def __init__(
        self,
        method: str,
        path: str,
        page_size: int,
        index: Callable[[Dict[str, Any], Dict[str, Any], int], int],
        body: Callable[[List[Dict[str, Any]], int, bool], Any],
    ) -> None:
        self.method = method
        self.path = path
        self.page_size = page_size
        self.index = index
        self.body = body


def by_number(param: str) -> Callable[[Dict[str, Any], Dict[str, Any], int], int]:
    return lambda params, _body, _size: int(params[param])


def by_offset(param: str) -> Callable[[Dict[str, Any], Dict[str, Any], int], int]:
    def index(params: Dict[str, Any], _body: Dict[str, Any], size: int) -> int:
        offset = int(params[param])
        assert offset % size == 0, f"offset {offset} is not on a page boundary"
        return offset // size

    return index


def by_last_id(params: Dict[str, Any], _body: Dict[str, Any], size: int) -> int:
    return -(-params["id_offset"] // size)  # ids run from 1 without a gap


def by_cursor(_params: Dict[str, Any], body: Dict[str, Any], _size: int) -> int:
    cursor = body["page"].get("cursor")
    return int(cursor[1:]) if cursor else 0


def by_query_cursor(params: Dict[str, Any], _body: Dict[str, Any], _size: int) -> int:
    cursor = params.get("page[cursor]")
    return int(cursor[1:]) if cursor else 0


# datadog_monitors_list reads these beside its monitors; tests/test_datadog_monitors_list.py covers them.
MONITOR_EXTRAS = {f"{BASE_URL}/api/v2/{path}" for path in ("downtime", "monitor/notification_rule", "monitor/policy")}


class FakeDatadog:
    """Serves `total` records; page `fail_at` answers `fail_status` or raises `fail_exc`."""

    def __init__(
        self,
        scheme: Scheme,
        total: int,
        make_record: Callable[[int], Dict[str, Any]],
        fail_at: Optional[Any] = None,
        fail_status: Optional[int] = None,
        fail_exc: Optional[Exception] = None,
    ) -> None:
        self.scheme = scheme
        self.records = [make_record(i) for i in range(total)]
        self.fail_at = fail_at
        self.fail_status = fail_status
        self.fail_exc = fail_exc
        self.pages_served: List[int] = []

    def _fail(self) -> FakeResponse:
        if self.fail_exc is not None:
            raise self.fail_exc
        return FakeResponse(self.fail_status or 500, {"errors": ["synthetic failure"]})

    def __call__(self, method: str, url: str, headers: Any = None, params: Any = None,
                 json: Any = None, timeout: Any = None) -> FakeResponse:
        if url in MONITOR_EXTRAS:
            return FakeResponse(200, {"data": [], "meta": {"page": {"total_filtered_count": 0}}})
        assert url == BASE_URL + self.scheme.path, url
        assert method == self.scheme.method
        assert headers["DD-API-KEY"] == "test-api-key"
        params = params or {}
        # GET /api/v1/hosts?count=1 is infra_agent_checks' total-count request.
        if params == {"count": 1}:
            if self.fail_at == "total":
                return self._fail()
            return FakeResponse(200, {"total_matching": len(self.records), "host_list": self.records[:1]})
        size = self.scheme.page_size
        idx = self.scheme.index(params, json or {}, size)
        if idx == self.fail_at:
            return self._fail()
        self.pages_served.append(idx)
        chunk = self.records[idx * size:(idx + 1) * size]
        more = (idx + 1) * size < len(self.records)
        body = self.scheme.body(chunk, idx, more)
        if self.scheme.path == "/api/v1/hosts":  # the hosts API reports the match count on every page
            body["total_matching"] = len(self.records)
        return FakeResponse(200, body)


# --- the fetchers under test ---------------------------------------------------


def data_body(chunk: List[Dict[str, Any]], _idx: int, _more: bool) -> Any:
    return {"data": chunk}


def incidents_body(chunk: List[Dict[str, Any]], idx: int, _more: bool) -> Any:
    # The documented meta.pagination has no `total`.
    return {"data": chunk, "meta": {"pagination": {"offset": idx * 100, "next_offset": (idx + 1) * 100, "size": 100}}}


def signals_body(chunk: List[Dict[str, Any]], idx: int, more: bool) -> Any:
    return {"data": chunk, "meta": {"page": {"after": f"c{idx + 1}" if more else None}}}


def hosts_body(chunk: List[Dict[str, Any]], _idx: int, _more: bool) -> Any:
    return {"host_list": chunk, "total_returned": len(chunk)}


def containers_body(chunk: List[Dict[str, Any]], idx: int, more: bool) -> Any:
    return {"data": chunk, "meta": {"pagination": {"next_cursor": f"c{idx + 1}" if more else None}}}


# A creation time inside every lookback window the tests use.
RECENT = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S.000Z")

FETCHERS: Dict[str, Dict[str, Any]] = {
    "apm_services": {
        "scheme": Scheme("GET", "/api/v2/services/definitions", 100, by_number("page[number]"), data_body),
        "record": lambda i: {"attributes": {"schema": {"dd-service": f"svc-{i}", "team": "team-a"}}},
        "total": 250,
    },
    "monitors_list": {
        "scheme": Scheme("GET", "/api/v1/monitor", 100, by_last_id, lambda c, _i, _m: c),
        "record": lambda i: {"id": i + 1, "name": f"monitor-{i}", "type": "metric alert", "overall_state": "OK"},
        "total": 250,
    },
    "incidents_list": {
        "scheme": Scheme("GET", "/api/v2/incidents", 100, by_offset("page[offset]"), incidents_body),
        "record": lambda i: {"id": f"inc-{i}", "attributes": {"title": f"incident {i}", "created": RECENT}},
        "total": 250,
    },
    "siem_detection_rules": {
        "scheme": Scheme("GET", "/api/v2/security_monitoring/rules", 100, by_number("page[number]"), data_body),
        "record": lambda i: {"id": f"rule-{i}", "name": f"rule {i}", "isEnabled": True,
                             "isDefault": False, "type": "log_detection"},
        "total": 250,
    },
    "siem_signals": {
        "scheme": Scheme("POST", "/api/v2/security_monitoring/signals/search", 100, by_cursor, signals_body),
        "record": lambda i: {"id": f"sig-{i}", "attributes": {"status": "open"}},
        "total": 250,
    },
    "infra_agent_checks": {
        "scheme": Scheme("GET", "/api/v1/hosts", 1000, by_offset("start"), hosts_body),
        "record": lambda i: {"name": f"host-{i}", "meta": {"agent_checks": [["disk", "disk", "", "OK", "", "", []]]}},
        "total": 2500,
    },
    "agent_hosts": {
        "scheme": Scheme("GET", "/api/v1/hosts", 1000, by_offset("start"), hosts_body),
        "record": lambda i: {"id": i, "name": f"host-{i}", "up": True,
                             "meta": {"platform": "linux", "agent_version": "7.50.0"}},
        "total": 2500,
    },
    "containers": {
        "scheme": Scheme("GET", "/api/v2/containers", 1000, by_query_cursor, containers_body),
        "record": lambda i: {"attributes": {"container_id": f"ctr-{i}", "name": f"app-{i}", "state": "running",
                                            "image_name": "registry.example/app", "tags": ["env:prod"]}},
        "total": 2500,
    },
}


def load(short: str) -> Any:
    path = DATADOG / short / "fetcher.py"
    spec = importlib.util.spec_from_file_location(f"datadog_{short}_under_test", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    monkeypatch.setenv("DATADOG_API_KEY", "test-api-key")
    monkeypatch.setenv("DATADOG_APP_KEY", "test-app-key")
    monkeypatch.setenv("DATADOG_BASE_URL", BASE_URL)
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
    return tmp_path


def run(short: str, fake: Callable[..., FakeResponse], monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    module = load(short)
    # main() reads a .env file; keep the test off the working tree. Fetchers on
    # fetcher_run.run_fetcher() find it with dotenv_path(), stubbed here so no .env loads whatever
    # python-dotenv is installed (before 1.2.0 it ignores PYTHON_DOTENV_DISABLED); the others still
    # call load_dotenv themselves.
    monkeypatch.setenv("PYTHON_DOTENV_DISABLED", "1")
    if "fetcher_run" in sys.modules:
        monkeypatch.setattr(sys.modules["fetcher_run"], "dotenv_path", lambda: None)
    if hasattr(module, "load_dotenv"):
        monkeypatch.setattr(module, "load_dotenv", lambda *a, **k: None)
    monkeypatch.setattr(datadog_paging.requests, "request", fake)
    code = module.main()
    evidence = json.loads((tmp_path / f"datadog_{short}.json").read_text())
    status_file = tmp_path / "status.json"
    status = json.loads(status_file.read_text()) if status_file.exists() else None
    return code, evidence, status


def fake_for(short: str, **kwargs: Any) -> FakeDatadog:
    spec = FETCHERS[short]
    return FakeDatadog(spec["scheme"], kwargs.pop("total", spec["total"]), spec["record"], **kwargs)


ALL = sorted(FETCHERS)


# --- a full walk -------------------------------------------------------------


@pytest.mark.parametrize("short", ALL)
def test_full_walk_reports_success(short: str, env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = fake_for(short)
    code, evidence, status = run(short, fake, monkeypatch, env)

    assert code == 0
    assert status is None
    assert evidence["status"] == "success"
    assert evidence["record_count"] == FETCHERS[short]["total"]
    assert evidence["metadata"] == {"partial_failure": False, "api_failures": []}
    # Paging by the last id ends on an empty page, not on a short one.
    assert fake.pages_served == ([0, 1, 2, 3] if short == "monitors_list" else [0, 1, 2])


# --- a failure part-way through ---------------------------------------------


@pytest.mark.parametrize("short", ALL)
def test_mid_pagination_error_is_partial_failure(short: str, env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = fake_for(short, fail_at=1, fail_status=500)
    code, evidence, status = run(short, fake, monkeypatch, env)

    page_size = FETCHERS[short]["scheme"].page_size
    assert code == 1
    assert evidence["status"] == "partial_failure"
    # The first page's records are kept, not thrown away and not padded.
    assert evidence["record_count"] == page_size
    assert evidence["metadata"]["partial_failure"] is True
    [failure] = evidence["metadata"]["api_failures"]
    assert failure["status_code"] == 500
    assert failure["pages_completed"] == 1
    assert failure["page"] in {
        "page 1", f"page[offset]={page_size}", f"start={page_size}", "page[cursor]=c1", f"id_offset={page_size}"}
    assert failure["page"] in evidence["message"]
    assert status is not None and status["code"] == "partial_failure"
    assert failure["page"] in status["error"]


# Summary keys that do not come from the paged list, so they stay set after a
# later-page error. Every other summary figure must be null.
KEPT_SUMMARY: Dict[str, set] = {
    "incidents_list": {"lookback_days"},
    "siem_signals": {"lookback_days", "date_range"},
}
TOTAL_KEY = {
    "apm_services": "total_services",
    "monitors_list": "total_monitors",
    "incidents_list": "total_incidents",
    "siem_detection_rules": "total_rules",
    "siem_signals": "total_signals",
    "infra_agent_checks": "total_check_runs",
    "agent_hosts": "total_hosts",
    "containers": "total_containers",
}


@pytest.mark.parametrize("short", ALL)
def test_mid_pagination_error_nulls_the_summary_counts(short: str, env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A count from an incomplete list is a lower bound. It must not read as a total."""
    fake = fake_for(short, fail_at=1, fail_status=500)
    _code, evidence, _status = run(short, fake, monkeypatch, env)

    summary = evidence["summary"]
    assert summary[TOTAL_KEY[short]] is None
    assert {k for k, v in summary.items() if v is not None} == KEPT_SUMMARY.get(short, set())
    # The records read stay in the evidence.
    assert len(evidence["data"]) == evidence["record_count"] > 0


@pytest.mark.parametrize("short", ALL)
def test_mid_pagination_connection_error_is_partial_failure(
    short: str, env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = fake_for(short, fail_at=2, fail_exc=requests.exceptions.ConnectionError("connection reset"))
    code, evidence, status = run(short, fake, monkeypatch, env)

    assert code == 1
    assert evidence["status"] == "partial_failure"
    assert evidence["record_count"] == 2 * FETCHERS[short]["scheme"].page_size
    assert evidence["metadata"]["api_failures"][0]["type"] == "ConnectionError"
    assert status is not None and status["code"] == "partial_failure"


@pytest.mark.parametrize("short", ALL)
def test_mid_pagination_bad_json_is_partial_failure(short: str, env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = fake_for(short)
    real_call = fake.__call__

    def broken_second_page(*args: Any, **kwargs: Any) -> FakeResponse:
        response = real_call(*args, **kwargs)
        if fake.pages_served == [0, 1]:
            return FakeResponse(200, ValueError("Expecting value: line 1 column 1"))
        return response

    code, evidence, _status = run(short, broken_second_page, monkeypatch, env)
    assert code == 1
    assert evidence["status"] == "partial_failure"


# --- a failure on the first page ---------------------------------------------


@pytest.mark.parametrize("short", ALL)
def test_first_page_401_is_failure_not_empty(short: str, env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fail_at: Any = "total" if short == "infra_agent_checks" else 0
    fake = fake_for(short, fail_at=fail_at, fail_status=401)
    code, evidence, status = run(short, fake, monkeypatch, env)

    assert code == 1
    assert evidence["status"] == "error"
    assert "record_count" not in evidence
    assert status == {"code": "auth_failed", "error": evidence["message"]}


@pytest.mark.parametrize("short", ALL)
def test_first_page_unreachable_is_target_unreachable_not_empty(
    short: str, env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fail_at: Any = "total" if short == "infra_agent_checks" else 0
    fake = fake_for(short, fail_at=fail_at, fail_exc=requests.exceptions.ConnectionError("connection refused"))
    code, evidence, status = run(short, fake, monkeypatch, env)

    assert code == 1
    assert evidence["status"] == "error"
    assert "record_count" not in evidence
    assert status == {"code": "target_unreachable", "error": evidence["message"]}


# A first-page failure with no matching code (a 500, a body that isn't JSON)
# is a failure with no code: nothing was collected, so it is not partial.
@pytest.mark.parametrize("short", ALL)
def test_first_page_500_is_failure_with_no_code(short: str, env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fail_at: Any = "total" if short == "infra_agent_checks" else 0
    code, evidence, status = run(short, fake_for(short, fail_at=fail_at, fail_status=500), monkeypatch, env)

    assert code == 1
    assert evidence["status"] == "error"
    assert evidence["metadata"]["partial_failure"] is False
    assert status == {"error": evidence["message"]}


@pytest.mark.parametrize("short", ALL)
def test_first_page_bad_json_is_failure_with_no_code(short: str, env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def bad_json(*_a: Any, **_k: Any) -> FakeResponse:
        return FakeResponse(200, ValueError("Expecting value: line 1 column 1"))

    code, evidence, status = run(short, bad_json, monkeypatch, env)

    assert code == 1
    assert evidence["status"] == "error"
    assert status == {"error": evidence["message"]}


@pytest.mark.parametrize(
    "short", ["apm_services", "incidents_list", "infra_agent_checks", "monitors_list", "agent_hosts", "containers"]
)
def test_first_page_403_is_failure_where_no_feature_gate(
    short: str, env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = fake_for(short, fail_at=0, fail_status=403)
    code, evidence, status = run(short, fake, monkeypatch, env)

    assert code == 1
    assert evidence["status"] == "error"
    assert status is not None and status["code"] == "not_authorized"


def test_infra_host_count_timeout_is_failure_not_no_hosts(env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = fake_for("infra_agent_checks", fail_at="total", fail_exc=requests.exceptions.ReadTimeout("timed out"))
    code, evidence, status = run("infra_agent_checks", fake, monkeypatch, env)

    assert code == 1
    assert evidence["status"] == "error"
    assert evidence.get("message") != "No hosts found"
    assert status is not None and status["code"] == "target_unreachable"


def test_the_monitor_list_has_time_to_come_in_one_answer(env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    waits: List[Any] = []
    fake = fake_for("monitors_list")

    def slow(method: str, url: str, **kwargs: Any) -> FakeResponse:
        if url.endswith("/api/v1/monitor"):
            waits.append(kwargs["timeout"])
        return fake(method, url, **kwargs)

    run("monitors_list", slow, monkeypatch, env)
    assert waits == [120] * 4

    slow_first = fake_for("monitors_list", fail_at=0, fail_exc=requests.exceptions.ReadTimeout("read timed out"))
    code, evidence, status = run("monitors_list", slow_first, monkeypatch, env)
    assert (code, evidence["status"]) == (1, "error")
    assert status is not None and status["code"] == "target_unreachable"


def test_infra_host_count_bad_json_is_failure(env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fake(method: str, url: str, **kwargs: Any) -> FakeResponse:
        return FakeResponse(200, ValueError("Expecting value"))

    code, evidence, _status = run("infra_agent_checks", fake, monkeypatch, env)
    assert code == 1
    assert evidence["status"] == "error"


# --- genuine emptiness and the SIEM feature gate ------------------------------


@pytest.mark.parametrize(
    "short", ["apm_services", "monitors_list", "incidents_list", "infra_agent_checks", "agent_hosts", "containers"]
)
def test_genuinely_empty_is_still_partial_or_empty(short: str, env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    code, evidence, status = run(short, fake_for(short, total=0), monkeypatch, env)

    assert code == 0
    assert status is None
    assert evidence["status"] == "partial_or_empty"
    assert evidence["metadata"] == {"partial_failure": False, "api_failures": []}


CONTENT_PACKS = "/api/v2/security_monitoring/content_packs/states"


def with_content_packs(fake: FakeDatadog, detail_type: str = "", status: int = 200) -> Callable[..., FakeResponse]:
    """`fake`, plus a content pack states endpoint that reports `detail_type`."""
    def call(method: str, url: str, headers: Any = None, params: Any = None,
             json: Any = None, timeout: Any = None) -> FakeResponse:
        if url == BASE_URL + CONTENT_PACKS:
            if status != 200:
                return FakeResponse(status, {"errors": ["synthetic failure"]})
            pack = {"attributes": {"details": {"type": detail_type}}}
            return FakeResponse(200, {"data": [pack, pack], "meta": {"sku": "test"}})
        return fake(method, url, headers, params, json, timeout)
    return call


@pytest.mark.parametrize("short", ["siem_detection_rules", "siem_signals"])
@pytest.mark.parametrize("http_status", [403, 404])
def test_siem_off_on_first_page_is_not_available_only_on_the_onboarding_signal(
    short: str, http_status: int, env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = with_content_packs(fake_for(short, fail_at=0, fail_status=http_status), "onboarding")
    code, evidence, status = run(short, fake, monkeypatch, env)

    assert code == 0
    assert status is None
    assert evidence["status"] == "not_available"
    assert evidence["data"]["siem_state"]["enabled"] is False
    assert evidence["metadata"] == {"partial_failure": False, "api_failures": []}


@pytest.mark.parametrize("short", ["siem_detection_rules", "siem_signals"])
def test_siem_403_with_siem_active_is_not_authorized(short: str, env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = with_content_packs(fake_for(short, fail_at=0, fail_status=403), "security_monitoring")
    code, evidence, status = run(short, fake, monkeypatch, env)

    assert code == 1
    assert evidence["status"] == "error"
    assert evidence["error_code"] == "not_authorized"
    assert evidence["siem_state"]["enabled"] is True
    assert status is not None and status["code"] == "not_authorized"


@pytest.mark.parametrize("short", ["siem_detection_rules", "siem_signals"])
def test_siem_404_with_unknown_siem_state_is_a_failure(short: str, env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = with_content_packs(fake_for(short, fail_at=0, fail_status=404), status=404)
    code, evidence, _status = run(short, fake, monkeypatch, env)

    assert code == 1
    assert evidence["status"] == "error"
    assert evidence["siem_state"]["enabled"] is None
    assert evidence["siem_state"]["status_code"] == 404


@pytest.mark.parametrize("short", ["siem_detection_rules", "siem_signals"])
def test_siem_403_after_first_page_is_partial_failure(short: str, env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    code, evidence, status = run(short, fake_for(short, fail_at=1, fail_status=403), monkeypatch, env)

    assert code == 1
    assert evidence["status"] == "partial_failure"
    assert evidence["record_count"] == 100
    assert status is not None and status["code"] == "partial_failure"


# --- the helper on its own -------------------------------------------------------


def test_incidents_walk_does_not_need_a_total(env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The incidents meta.pagination has no `total`; reading one stopped the walk after page 0."""
    fake = fake_for("incidents_list", total=230)
    code, evidence, _status = run("incidents_list", fake, monkeypatch, env)

    assert code == 0
    assert evidence["record_count"] == 230
    assert fake.pages_served == [0, 1, 2]


def test_walk_stops_at_the_page_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    """A server that ignores the paging parameters cannot loop forever, or read as success."""
    monkeypatch.setattr(datadog_paging, "MAX_PAGES", 3)

    def same_full_page(state: int):
        return [{"id": state}], state + 1

    records = datadog_paging.walk("Datadog list things", same_full_page, 0, lambda s: f"page {s}")
    assert len(records) == 3
    assert records.error is not None
    assert records.error.pages_completed == 3
    result = datadog_paging.with_paging_status({"status": "success"}, records)
    assert result["status"] == "partial_failure"


def test_a_non_list_page_body_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        datadog_paging.requests, "request",
        lambda *a, **k: FakeResponse(200, {"errors": ["not a list"]}),
    )
    with pytest.raises(datadog_paging.PagingError) as caught:
        datadog_paging.paginate_page_number(
            BASE_URL + "/api/v1/monitor", {}, operation="Datadog list monitors",
            page_size=100, size_param="page_size", number_param="page", records_key=None,
        )
    assert caught.value.pages_completed == 0
    assert isinstance(caught.value.cause, ValueError)


# containers reads pages with its own fetch step, so it checks `data` itself.
@pytest.mark.parametrize("bad_page, outcome", [(0, "error"), (1, "partial_failure")])
def test_containers_page_whose_data_is_not_a_list_is_a_failed_page(
    bad_page: int, outcome: str, env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = fake_for("containers")

    def dict_at_data(*args: Any, **kwargs: Any) -> FakeResponse:
        if by_query_cursor(kwargs.get("params") or {}, {}, 0) == bad_page:
            return FakeResponse(200, {"data": {"id": "not-a-list"}, "meta": {"pagination": {"next_cursor": None}}})
        return fake(*args, **kwargs)

    code, evidence, _status = run("containers", dict_at_data, monkeypatch, env)

    assert code == 1
    assert evidence["status"] == outcome
    assert evidence.get("record_count", 0) == bad_page * 1000
    [failure] = evidence["metadata"]["api_failures"]
    assert (failure["type"], failure["message"]) == ("ValueError", "expected a list at data, got dict")


# A 200 page whose record list is missing or null didn't have the shape the fetcher reads (an error
# body sent with a 200, a proxy page, a renamed field). It is a failed page, never "none found";
# test_genuinely_empty_is_still_partial_or_empty covers an empty list. GET /api/v1/monitor answers
# with a bare list, so its only absent-list body is a null one.
RECORD_KEY: Dict[str, Optional[str]] = {
    short: None if short == "monitors_list" else "host_list" if spec["scheme"].path == "/api/v1/hosts" else "data"
    for short, spec in FETCHERS.items()
}
WITHOUT_RECORDS = {"key missing": {"errors": ["sent with a 200"]}, "body null": None}


@pytest.mark.parametrize("short, page_body", [
    (short, body) for short in ALL for body in (["key missing", "key null"] if RECORD_KEY[short] else ["body null"])
])
@pytest.mark.parametrize("bad_page, outcome", [(0, "error"), (1, "partial_failure")])
def test_a_page_without_its_record_list_is_a_failed_page(
    short: str, page_body: str, bad_page: int, outcome: str, env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = fake_for(short)
    scheme, key = FETCHERS[short]["scheme"], RECORD_KEY[short]
    body = {key: None} if page_body == "key null" else WITHOUT_RECORDS[page_body]

    def without_records(*args: Any, **kwargs: Any) -> FakeResponse:
        params = kwargs.get("params") or {}
        if args[1] in MONITOR_EXTRAS:
            return fake(*args, **kwargs)
        if params != {"count": 1} and scheme.index(params, kwargs.get("json") or {}, scheme.page_size) == bad_page:
            return FakeResponse(200, body)
        return fake(*args, **kwargs)

    code, evidence, status = run(short, without_records, monkeypatch, env)

    assert code == 1
    assert evidence["status"] == outcome
    assert evidence.get("record_count", 0) == bad_page * scheme.page_size
    [failure] = evidence["metadata"]["api_failures"]
    message = f"no list at {key}: the key is missing or null" if key else "no list: the response body is null"
    assert (failure["type"], failure["message"]) == ("ValueError", message)
    if outcome == "partial_failure":
        assert evidence["summary"][TOTAL_KEY[short]] is None
        assert status is not None and status["code"] == "partial_failure"


# --- a walk that ends short of total_matching --------------------------------
# The hosts API reports `total_matching` on every page. A page that comes back short with no error
# ends the walk; the records read are then fewer than that count, which is a partial failure, never
# a complete list.

HOST_FETCHERS = ["agent_hosts", "infra_agent_checks"]


def _hosts_page(params: Dict[str, Any]) -> Optional[int]:
    """The walk's page index for a hosts request, or None for infra_agent_checks' count request."""
    return None if params == {"count": 1} else int(params["start"]) // 1000


@pytest.mark.parametrize("short", HOST_FETCHERS)
@pytest.mark.parametrize("short_page, served", [(0, 400), (1, 1500), (2, 2100)])
def test_a_walk_that_ends_short_of_total_matching_is_partial_failure(
    short: str, short_page: int, served: int, env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = fake_for(short)

    def short_at(*args: Any, **kwargs: Any) -> FakeResponse:
        response = fake(*args, **kwargs)
        if _hosts_page(kwargs.get("params") or {}) == short_page:
            response._body["host_list"] = response._body["host_list"][:served - short_page * 1000]
        return response

    code, evidence, status = run(short, short_at, monkeypatch, env)

    assert code == 1
    assert evidence["status"] == "partial_failure"
    assert evidence["metadata"]["partial_failure"] is True
    [failure] = evidence["metadata"]["api_failures"]
    assert failure["type"] == "ShortWalk"
    # Like a failed request, it names the page not read (where the missing hosts begin) and counts the pages read.
    assert failure["page"] == f"start={served}"
    assert failure["pages_completed"] == short_page + 1
    assert f"ended with {served} of the 2500 records total_matching reports" in failure["message"]
    assert evidence["summary"][TOTAL_KEY[short]] is None
    assert status is not None and status["code"] == "partial_failure"
    assert evidence["record_count"] == served  # one record per host read: kept, not dropped or padded


@pytest.mark.parametrize("short", HOST_FETCHERS)
def test_an_empty_first_page_with_hosts_counted_is_partial_failure_not_no_hosts(
    short: str, env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = fake_for(short)

    def empty_walk(*args: Any, **kwargs: Any) -> FakeResponse:
        response = fake(*args, **kwargs)
        if _hosts_page(kwargs.get("params") or {}) == 0:
            response._body["host_list"] = []
        return response

    code, evidence, status = run(short, empty_walk, monkeypatch, env)

    assert code == 1
    assert evidence["status"] == "partial_failure"
    assert evidence["message"] != "No hosts found"
    assert evidence["metadata"]["api_failures"][0]["type"] == "ShortWalk"
    assert status is not None and status["code"] == "partial_failure"


@pytest.mark.parametrize("short", HOST_FETCHERS)
def test_the_walk_is_checked_against_the_last_pages_count(
    short: str, env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Hosts that drop out of the 3-hour window during a walk lower the count; the newest count is the one
    compared."""
    fake = fake_for(short)

    def count_falls(*args: Any, **kwargs: Any) -> FakeResponse:
        response = fake(*args, **kwargs)
        if _hosts_page(kwargs.get("params") or {}) == 0:
            response._body["total_matching"] = 2600
        return response

    code, evidence, _status = run(short, count_falls, monkeypatch, env)

    assert code == 0
    assert evidence["status"] == "success"
    assert evidence["metadata"] == {"partial_failure": False, "api_failures": []}


@pytest.mark.parametrize("short", HOST_FETCHERS)
def test_a_walk_longer_than_total_matching_is_not_checked(
    short: str, env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """More unique hosts than the count (hosts that started reporting during the walk) reads as
    complete. A host read twice counts once first (test_a_host_read_twice_counts_once)."""
    fake = fake_for(short)

    def count_low(*args: Any, **kwargs: Any) -> FakeResponse:
        response = fake(*args, **kwargs)
        if _hosts_page(kwargs.get("params") or {}) is not None:
            response._body["total_matching"] = 2400
        return response

    code, evidence, _status = run(short, count_low, monkeypatch, env)

    assert code == 0
    assert evidence["status"] == "success"


@pytest.mark.parametrize("short", HOST_FETCHERS)
@pytest.mark.parametrize("count", ["missing", None, "2500", True])
@pytest.mark.parametrize("bad_page, outcome", [(0, "error"), (1, "partial_failure")])
def test_a_hosts_page_without_an_integer_total_matching_is_a_failed_page(
    short: str, count: Any, bad_page: int, outcome: str, env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = fake_for(short)

    def without_count(*args: Any, **kwargs: Any) -> FakeResponse:
        response = fake(*args, **kwargs)
        if _hosts_page(kwargs.get("params") or {}) == bad_page:
            if count == "missing":
                del response._body["total_matching"]
            else:
                response._body["total_matching"] = count
        return response

    code, evidence, _status = run(short, without_count, monkeypatch, env)

    assert code == 1
    assert evidence["status"] == outcome
    [failure] = evidence["metadata"]["api_failures"]
    assert failure["type"] == "ValueError"
    assert failure["message"].startswith("no integer count at total_matching")


# --- a host read twice ---------------------------------------------------------
# Offset paging on a list that moves between pages can read a host twice and skip another. The walk
# asks for the hosts sorted by name, drops a host id it has already read, and then checks the unique
# hosts against `total_matching`.


def moved_hosts(short: str, joined: bool = False,
                ids: Callable[[int], Dict[str, Any]] = lambda i: {"id": i}) -> Callable[..., FakeResponse]:
    """2500 hosts, host i identified by `ids(i)`; from the second page on, the list has moved one place,
    so each page starts with the host the page before ended on. With `joined`, the move is a host that
    joined after page 0 and sorts first: the later pages count it, and the walk never reads it."""
    hosts = [{**{k: v for k, v in FETCHERS[short]["record"](i).items() if k != "id"}, **ids(i)} for i in range(2500)]

    def serve(method: str, url: str, headers: Any = None, params: Any = None, **_: Any) -> FakeResponse:
        params = params or {}
        if params == {"count": 1}:
            return FakeResponse(200, {"total_matching": len(hosts), "host_list": hosts[:1]})
        start = int(params["start"])
        low = max(start - 1, 0)
        return FakeResponse(200, {"host_list": hosts[low:low + 1000],
                                  "total_matching": len(hosts) + (1 if joined and start else 0)})

    return serve


@pytest.mark.parametrize("short", HOST_FETCHERS)
def test_a_host_read_twice_counts_once(short: str, env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    code, evidence, status = run(short, moved_hosts(short), monkeypatch, env)

    assert code == 0
    assert status is None
    assert evidence["status"] == "success"
    assert evidence["record_count"] == 2500  # one record per host: the repeat is gone, not counted
    assert evidence["summary"][TOTAL_KEY[short]] == 2500
    assert evidence["metadata"] == {"partial_failure": False, "api_failures": []}


@pytest.mark.parametrize("short", HOST_FETCHERS)
def test_a_host_read_twice_cannot_hide_a_skipped_host(short: str, env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    code, evidence, status = run(short, moved_hosts(short, joined=True), monkeypatch, env)

    assert code == 1
    assert evidence["status"] == "partial_failure"
    [failure] = evidence["metadata"]["api_failures"]
    assert failure["type"] == "ShortWalk"
    assert failure["message"] == ("the walk ended with 2500 of the 2501 records total_matching reports; "
                                  "1 record(s) read twice were dropped, so the list moved between pages")
    assert (failure["page"], failure["pages_completed"]) == ("start=2501", 3)
    assert evidence["record_count"] == 2500
    assert evidence["summary"][TOTAL_KEY[short]] is None
    assert status is not None and status["code"] == "partial_failure"


@pytest.mark.parametrize("ids", [lambda i: {"id": i} if i % 2 == 0 else {"aws_id": ""}, lambda i: {}],
                         ids=["odd_hosts_blank_aws_id", "no_id_or_aws_id"])
@pytest.mark.parametrize("short", HOST_FETCHERS)
def test_a_host_with_no_id_read_twice_cannot_hide_a_skipped_host(
    short: str, ids: Callable[[int], Dict[str, Any]], env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With no usable `id` or `aws_id`, the name is the host's identity, so the repeat (odd host 999) is still
    dropped and can't stand in for the host that joined."""
    code, evidence, status = run(short, moved_hosts(short, joined=True, ids=ids), monkeypatch, env)

    assert code == 1
    assert evidence["status"] == "partial_failure"
    [failure] = evidence["metadata"]["api_failures"]
    assert failure["type"] == "ShortWalk"
    assert failure["message"] == ("the walk ended with 2500 of the 2501 records total_matching reports; "
                                  "1 record(s) read twice were dropped, so the list moved between pages")
    assert evidence["record_count"] == 2500
    assert status is not None and status["code"] == "partial_failure"


@pytest.mark.parametrize("short", HOST_FETCHERS)
def test_hosts_with_a_blank_aws_id_are_never_merged(short: str, env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A blank `aws_id` (and no `id`) can't tell two hosts apart, so no host is dropped as a repeat."""
    hosts = [{**{k: v for k, v in FETCHERS[short]["record"](i).items() if k != "id"}, "aws_id": ""}
             for i in range(2500)]

    def serve(method: str, url: str, headers: Any = None, params: Any = None, **_: Any) -> FakeResponse:
        params = params or {}
        if params == {"count": 1}:
            return FakeResponse(200, {"total_matching": len(hosts), "host_list": hosts[:1]})
        start = int(params["start"])
        return FakeResponse(200, {"host_list": hosts[start:start + 1000], "total_matching": len(hosts)})

    code, evidence, status = run(short, serve, monkeypatch, env)

    assert code == 0
    assert status is None
    assert evidence["status"] == "success"
    assert evidence["record_count"] == 2500
    assert evidence["metadata"] == {"partial_failure": False, "api_failures": []}


@pytest.mark.parametrize("short", HOST_FETCHERS)
def test_hosts_are_read_sorted_by_name(short: str, env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = fake_for(short)
    walked: List[Dict[str, Any]] = []

    def recording(*args: Any, **kwargs: Any) -> FakeResponse:
        params = kwargs.get("params") or {}
        if _hosts_page(params) is not None:
            walked.append(params)
        return fake(*args, **kwargs)

    code, _evidence, _status = run(short, recording, monkeypatch, env)

    assert code == 0
    assert [p["start"] for p in walked] == [0, 1000, 2000]
    assert all((p["sort_field"], p["sort_dir"]) == ("name", "asc") for p in walked)


def test_dedupe_keeps_the_first_read_and_every_record_without_an_id(monkeypatch: pytest.MonkeyPatch) -> None:
    """An EC2 host carries `aws_id` in place of `id`; a record with neither is never dropped."""
    page = [{"id": 1, "n": "a"}, {"id": 1, "n": "b"}, {"aws_id": "i-1", "n": "c"}, {"id": None, "aws_id": "i-1"},
            {"name": "x"}, {"name": "x"}, {"id": "1"}]
    monkeypatch.setattr(datadog_paging.requests, "request", lambda *a, **k: FakeResponse(200, {"data": page}))

    records = datadog_paging.paginate_offset(BASE_URL + "/api/v1/hosts", {}, operation="Datadog list hosts",
                                             page_size=1000, dedupe_keys=("id", "aws_id"))

    assert records == [{"id": 1, "n": "a"}, {"aws_id": "i-1", "n": "c"}, {"name": "x"}, {"name": "x"}, {"id": "1"}]
    assert records.error is None


def test_dedupe_skips_a_blank_or_bool_id_for_the_next_key(monkeypatch: pytest.MonkeyPatch) -> None:
    page = [{"aws_id": "", "n": "a"}, {"aws_id": "", "n": "b"}, {"id": True, "n": "c"}, {"id": True, "n": "d"},
            {"id": "", "aws_id": "i-2", "n": "e"}, {"aws_id": "i-2", "n": "f"}, {"id": False, "aws_id": 7, "n": "g"},
            {"aws_id": 7, "n": "h"}]
    monkeypatch.setattr(datadog_paging.requests, "request", lambda *a, **k: FakeResponse(200, {"data": page}))

    records = datadog_paging.paginate_offset(BASE_URL + "/api/v1/hosts", {}, operation="Datadog list hosts",
                                             page_size=1000, dedupe_keys=("id", "aws_id"))

    assert [r["n"] for r in records] == ["a", "b", "c", "d", "e", "g"]


def test_offset_walks_without_a_total_key_are_not_checked(monkeypatch: pytest.MonkeyPatch) -> None:
    """incidents pages by offset with no count in its body; a short page still just ends the walk."""
    pages = [{"data": [{"id": i} for i in range(100)], "total_matching": 900}, {"data": [{"id": 100}]}]
    monkeypatch.setattr(datadog_paging.requests, "request", lambda *a, **k: FakeResponse(200, pages.pop(0)))
    records = datadog_paging.paginate_offset(BASE_URL + "/api/v2/incidents", {}, operation="Datadog list incidents",
                                             page_size=100)
    assert len(records) == 101
    assert records.error is None


# --- rate limits ---------------------------------------------------------------


def test_429_is_retried_after_the_reset_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    waits: List[float] = []
    monkeypatch.setattr(datadog_paging.time, "sleep", waits.append)
    answers = [
        FakeResponse(429, {"errors": ["Rate limit exceeded"]}, {"X-RateLimit-Reset": "7"}),
        FakeResponse(200, [{"id": 1}]),
    ]
    monkeypatch.setattr(datadog_paging.requests, "request", lambda *a, **k: answers.pop(0))

    records = datadog_paging.paginate_page_number(
        BASE_URL + "/api/v1/monitor", {}, operation="Datadog list monitors",
        page_size=100, size_param="page_size", number_param="page", records_key=None,
    )
    assert list(records) == [{"id": 1}]
    assert records.error is None
    assert waits == [7.0]


def test_429_wait_has_a_cap_and_a_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    capped = FakeResponse(429, {}, {"X-RateLimit-Reset": "3600"})
    assert datadog_paging.rate_limit_wait(capped, 0) == datadog_paging.MAX_RATE_LIMIT_WAIT
    no_header = FakeResponse(429, {})
    assert [datadog_paging.rate_limit_wait(no_header, n) for n in range(3)] == [2.0, 4.0, 8.0]


def test_429_that_does_not_clear_fails_as_rate_limited(env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(datadog_paging.time, "sleep", lambda _s: None)
    calls: List[int] = []

    def always_429(*_a: Any, **_k: Any) -> FakeResponse:
        calls.append(1)
        return FakeResponse(429, {"errors": ["Rate limit exceeded"]}, {"X-RateLimit-Reset": "1"})

    code, evidence, status = run("monitors_list", always_429, monkeypatch, env)
    assert code == 1
    assert evidence["status"] == "error"
    assert status is not None and status["code"] == "rate_limited"
    assert len(calls) == datadog_paging.RATE_LIMIT_RETRIES + 1


def test_429_on_a_later_page_is_retried_not_partial(env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(datadog_paging.time, "sleep", lambda _s: None)
    fake = fake_for("monitors_list")
    limited = {"done": False}

    def once_429_on_page_1(method: str, url: str, headers: Any = None, params: Any = None,
                           json: Any = None, timeout: Any = None) -> FakeResponse:
        if params and params.get("id_offset") == 100 and not limited["done"]:
            limited["done"] = True
            return FakeResponse(429, {"errors": ["Rate limit exceeded"]}, {"X-RateLimit-Reset": "1"})
        return fake(method, url, headers, params, json, timeout)

    code, evidence, _status = run("monitors_list", once_429_on_page_1, monkeypatch, env)
    assert code == 0
    assert evidence["status"] == "success"
    assert evidence["summary"]["total_monitors"] == 250


# --- missing configuration -------------------------------------------------------


@pytest.mark.parametrize("short", ALL + ["incident_timelines"])
def test_missing_api_key_is_bad_config(short: str, env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DATADOG_API_KEY")

    def no_calls(*_a: Any, **_k: Any) -> FakeResponse:
        raise AssertionError("no request without credentials")

    code, evidence, status = run(short, no_calls, monkeypatch, env)
    assert code == 1
    assert evidence["status"] == "error"
    assert evidence["error_code"] == "bad_config"
    assert evidence["metadata"] == {"partial_failure": False, "api_failures": []}
    assert status is not None and status["code"] == "bad_config"


# --- incident timelines ------------------------------------------------------------


TIMELINE_PREFIX = "/api/v2/incidents/"
TIMELINE_SUFFIX = "/relationships/timeline_cells"


def timelines_fake(
    incidents: FakeDatadog, failing: Optional[Dict[str, int]] = None
) -> Callable[..., FakeResponse]:
    """`incidents` for the incidents walk, plus one markdown cell per incident
    timeline; the incident ids in `failing` answer with their status."""
    failing = failing or {}

    def call(method: str, url: str, headers: Any = None, params: Any = None,
             json: Any = None, timeout: Any = None) -> FakeResponse:
        path = url[len(BASE_URL):]
        if path.startswith(TIMELINE_PREFIX) and path.endswith(TIMELINE_SUFFIX):
            incident_id = path[len(TIMELINE_PREFIX):-len(TIMELINE_SUFFIX)]
            if incident_id in failing:
                return FakeResponse(failing[incident_id], {"errors": ["synthetic failure"]})
            cell = {"id": f"cell-{incident_id}", "attributes": {"cell_type": "markdown",
                                                               "content": {"content": "note"}}}
            return FakeResponse(200, {"data": [cell]})
        return incidents(method, url, headers, params, json, timeout)

    return call


def run_timelines(fake: Callable[..., FakeResponse], monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    return run("incident_timelines", fake, monkeypatch, tmp_path)


def test_timelines_walk_does_not_need_a_total(env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The old walk read `meta.pagination.total`, which the API does not send, and stopped after 100."""
    incidents = fake_for("incidents_list", total=230)
    code, evidence, _status = run_timelines(timelines_fake(incidents), monkeypatch, env)

    assert code == 0
    assert evidence["status"] == "success"
    assert len(evidence["data"]) == 230
    assert evidence["summary"]["total_timeline_cells"] == 230
    assert incidents.pages_served == [0, 1, 2]
    assert evidence["metadata"] == {"partial_failure": False, "api_failures": []}


def test_timelines_first_page_401_is_failure_not_empty(env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    incidents = fake_for("incidents_list", fail_at=0, fail_status=401)
    code, evidence, status = run_timelines(timelines_fake(incidents), monkeypatch, env)

    assert code == 1
    assert evidence["status"] == "error"
    assert evidence.get("message") != "No incidents found in the lookback window"
    assert status == {"code": "auth_failed", "error": evidence["message"]}


def test_timelines_later_incidents_page_error_is_partial_failure(env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    incidents = fake_for("incidents_list", fail_at=1, fail_status=500)
    code, evidence, status = run_timelines(timelines_fake(incidents), monkeypatch, env)

    assert code == 1
    assert evidence["status"] == "partial_failure"
    assert len(evidence["data"]) == 100
    assert evidence["summary"]["total_timeline_cells"] is None
    assert status is not None and status["code"] == "partial_failure"


@pytest.mark.parametrize("body", [{"errors": ["sent with a 200"]}, {"data": None}])
def test_timelines_timeline_without_its_data_list_is_a_failed_read(
    body: Dict[str, Any], env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = timelines_fake(fake_for("incidents_list", total=3))

    def call(method: str, url: str, **kwargs: Any) -> FakeResponse:
        if url == f"{BASE_URL}{TIMELINE_PREFIX}inc-1{TIMELINE_SUFFIX}":
            return FakeResponse(200, body)
        return fake(method, url, **kwargs)

    code, evidence, status = run_timelines(call, monkeypatch, env)

    assert code == 1
    assert evidence["status"] == "partial_failure"
    by_id = {t["incident_id"]: t for t in evidence["data"]}
    assert (by_id["inc-1"]["cell_count"], by_id["inc-1"]["timeline_cells"]) == (None, None)
    assert by_id["inc-0"]["cell_count"] == 1
    [failure] = evidence["metadata"]["api_failures"]
    assert (failure["incident_id"], failure["message"]) == ("inc-1", "no list at data: the key is missing or null")
    assert status is not None and status["code"] == "partial_failure"


def test_timelines_failed_timeline_read_is_not_an_empty_timeline(env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    incidents = fake_for("incidents_list", total=3)
    code, evidence, status = run_timelines(timelines_fake(incidents, {"inc-1": 403}), monkeypatch, env)

    assert code == 1
    assert evidence["status"] == "partial_failure"
    by_id = {t["incident_id"]: t for t in evidence["data"]}
    assert by_id["inc-1"]["timeline_cells"] is None
    assert by_id["inc-1"]["cell_count"] is None
    assert by_id["inc-0"]["cell_count"] == 1
    [failure] = evidence["metadata"]["api_failures"]
    assert failure["incident_id"] == "inc-1"
    assert failure["status_code"] == 403
    assert evidence["metadata"]["partial_failure"] is True
    assert evidence["summary"]["incidents_with_timeline"] is None
    assert evidence["summary"]["lookback_days"] == 90
    assert status is not None and status["code"] == "partial_failure"
