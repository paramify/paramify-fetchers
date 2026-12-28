"""datadog_log_archives, datadog_log_indexes and datadog_log_pipelines: a 200 body with no record list fails the run.

Each fetcher makes one read. An empty list is "none found"; a missing or null list is a body
without the shape the fetcher reads (an error body sent with a 200, a proxy page), so the run
fails with an `api_failures` entry instead of reporting none. No network.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

import pytest

DATADOG = Path(__file__).resolve().parent.parent / "fetchers" / "datadog"
BASE_URL = "https://api.example.invalid"

ARCHIVE = {"type": "archives", "id": "a1", "attributes": {
    "name": "archive", "query": "*", "state": "WORKING", "include_tags": False,
    "destination": {"type": "s3", "bucket": "dd-archive", "path": "/logs"}}}
INDEX = {"name": "main", "filter": {"query": "*"}, "num_retention_days": 15, "daily_limit": 300000000,
         "is_rate_limited": False, "exclusion_filters": []}
PIPELINE = {"id": "p1", "type": "pipeline", "name": "pipeline", "is_enabled": True, "is_read_only": False,
            "filter": {"query": "source:app"}, "processors": []}

# short name, operation, a body with one record, an empty body, bodies with no record list
CASES = {
    "log_archives": ("Datadog list log archives", {"data": [ARCHIVE]}, {"data": []},
                     [{"errors": ["sent with a 200"]}, {"data": None}, {}]),
    "log_indexes": ("Datadog list log indexes", {"indexes": [INDEX]}, {"indexes": []},
                    [{"errors": ["sent with a 200"]}, {"indexes": None}, {}, None]),
    "log_pipelines": ("Datadog list log pipelines", [PIPELINE], [],
                      [{"errors": ["sent with a 200"]}, {"data": None}, {}, None]),
}
NO_LIST = [(short, body) for short, case in CASES.items() for body in case[3]]


class FakeResponse:
    def __init__(self, status: int, body: Any) -> None:
        self.status_code, self._body = status, body
        self.headers: Dict[str, str] = {}

    def raise_for_status(self) -> None:
        import requests
        if self.status_code >= 400:
            raise requests.exceptions.HTTPError(f"{self.status_code} Error", response=self)

    def json(self) -> Any:
        return self._body


def load(short: str) -> Any:
    spec = importlib.util.spec_from_file_location(f"datadog_{short}_reads_under_test", DATADOG / short / "fetcher.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def run(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    """Run the fetcher's main() against one response; returns (exit code, evidence, status file)."""

    def _run(short: str, status: int, body: Any) -> Tuple[int, Dict[str, Any], Optional[Dict[str, Any]]]:
        module = load(short)
        monkeypatch.setenv("DATADOG_API_KEY", "test-api-key")
        monkeypatch.setenv("DATADOG_APP_KEY", "test-app-key")
        monkeypatch.setenv("DATADOG_BASE_URL", BASE_URL)
        monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
        monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
        monkeypatch.setenv("PYTHON_DOTENV_DISABLED", "1")
        if "fetcher_run" in sys.modules:
            monkeypatch.setattr(sys.modules["fetcher_run"], "dotenv_path", lambda: None)
        if hasattr(module, "load_dotenv"):
            monkeypatch.setattr(module, "load_dotenv", lambda *a, **k: None)
        reply = lambda *a, **k: FakeResponse(status, body)  # noqa: E731
        monkeypatch.setattr(module.requests, "request", reply)
        monkeypatch.setattr(module.requests, "get", reply)
        code = module.main()
        evidence = json.loads((tmp_path / f"datadog_{short}.json").read_text())
        status_path = tmp_path / "status.json"
        return code, evidence, json.loads(status_path.read_text()) if status_path.exists() else None

    return _run


@pytest.mark.parametrize("short, body", NO_LIST)
def test_a_body_without_its_record_list_fails_never_reads_as_none(short, body, run):
    operation = CASES[short][0]
    code, evidence, status = run(short, 200, body)

    assert code == 1
    assert evidence["status"] == "error"
    assert "data" not in evidence and "summary" not in evidence
    assert evidence["metadata"]["partial_failure"] is False
    [failure] = evidence["metadata"]["api_failures"]
    assert (failure["operation"], failure["type"]) == (operation, "ValueError")
    assert failure["message"].startswith(("no list", "expected a list"))
    assert status is not None


@pytest.mark.parametrize("short", CASES)
def test_an_empty_list_still_reads_as_none(short, run):
    code, evidence, status = run(short, 200, CASES[short][2])

    assert code == 0
    assert status is None
    assert evidence["status"] == "partial_or_empty"
    assert evidence["record_count"] == 0
    assert evidence["metadata"] == {"partial_failure": False, "api_failures": []}


@pytest.mark.parametrize("short", CASES)
def test_a_list_reads_as_records(short, run):
    code, evidence, status = run(short, 200, CASES[short][1])

    assert code == 0
    assert status is None
    assert evidence["status"] == "success"
    assert evidence["record_count"] == 1
    assert evidence["metadata"] == {"partial_failure": False, "api_failures": []}


def test_pipelines_read_a_dict_body_at_data_or_pipelines(run):
    for body in ({"data": [PIPELINE]}, {"pipelines": [PIPELINE]}):
        code, evidence, _ = run("log_pipelines", 200, body)
        assert (code, evidence["record_count"]) == (0, 1)


@pytest.mark.parametrize("short", CASES)
@pytest.mark.parametrize("status, code", [(401, "auth_failed"), (403, "not_authorized")])
def test_a_refused_read_fails_with_its_code(short, status, code, run):
    exit_code, evidence, status_file = run(short, status, {"errors": ["Forbidden"]})

    assert exit_code == 1
    assert (evidence["status"], evidence["error_code"]) == ("error", code)
    assert evidence["metadata"]["api_failures"][0]["status_code"] == status
    assert status_file["code"] == code
