"""Unit tests for fetchers/sentinelone/cloud_detection_rules."""

from __future__ import annotations

import importlib.util
import json
import re
from datetime import datetime
from pathlib import Path

import pytest
import requests

REPO_ROOT = Path(__file__).resolve().parent.parent
FETCHER_PATH = REPO_ROOT / "fetchers" / "sentinelone" / "cloud_detection_rules" / "fetcher.py"

URL = "https://console.example.invalid"
QUERIES = f"{URL}/sdl/v2/api/queries"
TAG = {"X-Dataset-Query-Forward-Tag": "shard-7"}
RULES = {"data": [{"id": "r1", "lastAlertTime": None, "updatedAt": "2026-12-01T00:00:00Z"}], "pagination": {"nextCursor": None}}
ROWS = [["CloudTrail", 1200], ["SentinelOne", 300]]
RUNNING = {"id": "q1", "stepsCompleted": 1, "stepsTotal": 4, "data": None}
DONE = {"id": "q1", "stepsCompleted": 4, "stepsTotal": 4,
        "data": {"columns": [{"name": "dataSource.name"}, {"name": "Count"}], "values": ROWS}}


def _resp(status: int, payload=None, headers=None) -> requests.Response:
    response = requests.Response()
    response.status_code = status
    response._content = b"" if payload is None else json.dumps(payload).encode()
    response.headers.update(headers or {})
    return response


@pytest.fixture
def collect(monkeypatch, tmp_path):
    """Run main() against scripted query responses; returns (exit code, evidence, status, query calls)."""
    spec = importlib.util.spec_from_file_location("sentinelone_cloud_detection_rules_fetcher", FETCHER_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    def _collect(*answers):
        queue, calls = list(answers), []

        def request(method, url, **kwargs):
            calls.append((method, url, kwargs))
            answer = _resp(204) if method == "DELETE" else queue.pop(0)
            if isinstance(answer, Exception):
                raise answer
            return answer

        status_file = tmp_path / "status.json"
        for key, value in {"SENTINELONE_API_URL": f"{URL}/", "SENTINELONE_API_TOKEN": "fake-token",
                           "EVIDENCE_DIR": str(tmp_path), "FETCHER_STATUS_FILE": str(status_file)}.items():
            monkeypatch.setenv(key, value)
        monkeypatch.setattr(mod, "load_dotenv", lambda: None)
        monkeypatch.setattr(mod.requests, "get", lambda *a, **k: _resp(200, RULES))
        monkeypatch.setattr(mod.requests, "request", request)
        monkeypatch.setattr(mod.time, "sleep", lambda _: None)
        code = mod.main()
        evidence = json.loads((tmp_path / "sentinelone_cloud_detection_rules.json").read_text())
        status = json.loads(status_file.read_text()) if status_file.exists() else None
        assert not queue, "the fetcher did not use every scripted answer"
        return code, evidence, status, calls

    return _collect


def test_a_query_that_finishes_at_launch_needs_no_poll(collect):
    code, evidence, status, calls = collect(_resp(200, DONE, TAG))
    assert (code, status) == (0, None)
    assert evidence["analysis"]["data_sources"] == ROWS
    assert evidence["api_failures"] == []
    assert [(method, url) for method, url, _ in calls] == [("POST", QUERIES), ("DELETE", f"{QUERIES}/q1")]


def test_the_launch_uses_bearer_auth_a_scope_and_a_one_hour_window(collect):
    *_, calls = collect(_resp(200, DONE, TAG))
    kwargs = calls[0][2]
    body = kwargs["json"]
    assert kwargs["headers"]["Authorization"] == "Bearer fake-token"
    assert (body["queryType"], body["tenant"], body["pq"]["resultType"]) == ("PQ", True, "TABLE")
    start, end = (datetime.fromisoformat(body[k].replace("Z", "+00:00")) for k in ("startTime", "endTime"))
    assert (end - start).total_seconds() == 3600


def test_a_running_query_is_polled_with_the_forward_tag(collect):
    code, evidence, _, calls = collect(_resp(200, RUNNING, TAG), _resp(200, RUNNING), _resp(200, DONE))
    assert code == 0 and evidence["analysis"]["data_sources"] == ROWS
    assert [method for method, *_ in calls] == ["POST", "GET", "GET", "DELETE"]
    assert all(kwargs["headers"]["X-Dataset-Query-Forward-Tag"] == "shard-7" for _, _, kwargs in calls[1:])
    assert calls[1][2]["params"] == {"lastStepSeen": 1}


def test_the_evidence_keeps_the_text_that_validators_read(collect):
    """Validators read `"<source>", <count>` from the file, and `"status": "error"` when the query fails."""
    _, evidence, *_ = collect(_resp(200, DONE, TAG))
    assert re.findall(r'"(CloudTrail|SentinelOne)"\s*,\s*(\d+)', json.dumps(evidence, indent=2)) == [
        ("CloudTrail", "1200"), ("SentinelOne", "300")]


@pytest.mark.parametrize("answers", [
    [_resp(503), _resp(200, DONE, TAG)],
    [_resp(429), _resp(200, DONE, TAG)],
    [requests.exceptions.ConnectionError("reset"), _resp(200, DONE, TAG)],
    [_resp(200, RUNNING, TAG), _resp(404), _resp(200, DONE, TAG)],  # the query expired
], ids=["503", "429", "connection", "expired"])
def test_a_temporary_error_launches_the_query_again(collect, answers):
    code, evidence, *_ = collect(*answers)
    assert code == 0 and evidence["analysis"]["data_sources"] == ROWS


@pytest.mark.parametrize("answers, reason", [
    ([_resp(403)], "HTTP 403"),
    ([_resp(404)], "HTTP 404"),
    ([_resp(503)] * 3, "HTTP 503"),
    ([_resp(200, RUNNING, TAG), _resp(400)], "HTTP 400"),
    ([_resp(200, RUNNING)], "no X-Dataset-Query-Forward-Tag"),
    ([_resp(200)], "not a JSON object"),
    ([_resp(200, {**DONE, "data": None}, TAG)], "without a result table"),
    ([_resp(200, {**DONE, "partialResultsDueToTimeLimit": True}, TAG)], "not complete"),
    ([_resp(200, {**DONE, "omittedEvents": 5000}, TAG)], "left out 5000 events"),
    ([_resp(200, {**DONE, "data": {**DONE["data"], "omittedEvents": 7}}, TAG)], "left out 7 events"),
], ids=["403", "404", "503", "poll-400", "no-tag", "not-json", "no-table", "partial", "omitted", "omitted-in-data"])
def test_a_failed_query_fails_the_run_and_keeps_the_rules(collect, answers, reason):
    code, evidence, status, _ = collect(*answers)
    assert code == 1
    assert status["code"] == "partial_failure" and reason in status["error"]
    assert evidence["data"] == RULES["data"]
    assert evidence["analysis"]["data_sources"]["status"] == "error"
    assert "data_sources_query" not in evidence["analysis"]
    assert [f["endpoint"] for f in evidence["api_failures"]] == [QUERIES]


def test_an_empty_table_passes_with_a_notice_and_shows_what_was_covered(collect, capsys):
    empty = {**DONE, "omittedEvents": 0, "data": {**DONE["data"], "values": []}}
    code, evidence, _, calls = collect(_resp(200, empty, TAG))
    sent = calls[0][2]["json"]
    assert code == 0 and evidence["analysis"]["data_sources"] == []
    assert evidence["analysis"]["data_sources_query"] == {
        "scope": "every account the token can read", "start_time": sent["startTime"], "end_time": sent["endTime"]}
    assert re.search(r"(?m)^NOTICE: no data source sent events", capsys.readouterr().out)


def test_a_query_that_never_finishes_fails_and_is_deleted(collect, monkeypatch):
    clock = iter(range(0, 10_000, 100))
    monkeypatch.setattr("time.monotonic", lambda: next(clock))
    code, _, status, calls = collect(_resp(200, RUNNING, TAG), _resp(200, RUNNING))
    assert code == 1 and "did not finish" in status["error"]
    assert calls[-1][0] == "DELETE"
