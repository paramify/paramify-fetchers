"""Offline tests for servicenow/advisory_tasks: a fake requests.Session answers
each GET from a list of canned responses."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest
import requests
import yaml

FETCHER = Path(__file__).resolve().parent.parent / "fetchers" / "servicenow" / "advisory_tasks"
URL = "https://example.servicenowservices.com/api/x_scope/paramify_advisory/tasks"
PREFIX = "SERVICENOW_ADVISORY_TASKS_"


class FakeResponse:
    def __init__(self, status: int, body):
        self.status_code = status
        self._body = body
        self.text = json.dumps(body)
        self.headers = {"Content-Type": "application/json"}

    def json(self):
        return self._body


def task(n: int, **extra) -> dict:
    return {
        "sys_id": f"id{n}",
        "number": f"ADVR{n}",
        "state": {"value": "1", "label": "Open"},
        "priority": {"value": "1", "label": "1 - Critical"},
        "vendor": {"value": "tenable", "label": "Tenable"},
        "disposition": None,
        "change_request": None,
        "paramify_poam_id": "",
        "reviewed_on": None,
        "closed_at": None,
        **extra,
    }


def page(tasks, total, next_offset=None, watermark=None):
    meta = {"total": total, "count": len(tasks), "next_offset": next_offset, "high_watermark": watermark,
            "source_instance": "https://example/", "generated_at": "2026-12-30T00:00:00Z"}
    return FakeResponse(200, {"result": {"meta": meta, "tasks": tasks}})


def journal(entries):
    return FakeResponse(200, {"result": {"sys_id": "x", "journal": entries}})


@pytest.fixture
def fetch(monkeypatch, tmp_path):
    """Run the fetcher against canned responses; return (exit, evidence, calls, status)."""
    spec = importlib.util.spec_from_file_location("servicenow_advisory_tasks", FETCHER / "fetcher.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    # A developer's .env must not leak a real credential into the run.
    monkeypatch.setattr(mod, "load_dotenv", lambda *a, **k: None)
    monkeypatch.setattr("time.sleep", lambda s: None)
    for name in ("UPDATED_SINCE", "STATE", "ACTIVE", "SOURCE", "INCLUDE_JOURNAL"):
        monkeypatch.delenv(PREFIX + name, raising=False)
    for k, v in {
        "SERVICENOW_USERNAME": "svc",
        "SERVICENOW_PASSWORD": "pw",
        PREFIX + "API_URL": URL,
        "EVIDENCE_DIR": str(tmp_path / "evidence"),
        "FETCHER_STATUS_FILE": str(tmp_path / "status.json"),
    }.items():
        monkeypatch.setenv(k, v)

    def _run(responses, **env):
        calls = []
        queue = list(responses)

        def fake_request(self, method, url, params=None, timeout=None, **kw):
            assert (method, self.auth, kw.get("allow_redirects")) == ("GET", ("svc", "pw"), False)
            calls.append((url, dict(params or {})))
            return queue.pop(0)

        monkeypatch.setattr(requests.Session, "request", fake_request)
        for k, v in env.items():
            monkeypatch.setenv(PREFIX + k, v)
        code = mod.main()
        out = tmp_path / "evidence" / "servicenow_advisory_tasks.json"
        status = tmp_path / "status.json"
        assert not queue, "every canned response should be used"
        return (code, json.loads(out.read_text()) if out.exists() else None, calls,
                json.loads(status.read_text()) if status.exists() else None)

    return _run


def test_follows_next_offset_and_documents_the_summary(fetch, assert_summary_documented):
    done = task(3, disposition="Patched", change_request={"value": "c"}, paramify_poam_id="P1",
                reviewed_on="2026-12-02T00:00:00Z", closed_at="2026-12-03T00:00:00Z",
                state={"value": "3", "label": "Closed"})
    # Page 1 is shorter than the limit: only next_offset decides whether there is more.
    code, out, calls, status = fetch([
        page([task(1), task(2)], 3, next_offset=2, watermark="2026-12-05T00:00:00Z"),
        page([done], 3, watermark="2026-12-06T00:00:00Z"),
    ])
    assert (code, status) == (0, None)
    assert calls == [(URL, {"limit": 500, "offset": 0}), (URL, {"limit": 500, "offset": 2})]
    assert out["tasks"] == [task(1), task(2), done]
    assert out["metadata"]["high_watermark"] == "2026-12-06T00:00:00Z"
    assert out["metadata"]["filters"] == {}
    assert out["summary"] == {
        "total_tasks": 3,
        "tasks_by_vendor": {"Tenable": 3},
        "tasks_by_priority": {"1 - Critical": 3},
        "tasks_by_state": {"Open": 2, "Closed": 1},
        "tasks_closed": 1,
        "tasks_reviewed": 1,
        "tasks_with_disposition": 1,
        "tasks_with_change_request": 1,
        "tasks_with_poam": 1,
    }
    assert_summary_documented("servicenow/advisory_tasks", out["summary"])


def test_no_tasks_is_a_success(fetch):
    code, out, *_ = fetch([page([], 0)])
    assert code == 0
    assert (out["tasks"], out["summary"]["total_tasks"], out["metadata"]["high_watermark"]) == ([], 0, None)


def test_filters_are_sent_on_every_page_and_recorded(fetch):
    code, out, calls, _ = fetch(
        [page([task(1)], 2, next_offset=1), page([task(2)], 2)],
        UPDATED_SINCE="2026-12-01T00:00:00Z", STATE="1,2", ACTIVE="True", SOURCE="abc",
    )
    filters = {"updated_since": "2026-12-01T00:00:00Z", "state": "1,2", "active": "true", "source": "abc"}
    assert code == 0
    assert out["metadata"]["filters"] == filters
    assert [c[1] for c in calls] == [{**filters, "limit": 500, "offset": o} for o in (0, 1)]


@pytest.mark.parametrize("name", ["ACTIVE", "INCLUDE_JOURNAL"])
def test_invalid_flag_is_refused(fetch, name):
    code, out, calls, status = fetch([], **{name: "maybe"})
    assert (code, out, calls, status["code"]) == (1, None, [], "bad_config")


def test_task_skipped_by_an_edit_during_the_walk_is_recovered(fetch):
    # Task 1 is edited after page 1 and moves to the end, so page 2 starts after task 3.
    code, out, calls, _ = fetch([
        page([task(1), task(2)], 4, next_offset=2),
        page([task(4), task(1)], 4),
        page([task(2), task(3)], 4, next_offset=2),
        page([task(4), task(1)], 4),
    ])
    assert code == 0
    assert {t["sys_id"] for t in out["tasks"]} == {"id1", "id2", "id3", "id4"}
    assert len(calls) == 4


def test_total_that_never_matches_fails_without_evidence(fetch):
    code, out, calls, status = fetch([page([task(1)], 2)] * 3)
    assert (code, out, len(calls), status["code"]) == (1, None, 3, "partial_failure")


def test_total_that_changes_between_pages_starts_again(fetch):
    code, out, calls, _ = fetch([
        page([task(1), task(2)], 4, next_offset=2), page([task(4)], 3),
        page([task(2), task(3)], 3, next_offset=2), page([task(4)], 3),
    ])
    assert code == 0
    assert [t["sys_id"] for t in out["tasks"]] == ["id2", "id3", "id4"]


def test_next_offset_that_does_not_advance_fails(fetch):
    code, out, _, status = fetch([page([task(1)], 2, next_offset=0)])
    assert (code, out, status["code"]) == (1, None, "bad_config")


@pytest.mark.parametrize("result", [
    {"tasks": []},
    {"meta": {"total": 0}, "tasks": []},
    {"meta": {"total": 1, "next_offset": None}},
    {"meta": {"total": 1, "next_offset": None}, "tasks": [{"number": "ADVR1"}]},
])
def test_unexpected_answer_fails(fetch, result):
    code, out, _, status = fetch([FakeResponse(200, {"result": result})])
    assert (code, out, status["code"]) == (1, None, "bad_config")


def test_failed_page_writes_no_evidence(fetch):
    code, out, _, status = fetch([page([task(1)], 2, next_offset=1), FakeResponse(403, {})])
    assert (code, out, status["code"]) == (1, None, "not_authorized")


def test_journal_is_added_to_each_task(fetch):
    entry = {"type": "work_notes", "created_at": "2026-12-11T15:20:30Z", "created_by": "u", "text": "t"}
    code, out, calls, _ = fetch([page([task(1), task(2)], 2), journal([entry]), journal([])], INCLUDE_JOURNAL="true")
    assert code == 0
    assert [t["journal"] for t in out["tasks"]] == [[entry], []]
    assert calls[1:] == [(f"{URL}/id1", {"include": "journal"}), (f"{URL}/id2", {"include": "journal"})]


def test_failed_journal_is_partial_and_keeps_the_tasks(fetch):
    code, out, _, status = fetch(
        [page([task(1), task(2)], 2), FakeResponse(404, {}), journal([])], INCLUDE_JOURNAL="true"
    )
    assert (code, status["code"]) == (1, "partial_failure")
    assert [t["journal"] for t in out["tasks"]] == [None, []]
    assert out["metadata"]["partial_failure"] is True
    assert [(f["operation"], f["type"]) for f in out["metadata"]["api_failures"]] == [
        ("GET journal of ADVR1", "bad_config")
    ]


def test_rejected_credential_during_journals_stops_the_run(fetch):
    code, out, _, status = fetch([page([task(1), task(2)], 2), FakeResponse(401, {})], INCLUDE_JOURNAL="true")
    assert (code, out, status["code"]) == (1, None, "auth_failed")


def test_env_vars_are_declared_in_the_contract():
    contract = yaml.safe_load((FETCHER / "fetcher.yaml").read_text())
    declared = {s["env"] for s in contract["secrets"]} | {c["env"] for c in contract["config_schema"].values()}
    names = ("API_URL", "UPDATED_SINCE", "STATE", "ACTIVE", "SOURCE", "INCLUDE_JOURNAL")
    assert declared == {"SERVICENOW_USERNAME", "SERVICENOW_PASSWORD", *(PREFIX + n for n in names)}
