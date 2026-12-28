"""paramify/issues_past_sla against an in-process fake of the Paramify REST API.

The fetcher is loaded by path and `requests.get` is replaced, so these tests make
no network call and need no credentials. The fetcher is a script the runner
exec's, not an importable package, which is why there is no `from fetchers...`
import to make (same loading as tests/test_ver_disposition.py).

Run: ``pytest tests/test_paramify_issues_past_sla.py``
"""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest
import requests

REPO_ROOT = Path(__file__).resolve().parent.parent
FETCHER = REPO_ROOT / "fetchers" / "paramify" / "issues_past_sla" / "fetcher.py"

PROJECT_ID = "00000000-0000-4000-8000-000000000000"
AS_OF = "2026-12-01T00:00:00Z"
STATUS_CODES = {"auth_failed", "not_authorized", "target_unreachable", "rate_limited",
                "bad_config", "partial_failure", "internal_error", "input_failed"}


@pytest.fixture(scope="module")
def fetcher():
    spec = importlib.util.spec_from_file_location("issues_past_sla_under_test", FETCHER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FakeResponse:
    def __init__(self, payload: Any, status_code: int = 200) -> None:
        self._payload = payload
        self.status_code = status_code

    def json(self) -> Any:
        return self._payload

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            error = requests.exceptions.HTTPError(f"HTTP {self.status_code}")
            error.response = self  # type: ignore[assignment]
            raise error


class FakeParamifyAPI:
    """GET /issues, and nothing else: an unexpected call fails loudly rather than
    returning an empty body a fetcher could mistake for a clean program."""

    def __init__(self, payload: Any, status_code: int = 200, exc: Optional[Exception] = None,
                 pages: Optional[List[Any]] = None) -> None:
        self.payload, self.status_code, self.exc = payload, status_code, exc
        self.pages = pages
        self.calls: List[Dict[str, Any]] = []

    def get(self, url, headers=None, params=None, timeout=None):  # noqa: ANN001
        self.calls.append({"url": url, "params": dict(params or {}), "headers": dict(headers or {})})
        if self.exc is not None:
            raise self.exc
        if not url.endswith("/issues"):
            raise AssertionError(f"unexpected call: {url}")
        if self.pages is not None:
            cursor = (params or {}).get("cursor")
            index = 0 if not cursor else int(cursor)
            return FakeResponse(self.pages[index], self.status_code)
        return FakeResponse(self.payload, self.status_code)


class Run:
    def __init__(self, rc: int, evidence_dir: Path, status_file: Path, api: FakeParamifyAPI) -> None:
        self.rc, self.api = rc, api
        files = sorted(evidence_dir.glob("*.json")) if evidence_dir.exists() else []
        self.path = files[0] if files else None
        self.evidence = json.loads(self.path.read_text()) if self.path else None
        self.status = json.loads(status_file.read_text()) if status_file.exists() else None

    @property
    def summary(self) -> Dict[str, Any]:
        return self.evidence["summary"]

    def issue(self, poam_id: str) -> Dict[str, Any]:
        return next(i for i in self.evidence["issues"] if i["poam_id"] == poam_id)


def run_fetcher(fetcher, tmp_path, monkeypatch, issues=None, *, payload=None, status_code=200,
                exc=None, env=None, program="Example Program", pages=None) -> Run:
    tmp_path.mkdir(parents=True, exist_ok=True)
    monkeypatch.chdir(tmp_path)
    # find_dotenv() walks up from the fetcher's own file, so without this the repo's
    # root .env supplies live values (a token, a project id) to every test below.
    monkeypatch.setattr(fetcher, "load_dotenv", lambda *a, **k: None)
    for name in list(os.environ):
        if name.startswith(("PARAMIFY_", "EVIDENCE_", "FETCHER_")):
            monkeypatch.delenv(name, raising=False)
    evidence_dir, status_file = tmp_path / "evidence", tmp_path / "status.json"
    monkeypatch.setenv("PARAMIFY_API_TOKEN", "fake-token")
    monkeypatch.setenv("PARAMIFY_PROJECT_ID", PROJECT_ID)
    monkeypatch.setenv("PARAMIFY_PROGRAM_NAME", program)
    monkeypatch.setenv("PARAMIFY_API_BASE_URL", "https://paramify.invalid/api/v0")
    monkeypatch.setenv("PARAMIFY_SLA_AS_OF", AS_OF)
    monkeypatch.setenv("EVIDENCE_DIR", str(evidence_dir))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(status_file))
    for name, value in (env or {}).items():
        monkeypatch.setenv(name, value)
    api = FakeParamifyAPI(payload if payload is not None else {"issues": issues or []}, status_code, exc, pages)
    monkeypatch.setattr(requests, "get", api.get)
    return Run(fetcher.main(), evidence_dir, status_file, api)


def issue(poam_id: str, level: str = "CRITICAL", *, created="2026-11-01T00:00:00Z",
          observations=None, due_date=None, due_date_source=None, deviations=(),
          status="OPEN", issue_type="VULNERABILITY") -> Dict[str, Any]:
    body: Dict[str, Any] = {
        "id": f"id-{poam_id}", "poamId": poam_id, "level": level, "status": status,
        "type": issue_type, "createdAt": created, "deviations": list(deviations),
    }
    if observations is not None:
        body["observations"] = observations
    if due_date is not None:
        body["dueDate"] = due_date
    if due_date_source is not None:
        body["dueDateSource"] = due_date_source
    return body


def accepted(kind: str = "OPERATIONAL_REQUIREMENT") -> Dict[str, Any]:
    return {"type": kind, "deviationMetadata": {"status": "ACCEPTED", "acceptanceStatusDate": "2026-11-10T00:00:00Z"}}


# --- the claim ------------------------------------------------------------- #

def test_an_issue_past_its_timeline_is_past_sla(fetcher, tmp_path, monkeypatch):
    run = run_fetcher(fetcher, tmp_path, monkeypatch, [issue("V-1", "CRITICAL", created="2026-11-01T00:00:00Z")])
    assert run.rc == 0
    record = run.issue("V-1")
    assert record["sla_bucket"] == "critical" and record["sla_days"] == 2
    assert record["sla_due"] == "2026-11-03T00:00:00Z"
    assert record["past_sla"] is True and record["days_past_sla"] == 28
    assert run.summary["past_sla"] == 1 and run.summary["past_sla_critical_high"] == 1
    assert run.summary["past_sla_by_bucket"]["critical"] == 1


def test_an_issue_within_its_timeline_is_not_past_sla(fetcher, tmp_path, monkeypatch):
    run = run_fetcher(fetcher, tmp_path, monkeypatch, [issue("V-2", "LOW", created="2026-11-20T00:00:00Z")])
    assert run.rc == 0
    record = run.issue("V-2")
    assert record["sla_bucket"] == "low" and record["sla_due"] == "2027-05-19T00:00:00Z"
    assert record["past_sla"] is False and record["days_past_sla"] is None
    assert run.summary["past_sla"] == 0 and run.summary["open_by_bucket"]["low"] == 1


def test_an_accepted_deviation_is_excluded_but_still_reported(fetcher, tmp_path, monkeypatch):
    run = run_fetcher(fetcher, tmp_path, monkeypatch,
                      [issue("V-3", "HIGH", created="2026-01-01T00:00:00Z", deviations=[accepted()])])
    assert run.rc == 0
    record = run.issue("V-3")
    assert record["accepted_deviation"] is True and record["past_sla"] is False
    assert run.summary["past_sla"] == 0 and run.summary["accepted_deviation"] == 1


def test_a_pending_deviation_does_not_excuse_an_overdue_issue(fetcher, tmp_path, monkeypatch):
    pending = {"type": "OPERATIONAL_REQUIREMENT", "deviationMetadata": {"status": "PENDING"}}
    run = run_fetcher(fetcher, tmp_path, monkeypatch,
                      [issue("V-4", "HIGH", created="2026-01-01T00:00:00Z", deviations=[pending])])
    assert run.issue("V-4")["accepted_deviation"] is False
    assert run.summary["past_sla"] == 1


# --- hand-set due dates ----------------------------------------------------- #

def test_a_due_date_pushed_past_the_timeline_is_a_mismatch(fetcher, tmp_path, monkeypatch):
    run = run_fetcher(fetcher, tmp_path, monkeypatch, [
        issue("V-5", "HIGH", created="2026-11-20T00:00:00Z", due_date="2027-06-01T00:00:00Z",
              due_date_source="MANUAL")])
    assert run.rc == 0
    record = run.issue("V-5")
    assert record["past_sla"] is False, "it is not yet past the timeline -- only its due date is"
    assert record["due_date_mismatch"] is True and record["stored_due_date"] == "2027-06-01T00:00:00Z"
    assert run.summary["due_date_mismatch"] == 1
    assert run.summary["due_date_mismatch_by_bucket"]["high"] == 1


def test_a_due_date_within_the_timeline_is_not_a_mismatch(fetcher, tmp_path, monkeypatch):
    run = run_fetcher(fetcher, tmp_path, monkeypatch, [
        issue("V-6", "HIGH", created="2026-11-20T00:00:00Z", due_date="2026-12-10T00:00:00Z",
              due_date_source="MANUAL")])
    assert run.issue("V-6")["due_date_mismatch"] is False
    assert run.summary["due_date_mismatch"] == 0


def test_a_policy_set_due_date_source_is_not_a_mismatch(fetcher, tmp_path, monkeypatch):
    issues = [issue("V-7", "HIGH", created="2026-11-20T00:00:00Z", due_date="2027-06-01T00:00:00Z",
                    due_date_source="SLA_POLICY")]
    run = run_fetcher(fetcher, tmp_path, monkeypatch, issues,
                      env={"PARAMIFY_SLA_DUE_DATE_SOURCES": "sla_policy"})
    assert run.issue("V-7")["due_date_mismatch"] is False
    assert run.evidence["sla_policy"]["due_date_sla_sources"] == ["SLA_POLICY"]


def test_an_issue_with_no_due_date_is_not_a_mismatch(fetcher, tmp_path, monkeypatch):
    run = run_fetcher(fetcher, tmp_path, monkeypatch, [issue("V-8", "HIGH", created="2026-11-20T00:00:00Z")])
    record = run.issue("V-8")
    assert record["stored_due_date"] is None and record["due_date_mismatch"] is False


# --- where the detection date comes from ------------------------------------ #

def test_detection_uses_the_earliest_non_closure_observation(fetcher, tmp_path, monkeypatch):
    observations = [
        {"type": "CLOSURE", "createdAt": "2026-01-01T00:00:00Z"},
        {"type": "SCAN", "createdAt": "2026-10-05T00:00:00Z"},
        {"type": "SCAN", "createdAt": "2026-09-05T00:00:00Z"},
    ]
    run = run_fetcher(fetcher, tmp_path, monkeypatch,
                      [issue("V-9", "MODERATE", created="2026-11-25T00:00:00Z", observations=observations)])
    record = run.issue("V-9")
    assert record["detected_at"] == "2026-09-05T00:00:00Z"
    assert record["detected_at_source"] == "observation"
    assert run.summary["detected_at_sources"]["observation"] == 1


def test_an_issue_with_no_observations_falls_back_to_its_created_time(fetcher, tmp_path, monkeypatch):
    run = run_fetcher(fetcher, tmp_path, monkeypatch,
                      [issue("V-10", "MODERATE", created="2026-08-01T00:00:00Z", observations=[])])
    record = run.issue("V-10")
    assert record["detected_at"] == "2026-08-01T00:00:00Z"
    assert record["detected_at_source"] == "issue_created_at"
    assert record["past_sla"] is True


def test_an_issue_with_no_usable_date_is_not_determined_rather_than_passing(fetcher, tmp_path, monkeypatch):
    run = run_fetcher(fetcher, tmp_path, monkeypatch, [issue("V-11", "CRITICAL", created="")])
    record = run.issue("V-11")
    assert record["detected_at"] is None and record["detected_at_source"] == "unavailable"
    assert record["sla_due"] is None
    assert record["past_sla"] is None, "an issue we could not measure must not read as within SLA"
    assert record["due_date_mismatch"] is None
    assert run.summary["sla_not_determined"] == 1 and run.summary["past_sla"] == 0


# --- levels the map does not name ------------------------------------------- #

def test_an_unmapped_level_is_reported_not_dropped(fetcher, tmp_path, monkeypatch):
    run = run_fetcher(fetcher, tmp_path, monkeypatch, [issue("V-12", "CHILL", created="2026-01-01T00:00:00Z")])
    assert run.rc == 0
    record = run.issue("V-12")
    assert record["level"] == "CHILL" and record["sla_bucket"] is None
    assert record["sla_days"] is None and record["past_sla"] is None
    assert run.summary["unmapped_levels"] == ["CHILL"]
    assert run.summary["open_by_bucket"]["unmapped"] == 1
    assert run.summary["sla_not_determined"] == 1


def test_the_level_map_can_name_another_level(fetcher, tmp_path, monkeypatch):
    run = run_fetcher(fetcher, tmp_path, monkeypatch, [issue("V-13", "CHILL", created="2026-01-01T00:00:00Z")],
                      env={"PARAMIFY_SLA_LEVEL_MAP": "CHILL=low,CRITICAL=critical"})
    assert run.issue("V-13")["sla_bucket"] == "low"
    assert run.summary["unmapped_levels"] == []


def test_an_issue_with_no_level_at_all_is_unmapped(fetcher, tmp_path, monkeypatch):
    run = run_fetcher(fetcher, tmp_path, monkeypatch, [issue("V-14", None, created="2026-01-01T00:00:00Z")])
    assert run.issue("V-14")["sla_bucket"] is None
    assert run.summary["unmapped_levels"] == ["(unset)"]


# --- scope ------------------------------------------------------------------ #

def test_closed_issues_are_not_measured(fetcher, tmp_path, monkeypatch):
    run = run_fetcher(fetcher, tmp_path, monkeypatch, [
        issue("V-15", "CRITICAL", created="2026-01-01T00:00:00Z", status="CLOSED"),
        issue("V-16", "CRITICAL", created="2026-11-29T00:00:00Z"),
    ])
    assert [i["poam_id"] for i in run.evidence["issues"]] == ["V-16"]
    assert run.summary["total_open_issues"] == 1


def test_the_type_is_bucketed_and_the_reported_value_kept(fetcher, tmp_path, monkeypatch):
    run = run_fetcher(fetcher, tmp_path, monkeypatch, [
        issue("V-17", "LOW", issue_type="CONFIGURATION"),
        issue("V-18", "LOW", issue_type="SOMETHING_ELSE"),
    ])
    assert run.issue("V-17")["type"] == "configuration"
    assert run.issue("V-18")["type"] == "other"
    assert run.issue("V-18")["reported_type"] == "SOMETHING_ELSE"


def test_the_filename_carries_the_program_so_fanout_does_not_overwrite(fetcher, tmp_path, monkeypatch):
    first = run_fetcher(fetcher, tmp_path / "a", monkeypatch, [], program="Example Program")
    second = run_fetcher(fetcher, tmp_path / "b", monkeypatch, [], program="Other Program")
    assert first.path.name != second.path.name
    assert first.path.name == "paramify_issues_past_sla_Example_Program_00000000.json"


# --- failure paths ---------------------------------------------------------- #

def test_an_unauthorized_read_fails_the_run_and_names_the_code(fetcher, tmp_path, monkeypatch):
    run = run_fetcher(fetcher, tmp_path, monkeypatch, payload={}, status_code=401)
    assert run.rc == 1
    assert run.status["code"] == "auth_failed" and run.status["code"] in STATUS_CODES
    assert "could not read the issues" in run.status["error"]
    assert run.evidence is not None, "a failed run still writes its evidence file"
    assert run.summary["collection"]["status"] == "failed"
    assert run.summary["total_open_issues"] is None
    assert run.summary["past_sla"] is None
    assert run.summary["past_sla_critical_high"] is None
    assert run.summary["sla_not_determined"] is None
    assert run.evidence["metadata"]["partial_failure"] is True


@pytest.mark.parametrize("status_code,code", [(403, "not_authorized"), (404, "bad_config"),
                                              (429, "rate_limited"), (503, "target_unreachable")])
def test_each_http_failure_maps_to_its_contract_code(fetcher, tmp_path, monkeypatch, status_code, code):
    run = run_fetcher(fetcher, tmp_path, monkeypatch, payload={}, status_code=status_code)
    assert run.rc == 1 and run.status["code"] == code


def test_an_unreachable_api_is_target_unreachable(fetcher, tmp_path, monkeypatch):
    run = run_fetcher(fetcher, tmp_path, monkeypatch,
                      exc=requests.exceptions.ConnectionError("name resolution failed"))
    assert run.rc == 1 and run.status["code"] == "target_unreachable"
    assert run.summary["collection"]["apiFailures"][0]["query"] == "all_issues"


def test_a_short_read_is_a_failure_not_a_clean_count(fetcher, tmp_path, monkeypatch):
    run = run_fetcher(fetcher, tmp_path, monkeypatch,
                      payload={"issues": [issue("V-19", "LOW")],
                               "pagination": {"hasMore": True}})
    assert run.rc == 1 and run.status["code"] == "partial_failure"
    assert "nextCursor" in run.summary["collection"]["apiFailures"][0]["message"]
    assert len(run.evidence["issues"]) == 1, "what was read is still kept"
    assert run.summary["total_open_issues"] is None
    assert run.summary["past_sla"] is None


def test_a_body_that_is_not_an_issues_list_fails(fetcher, tmp_path, monkeypatch):
    run = run_fetcher(fetcher, tmp_path, monkeypatch, payload={"message": "nope"})
    assert run.rc == 1 and run.status["code"] == "internal_error"


@pytest.mark.parametrize("env,fragment", [
    ({"PARAMIFY_SLA_DAYS_HIGH": "thirty"}, "PARAMIFY_SLA_DAYS_HIGH"),
    ({"PARAMIFY_SLA_DAYS_LOW": "-1"}, "negative"),
    ({"PARAMIFY_SLA_LEVEL_MAP": "CRITICAL=urgent"}, "PARAMIFY_SLA_LEVEL_MAP"),
    ({"PARAMIFY_SLA_LEVEL_MAP": "CRITICAL"}, "PARAMIFY_SLA_LEVEL_MAP"),
    ({"PARAMIFY_SLA_AS_OF": "last tuesday"}, "PARAMIFY_SLA_AS_OF"),
])
def test_bad_config_is_named_and_nothing_is_collected(fetcher, tmp_path, monkeypatch, env, fragment):
    run = run_fetcher(fetcher, tmp_path, monkeypatch, [issue("V-20")], env=env)
    assert run.rc == 1 and run.status["code"] == "bad_config"
    assert fragment in run.status["error"]
    assert run.api.calls == [], "a run that cannot be configured must not call the API"
    assert run.evidence is None


def test_a_missing_token_is_bad_config(fetcher, tmp_path, monkeypatch):
    run = run_fetcher(fetcher, tmp_path, monkeypatch, [], env={"PARAMIFY_API_TOKEN": ""})
    assert run.rc == 1 and run.status["code"] == "bad_config"
    assert "PARAMIFY_API_TOKEN" in run.status["error"]


def test_the_read_is_scoped_to_the_target_program(fetcher, tmp_path, monkeypatch):
    run = run_fetcher(fetcher, tmp_path, monkeypatch, [])
    assert run.api.calls[0]["params"] == {"projectId": PROJECT_ID, "limit": 1000}
    assert run.api.calls[0]["headers"]["Authorization"] == "Bearer fake-token"


def test_a_program_with_nothing_open_is_empty_not_failed(fetcher, tmp_path, monkeypatch):
    run = run_fetcher(fetcher, tmp_path, monkeypatch, [])
    assert run.rc == 0 and run.evidence["issues"] == []
    assert run.summary["collection"]["status"] == "success"
    assert run.status is None


def test_a_second_page_is_read(fetcher, tmp_path, monkeypatch):
    run = run_fetcher(fetcher, tmp_path, monkeypatch, pages=[
        {"issues": [issue("V-30", "LOW")], "pagination": {"hasMore": True, "nextCursor": "1"}},
        {"issues": [issue("V-31", "HIGH", created="2026-01-01T00:00:00Z")],
         "pagination": {"hasMore": False, "nextCursor": None}},
    ])
    assert run.rc == 0
    assert {row["poam_id"] for row in run.evidence["issues"]} == {"V-30", "V-31"}
    assert run.summary["total_open_issues"] == 2
    assert run.api.calls[1]["params"]["cursor"] == "1"


def test_has_more_without_a_cursor_is_a_short_read(fetcher, tmp_path, monkeypatch):
    run = run_fetcher(fetcher, tmp_path, monkeypatch, payload={
        "issues": [issue("V-32", "LOW")],
        "pagination": {"hasMore": True},
    })
    assert run.rc == 1 and run.status["code"] == "partial_failure"
    assert len(run.evidence["issues"]) == 1
    assert run.summary["past_sla"] is None


def test_summary_fields_match_the_instructions(fetcher, tmp_path, monkeypatch, assert_summary_documented):
    run = run_fetcher(fetcher, tmp_path, monkeypatch, [
        issue("V-21", "CRITICAL", created="2026-01-01T00:00:00Z"),
        issue("V-22", "HIGH", created="2026-11-29T00:00:00Z", due_date="2027-06-01T00:00:00Z"),
        issue("V-23", "CHILL", created="2026-01-01T00:00:00Z"),
        issue("V-24", "MODERATE", created="2026-01-01T00:00:00Z", deviations=[accepted()]),
    ])
    assert_summary_documented("paramify/issues_past_sla", run.summary)
