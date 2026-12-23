"""The Run tab's state: events in, lines out. No widget."""

from __future__ import annotations

from framework.tool_setup import EntryView, ToolView
from framework.tui.screens.run_state import RunState


def _view(category, title, *entries, needs=()):
    return ToolView(category, title, [EntryView(k, k.split("#")[0], True, True, [], b) for k, b in entries], [], [],
                    [], [], [], list(needs))


VIEWS = [_view("aws", "AWS", ("aws_a", False), ("aws_b", False)), _view("okta", "Okta", ("okta_c", False))]


def _go(state, results, folder="/runs/1", done=True):
    keys = list(results)
    state.apply({"event": "run_start", "run_dir": folder, "fetchers": [k.split("#")[0] for k in keys], "entries": keys})
    for key, codes in results.items():
        base = {"fetcher": key.split("#")[0], "entry": key}
        state.apply({"event": "fetcher_start", "targets": len(codes), **base})
        for i, code in enumerate(codes):
            state.apply({"event": "fetcher_result", "exit_code": code, "duration_sec": 1, "target": {"region": f"r{i}"},
                         "outputs": [] if code else [f"{key}.json"], **({"error": "HTTP 403"} if code else {}), **base})
    if done:
        state.apply({"event": "run_complete", "ok": True})
    return state


def _ids(state, views=VIEWS):
    return [r.id for r in state.rows(views)]


def _line(state, id_, views=VIEWS):
    return next(r.text.plain for r in state.rows(views) if r.id == id_)


def test_a_clean_run_offers_the_upload_first():
    s = _go(RunState(VIEWS), {"aws_a": [0], "aws_b": [0, 0], "okta_c": [0]})
    assert s.summary().plain == "✓ Run complete: 3 collected"
    assert _ids(s)[:2] == ["upload:0", "run"] and "Upload 3 results" in _line(s, "upload:0")
    assert _line(s, "h:AWS").endswith("2 of 2") and "2 targets, 2 files" in _line(s, "result:aws_b")


def test_failures_come_first_and_say_why():
    s = _go(RunState(VIEWS), {"aws_a": [0], "aws_b": [0, 1], "okta_c": [1]})
    assert s.summary().plain == "✗ Run finished: 1 collected, 2 failed"
    ids = _ids(s)
    assert ids[0] == "failed" and ids.index("result:aws_b") < ids.index("result:aws_a")
    assert "1 of 2 targets failed. AWS refused" in _line(s, "result:aws_b")
    assert "1 of 2" in _line(s, "h:AWS")


def test_running_the_failed_ones_again_keeps_the_rest_and_each_folder_has_its_upload():
    s = _go(RunState(VIEWS), {"aws_a": [0], "aws_b": [0], "okta_c": [1]})
    _go(s, {"okta_c": [0]}, "/runs/2")
    assert len(s.results) == 3 and not s.bad
    assert "Upload 2 results" in _line(s, "upload:0") and "Upload 1 result " in _line(s, "upload:1")
    s.folders[0].uploaded = True
    assert "Uploaded 2 results" in _line(s, "upload:0")


def test_two_entries_of_one_fetcher_are_two_lines():
    s = _go(RunState(), {"aws_a#1": [0], "aws_a#2": [1]})
    assert {"result:aws_a#1", "result:aws_a#2"} <= set(_ids(s, []))


def test_scan_reports_are_not_offered_as_evidence():
    s = RunState(VIEWS)
    s.apply({"event": "run_start", "run_dir": "/runs/1", "fetchers": ["aws_a"], "entries": ["aws_a"]})
    s.apply({"event": "fetcher_result", "fetcher": "aws_a", "entry": "aws_a", "exit_code": 0,
             "outputs": ["issue-reports/x.csv"]})
    s.apply({"event": "run_complete", "ok": True, "issue_reports": 1})
    assert "reports" in _ids(s) and "upload:0" not in _ids(s)


def test_a_run_that_stops_leaves_nothing_spinning():
    s = _go(RunState(VIEWS), {"aws_a": [0], "okta_c": []}, done=False)
    s.apply({"event": "_run_failed", "error": "disk full"})
    assert not s.running and s.results["okta_c"].status == "skipped" and s.note == "disk full"


def test_what_was_left_out_is_listed_with_what_it_needs():
    views = [VIEWS[0], _view("okta", "Okta", ("okta_c", True), needs=["API token"])]
    s = _go(RunState(views), {"aws_a": [0], "aws_b": [0]})
    assert _ids(s, views)[-2:] == ["h:Not run", "tool:okta"] and "Needs API token" in _line(s, "tool:okta", views)
    assert "Run what's ready again (2 of 3" in _line(s, "ready", views)


def test_a_stamp_note_is_not_why_every_fetcher_failed():
    s = RunState()
    s.apply({"event": "run_start", "run_dir": "/x", "fetchers": ["f"], "code_note": "code stamp unknown"})
    s.apply({"event": "fetcher_result", "fetcher": "f", "exit_code": 1, "error": "401"})
    s.apply({"event": "run_complete"})
    assert s.summary().plain == "✗ Run finished: 0 collected, 1 failed"
