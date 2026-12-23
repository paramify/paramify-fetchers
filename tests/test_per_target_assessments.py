"""One issue-report fetcher, and a different Paramify assessment for each of its targets."""

from __future__ import annotations

from pathlib import Path

import pytest

from framework import api
from framework.issue_reports import assessment_for, read_index, target_label
from tests.test_issue_reports import write_fanout_issue_report_fetcher
from tests.test_issues_uploader import FakeClient, make_run, run_upload

A, B = "11111111-0000-4000-8000-000000000001", "22222222-0000-4000-8000-000000000002"


def _target(name, aid=None, policy=None, **more):
    return {"scanner_id": name, **({"assessment_id": aid} if aid else {}),
            **({"close_cycle": policy} if policy else {}), **more}


def _manifest(tmp_path, targets, config=None):
    write_fanout_issue_report_fetcher(tmp_path, per_target_filename=True)
    entry = {"use": "t_vuln_scan", "targets": targets, **({"config": config} if config else {})}
    return {"run": {"output_dir": str(tmp_path / "out"), "fetchers": [entry]}}


@pytest.mark.parametrize("target, entry, expected", [
    ({}, {"assessment_id": "E", "assessment_name": "Entry", "close_cycle": "never"}, ("E", "Entry", "never")),
    ({"assessment_id": "T"}, {"assessment_id": "E", "assessment_name": "Entry", "close_cycle": "never"},
     ("T", None, "never")),  # never the entry's name on the target's assessment
    ({"assessment_id": "T", "close_cycle": "after_run"}, None, ("T", None, "after_run")),
    ({"assessment_id": ""}, {"assessment_id": "E"}, ("E", None, None)),
])
def test_a_targets_values_win_and_the_entry_fills_the_rest(target, entry, expected):
    got = assessment_for(target, entry)
    assert (got["assessment_id"], got["assessment_name"], got["close_cycle"]) == expected


def test_an_assessment_setting_never_names_a_target():
    assert target_label({"assessment_id": A, "scanner_id": "east"}) == "east"
    assert target_label({"assessment_id": A}) is None


def test_each_report_records_its_own_assessment(tmp_path):
    m = _manifest(tmp_path, [_target("east", A, "after_run"), _target("west")],
                  {"assessment_id": B, "close_cycle": "never"})
    assert api.validate(m, tmp_path) == []
    index = read_index(Path(api.run(m, tmp_path)["run_dir"]))
    for rows in (index["reports"], index["invocations"]):
        assert [(r["assessment_id"], r["close_cycle"]) for r in rows] == [(A, "after_run"), (B, "never")]
    assert [r["title"] for r in index["reports"]] == ["Test Scan - east", "Test Scan - west"]


def test_validate_names_the_target_and_the_command_that_fixes_it(tmp_path):
    errors = api.validate(_manifest(tmp_path, [_target("east", A, "never"), _target("west")]), tmp_path)
    assert len(errors) == 2 and all("target[1]" in e and "--target west" in e for e in errors)


def test_validate_refuses_two_policies_on_one_assessment(tmp_path):
    m = _manifest(tmp_path, [_target("east", A, "never"), _target("west", A, "after_run")])
    [error] = api.validate(m, tmp_path)
    assert A in error and "different close_cycle" in error


def test_an_assessment_that_could_not_be_read_blocks_every_close(tmp_path, monkeypatch):
    """The failed target may share the other's assessment, so nothing may close."""
    monkeypatch.delenv("NO_SUCH_ASSESSMENT", raising=False)
    m = _manifest(tmp_path, [_target("east", A, "after_run"), _target("west", "${env:NO_SUCH_ASSESSMENT}", "after_run")])
    index = read_index(Path(api.run(m, tmp_path)["run_dir"]))
    assert "west" in index["cannot_close"]
    assert [i["assessment_id"] for i in index["invocations"]] == [A, None]


# ---------- select --target ----------

def test_select_sets_one_target_and_drops_an_old_name(tmp_path):
    m = _manifest(tmp_path, [_target("east", A, assessment_name="Old"), _target("west")])
    api.set_assessment(m, "t_vuln_scan", {"id": B, "name": "New"}, "after_run", target="east")
    east, west = m["run"]["fetchers"][0]["targets"]
    assert east == _target("east", B, "after_run", assessment_name="New")
    assert west == {"scanner_id": "west"} and "config" not in m["run"]["fetchers"][0]


def test_a_target_is_found_by_name_then_by_a_value_only_it_has(tmp_path):
    m = _manifest(tmp_path, [{"name": "east", "scanner_id": "1"}, {"name": "west", "scanner_id": "2", "zone": "x"},
                             {"name": "north", "scanner_id": "3", "zone": "x"}])
    assert api.find_target(m, "t_vuln_scan", "2")["name"] == "west"
    with pytest.raises(LookupError, match="east, west, north"):
        api.find_target(m, "t_vuln_scan", "south")
    with pytest.raises(ValueError, match="2 targets"):
        api.find_target(m, "t_vuln_scan", "x")


# ---------- the upload ----------

def _reports():
    return [{"name": "east.csv", "assessment_id": A, "close_cycle": "after_run", "target": _target("east", A, "after_run")},
            {"name": "west.csv", "assessment_id": B, "close_cycle": "after_run", "target": _target("west", B, "after_run")}]


def test_a_failed_target_blocks_only_its_own_assessment(tmp_path):
    [east, west] = _reports()
    failed = {"fetcher_name": "t_scan", "target": west["target"], "status": "failed", "exit_code": 1,
              "files": [], "assessment_id": B, "close_cycle": "after_run"}
    client = FakeClient()
    run_upload(make_run(tmp_path, [east], invocations=[failed]), client)
    assert [(p["assessment_id"], p["operation"]) for p in client.processed] == [(A, "PROCESS_CLOSE")]


def test_a_fetcher_wide_override_does_not_merge_the_targets(tmp_path):
    client = FakeClient()
    run_upload(make_run(tmp_path, _reports()), client, config={"overrides": {"t_scan": {"assessment_id": "ONE"}}})
    assert [s["assessment_id"] for s in client.sent] == [A, B]
