"""velero_restore_tests: each restore on record, and how long since one worked."""

import pytest

from tests.velero_fake import NOW, backup, load, reader, restore, volume_restore

tests = load("restore_tests")


def collect(interval=None, **data):
    return tests.collect(reader(**data), interval, NOW)


def test_restores(assert_summary_documented):
    out = collect(30, backups=[backup(hours=30)], podvolumerestores=[volume_restore("data")], restores=[
        restore("data", 48), restore("plain", 24), restore("empty", 12, items=0), restore("part", 11, "PartiallyFailed"),
        restore("refused", 10, "FailedValidation", source="gone"), restore("early", 90, "Failed")])
    s = out["summary"]
    assert_summary_documented("velero/restore_tests", s)
    assert s["restores_by_result"] == {"completed": 2, "restored_nothing": 1, "partially_failed": 1, "failed": 1,
                                       "refused": 1, "unfinished": 0}
    assert (s["last_completed_restore"], s["days_since_completed_restore"], s["last_restore_result"]) == ("plain", 1.0, "refused")
    assert s["restores_failed_since_last_completed"] == ["part", "refused"]
    assert (s["restores_completed_with_volume_data"], s["days_since_restore_with_volume_data"]) == (1, 2.0)
    by_name = {r["name"]: r for r in out["results"]["restores"]}
    assert by_name["plain"]["backup_age_hours_at_restore"] == 6 and by_name["refused"]["backup_started_at"] is None


def test_no_restore_on_record_is_a_fact_not_a_failure():
    out = collect(90)
    s = out["summary"]
    assert (out["status"], s["restore_on_record"], s["restores"]) == ("success", False, 0)
    assert s["completed_restore_within_interval"] is False and s["days_since_completed_restore"] is None


@pytest.mark.parametrize("interval, hours, within", [
    (None, 24, None), (30, 24, True), (30, 24 * 31, False), (30, 24 * 30 + 1.6, False), (30, -5, False)])
def test_interval(interval, hours, within):
    s = collect(interval, restores=[restore(hours=hours)], podvolumerestores=[volume_restore()])["summary"]
    assert s["completed_restore_within_interval"] is within and s["restore_with_volume_data_within_interval"] is within


@pytest.mark.parametrize("bad", [restore(items=0), restore(phase="PartiallyFailed"), restore(phase="InProgress")])
def test_only_a_completed_restore_with_items_counts(bad):
    assert collect(90, restores=[bad])["summary"]["completed_restore_within_interval"] is False


def test_volume_data_is_found_for_a_name_that_velero_shortens_in_the_label():
    name = "a-schedule-with-quite-a-long-name-for-one-team-20261231020000-20261231030000"
    s = collect(30, restores=[restore(name)], podvolumerestores=[volume_restore(name)])["summary"]
    assert (s["restores_completed_with_volume_data"], s["restore_with_volume_data_within_interval"]) == (1, True)


def test_a_restore_of_other_labels_does_not_settle_a_failure():
    def picks(app):
        return {"labelSelector": {"matchLabels": {"app": app}}}
    items = [restore("db", 48, "Failed", **picks("db")), restore("web", 2, **picks("web"))]
    assert collect(restores=items)["summary"]["restores_failed_since_last_completed"] == ["db"]
    again = restore("db-2", 1, **picks("db"))
    assert collect(restores=[*items, again])["summary"]["restores_failed_since_last_completed"] == []


PART = {"includedResources": ["configmaps"]}


@pytest.mark.parametrize("part", [PART, {"labelSelector": {"matchLabels": {"a": "b"}}}, {"restorePVs": False}])
def test_a_filtered_restore_is_not_a_test_and_settles_no_full_failure(part):
    s = collect(30, restores=[restore("full", 48, "Failed"), restore("part", 2, items=1, **part)],
                podvolumerestores=[volume_restore("part")])["summary"]
    assert s["completed_restore_within_interval"] is False and s["restore_with_volume_data_within_interval"] is False
    assert (s["restores_failed_since_last_completed"], s["restores_completed_with_filters"]) == (["full"], ["part"])


@pytest.mark.parametrize("failed, later, left", [
    (PART, PART, []), (PART, {}, []), ({}, {}, []), (PART, {"restorePVs": False}, ["bad"]),
    ({}, {"includedNamespaces": ["team-a"]}, []),  # a chosen namespace is a valid test; it is not a filter
    ({}, {"excludedResources": ["nodes", "events", "backups.velero.io"]}, []),  # Velero adds these itself
])
def test_what_settles_a_failed_restore(failed, later, left):
    s = collect(restores=[restore("bad", 48, "PartiallyFailed", **failed), restore("ok", 2, **later)])["summary"]
    assert s["restores_failed_since_last_completed"] == left


@pytest.mark.parametrize("phase", ["WaitingForPluginOperationsPartiallyFailed", "FinalizingPartiallyFailed"])
def test_a_restore_that_can_only_end_partially_failed_is_a_failure(phase):
    s = collect(restores=[restore("ok", 48), restore("new", 2, phase)])["summary"]
    assert (s["last_restore_result"], s["restores_failed_since_last_completed"]) == ("partially_failed", ["new"])


def test_a_volume_that_did_not_come_back_is_not_volume_data():
    s = collect(90, restores=[restore()], podvolumerestores=[volume_restore(), volume_restore(phase="Failed")])["summary"]
    assert (s["restores_completed_with_volume_data"], s["restore_with_volume_data_within_interval"]) == (0, False)


@pytest.mark.parametrize("refused, nulls", [
    ("restores", ("restore_on_record", "restores", "completed_restore_within_interval", "last_completed_restore")),
    ("datadownloads", ("restores_completed_with_volume_data", "restore_with_volume_data_within_interval")),
])
def test_a_refused_read_is_null_and_fails(refused, nulls):
    out = collect(90, **{"restores": [restore()], refused: 403})
    assert (out["status"], out["error_code"]) == ("error", "not_authorized")
    assert [k for k in nulls if out["summary"][k] is not None] == []
