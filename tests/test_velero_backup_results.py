"""velero_backup_results: what happened to each backup, and the storage it is in."""

import pytest

from tests.velero_fake import NOW, backup, load, location, reader

results = load("backup_results")


def collect(**data):
    return results.collect(reader(**data), NOW)


def test_results_and_storage(assert_summary_documented):
    out = collect(
        backups=[backup("ok", status={"warnings": 2}), backup("part", 5, "other", "PartiallyFailed", status={
                     "errors": 1, "csiVolumeSnapshotsAttempted": 2, "csiVolumeSnapshotsCompleted": 1}),
                 backup("refused", 3, None, "FailedValidation"), backup("busy", 7, None, "InProgress"),
                 backup("old", 100, None, keep=90, storageLocation="gone"), backup("dead", 9, "x", "Failed")],
        backupstoragelocations=[
            location(config={"serverSideEncryption": "aws:kms", "s3Url": "https://s3.example.com"}),
            location("gone", "Unavailable", checked=5, accessMode="ReadOnly", config={"s3Url": "HTTP://s3.example.com"}),
            location("skips", config={"insecureSkipTLSVerify": "true"})])
    s = out["summary"]
    assert_summary_documented("velero/backup_results", s)
    assert s["backups_by_result"] == {"completed": 2, "partially_failed": 1, "failed": 1, "refused": 1, "deleting": 0,
                                      "unfinished": 1}
    assert s["backups_with_current_failure"] == ["part", "refused", "dead"]
    assert (s["backups_completed_with_warnings"], s["backups_with_missing_snapshots"]) == (1, ["part"])
    assert (s["longest_completed_backup_minutes"], s["longest_unfinished_hours"]) == (30, 7)
    assert (s["backups_past_expiration"], s["longest_past_expiration_hours"]) == (1, 10)
    assert (s["storage_locations_not_available"], s["storage_locations_read_only"]) == (["gone"], ["gone"])
    assert (s["oldest_location_check_hours"], s["completed_backups_out_of_reach"]) == (5, 1)
    assert s["storage_locations_with_encryption_setting"] == 1
    assert s["storage_locations_without_verified_tls"] == ["gone", "skips"]


@pytest.mark.parametrize("later, current", [
    (backup("b2", 1), False), (backup("b2", 9), True), (backup("b2", 1, "other"), True), (backup("b2", 1, None), True),
    (backup("b2", 1, phase="PartiallyFailed"), True),
    (backup("b2", 1, includedResources=["secrets"]), True),
    (backup("b2", 1, synced=True), True),  # another cluster's schedule can have the same name
])
@pytest.mark.parametrize("phase", ["PartiallyFailed", "FailedValidation"])
def test_a_failure_is_settled_by_a_later_success_of_the_same_schedule(later, current, phase):
    out = collect(backups=[backup("b1", 5, phase=phase), later])
    assert ("b1" in out["summary"]["backups_with_current_failure"]) is current


@pytest.mark.parametrize("app, current", [("db", []), ("web", ["b1"])])
def test_a_changed_label_selector_does_not_settle_a_failure(app, current):
    failed = backup("b1", 5, phase="Failed", labelSelector={"matchLabels": {"app": "db"}})
    s = collect(backups=[failed, backup("b2", 1, labelSelector={"matchLabels": {"app": app}})])["summary"]
    assert s["backups_with_current_failure"] == current


def test_a_success_here_does_not_settle_a_failure_copied_from_storage():
    s = collect(backups=[backup("theirs", 10, phase="Failed", synced=True), backup("mine", 2)])["summary"]
    assert s["backups_with_current_failure"] == ["theirs"]


@pytest.mark.parametrize("phase", ["WaitingForPluginOperationsPartiallyFailed", "FinalizingPartiallyFailed"])
def test_a_backup_that_can_only_end_partially_failed_is_a_failure(phase):
    busy = backup("new", 2, phase=phase, status={"csiVolumeSnapshotsAttempted": 1})
    s = collect(backups=[backup("old", 30), busy])["summary"]
    assert (s["backups_by_result"]["partially_failed"], s["backups_by_result"]["unfinished"]) == (1, 0)
    assert s["backups_with_current_failure"] == ["new"] and s["backups_with_missing_snapshots"] == []


def test_a_check_in_the_future_has_no_age():
    assert collect(backupstoragelocations=[location(checked=-72)])["summary"]["oldest_location_check_hours"] is None


def test_a_location_never_checked_has_no_age():
    s = collect(backupstoragelocations=[location(), {"metadata": {"name": "new"}, "spec": {}}])["summary"]
    assert s["oldest_location_check_hours"] is None and s["storage_locations_not_available"] == ["new"]


def test_refused_backups_are_null_and_locations_stay():
    out = collect(backups=403)
    s = out["summary"]
    assert (out["status"], out["error_code"], s["storage_locations"]) == ("error", "not_authorized", 1)
    assert s["backups"] is None and set(s["backups_by_result"].values()) == {None} and s["backups_with_current_failure"] is None
    assert s["completed_backups_out_of_reach"] is None


def test_refused_locations_leave_everything_null():
    out = collect(backupstoragelocations=401)
    assert out["error_code"] == "auth_failed" and out["results"] == {"storage_locations": None, "backups": None}
    assert {v for k, v in out["summary"].items() if k != "backups_by_result"} == {None}
