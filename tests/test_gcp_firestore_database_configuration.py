"""gcp_firestore_database_configuration: CMEK, recovery, location and backup verdicts, and main() against a fake Firestore API."""

from __future__ import annotations

from datetime import datetime, timezone

from tests.gcp_fake import (
    ApiError,
    gcp_fake_fixture,  # noqa: F401
    load_fetcher,
    permission_denied,
    service_disabled,
    unknown_fields,
)

fetcher = load_fetcher("firestore_database_configuration")

NOW = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)
KEY = "projects/keys-proj/locations/us-east4/keyRings/app/cryptoKeys/firestore"
HARDENED_DB = {
    "name": "projects/proj-a/databases/orders",
    "uid": "uid-orders",
    "type": "FIRESTORE_NATIVE",
    "databaseEdition": "STANDARD",
    "locationId": "us-east4",
    "cmekConfig": {"kmsKeyName": KEY, "activeKeyVersion": [f"{KEY}/cryptoKeyVersions/3", f"{KEY}/cryptoKeyVersions/2"]},
    "pointInTimeRecoveryEnablement": "POINT_IN_TIME_RECOVERY_ENABLED",
    "versionRetentionPeriod": "604800s",
    "earliestVersionTime": "2026-12-21T12:00:00Z",
    "deleteProtectionState": "DELETE_PROTECTION_ENABLED",
    "appEngineIntegrationMode": "DISABLED",
    "sourceInfo": {"backup": {"backup": "projects/proj-a/locations/us-east4/backups/b-old"}},
    "createTime": "2026-01-05T00:00:00Z",
    "updateTime": "2026-06-01T00:00:00Z",
}
DEFAULT_DB = {
    "name": "projects/proj-a/databases/(default)",
    "uid": "uid-default",
    "type": "DATASTORE_MODE",
    "locationId": "nam5",
    "pointInTimeRecoveryEnablement": "POINT_IN_TIME_RECOVERY_DISABLED",
    "versionRetentionPeriod": "3600s",
    "deleteProtectionState": "DELETE_PROTECTION_DISABLED",
}
DAILY = {
    "name": "projects/proj-a/databases/orders/backupSchedules/daily-1",
    "dailyRecurrence": {},
    "retention": "604800s",
    "createTime": "2026-01-06T00:00:00Z",
    "updateTime": "2026-01-06T00:00:00Z",
}
WEEKLY = {
    "name": "projects/proj-a/databases/orders/backupSchedules/weekly-1",
    "weeklyRecurrence": {"day": "SUNDAY"},
    "retention": "8467200s",
}


def backup(backup_id: str, snapshot: str, *, state: str = "READY", uid: str = "uid-orders", database: str = "orders",
           location: str = "us-east4") -> dict:
    return {
        "name": f"projects/proj-a/locations/{location}/backups/{backup_id}",
        "database": f"projects/proj-a/databases/{database}",
        "databaseUid": uid,
        "state": state,
        "snapshotTime": snapshot,
        "expireTime": "2027-01-10T03:00:00Z",
        "stats": {"sizeBytes": "2048", "documentCount": "12", "indexCount": "30"},
    }


FRESH = backup("b-fresh", "2026-12-28T03:00:00.123456789Z")
OLDER = backup("b-older", "2026-12-27T03:00:00Z")
CREATING = backup("b-creating", "2026-12-28T11:00:00Z", state="CREATING")
ORPHAN = backup("b-orphan", "2026-12-01T03:00:00Z", uid="uid-gone", database="retired", location="nam5")


def records(databases=(HARDENED_DB, DEFAULT_DB), schedules=(DAILY, WEEKLY), backups=(FRESH, OLDER, CREATING, ORPHAN)):
    """Database, schedule and backup records as main() builds them; None for a list that was not read."""
    plain = [fetcher.database_record(d) for d in databases]
    schedule_records = None if schedules is None else [fetcher.schedule_record(s) for s in schedules]
    backup_records = None if backups is None else [fetcher.backup_record(b, plain) for b in backups]
    with_status = [{**d, **fetcher.backup_status(d, schedule_records, backup_records, NOW)} for d in plain]
    return with_status, schedule_records, backup_records


# --- pure transforms (no SDK) ---

def test_a_database_with_a_key_is_cmek_and_keeps_the_full_key_name():
    record = fetcher.database_record(HARDENED_DB)
    assert (record["name"], record["resource_name"], record["uid"]) == ("orders", "projects/proj-a/databases/orders", "uid-orders")
    assert record["cmek"] is True and record["kms_key_name"] == KEY
    assert (record["kms_key_project"], record["kms_key_location"]) == ("keys-proj", "us-east4")
    assert record["active_key_versions"] == [f"{KEY}/cryptoKeyVersions/2", f"{KEY}/cryptoKeyVersions/3"]
    assert record["point_in_time_recovery_enabled"] is True
    assert (record["version_retention_period"], record["version_retention_days"]) == ("604800s", 7)
    assert record["earliest_version_time"] == "2026-12-21T12:00:00Z"
    assert record["delete_protection_enabled"] is True
    assert (record["location_id"], record["location_type"]) == ("us-east4", "region")
    assert record["restored_from_backup"] == "projects/proj-a/locations/us-east4/backups/b-old"
    assert (record["type"], record["database_edition"]) == ("FIRESTORE_NATIVE", "STANDARD")


def test_a_default_database_is_google_managed_with_one_hour_of_versions():
    record = fetcher.database_record(DEFAULT_DB)
    assert record["name"] == "(default)"
    assert record["cmek"] is False and record["kms_key_name"] is None and record["active_key_versions"] == []
    assert (record["kms_key_project"], record["kms_key_location"]) == (None, None)
    assert record["point_in_time_recovery_enabled"] is False
    assert record["point_in_time_recovery"] == "POINT_IN_TIME_RECOVERY_DISABLED"
    assert (record["version_retention_period"], record["version_retention_days"]) == ("3600s", 0)
    assert record["delete_protection_enabled"] is False
    assert (record["location_id"], record["location_type"]) == ("nam5", "multi_region")
    assert record["restored_from_backup"] is None and record["database_edition"] is None


def test_settings_the_api_leaves_out_are_not_read_as_enabled():
    record = fetcher.database_record({"name": "projects/p/databases/bare"})
    assert record["cmek"] is False and record["point_in_time_recovery_enabled"] is False
    assert record["delete_protection_enabled"] is False
    assert record["point_in_time_recovery"] is None and record["version_retention_days"] is None
    assert record["location_type"] == "unknown"


def test_a_key_configuration_that_names_no_key_is_not_read_as_customer_managed():
    # CMEK is the key a database names. An empty configuration object, or an empty key name, names none.
    for empty in ({}, {"kmsKeyName": ""}, {"activeKeyVersion": []}):
        record = fetcher.database_record({"name": "projects/p/databases/odd", "cmekConfig": empty})
        assert (record["cmek"], record["kms_key_name"]) == (False, None), empty
    databases, schedules, backups = records(databases=({**HARDENED_DB, "cmekConfig": {}},), schedules=(), backups=())
    summary = fetcher.summarize(databases, schedules, backups)
    assert (summary["all_databases_cmek"], summary["cmek_databases"], summary["databases_without_cmek"]) == (False, 0, ["orders"])


def test_a_backup_counts_only_for_the_database_with_its_uid_and_only_when_ready():
    daily_default = {**DAILY, "name": "projects/proj-a/databases/(default)/backupSchedules/d"}
    # Fresh READY backups of orders do nothing for (default), whatever database name a backup carries.
    misnamed = backup("b-misnamed", "2026-12-28T03:00:00Z", uid="uid-orders", database="(default)")
    databases, _schedules, _backups = records(schedules=(DAILY, daily_default), backups=(FRESH, misnamed))
    by_name = {d["name"]: d for d in databases}
    assert (by_name["orders"]["has_recent_backup"], by_name["(default)"]["has_recent_backup"]) == (True, False)
    assert by_name["(default)"]["backup_count"] == 0
    # A database made again under an old id has a new uid, so the old database's backups are not its own.
    remade = backup("b-old-life", "2026-12-28T03:00:00Z", uid="uid-before-delete", database="(default)", location="nam5")
    databases, _schedules, backup_records = records(schedules=(daily_default,), backups=(remade,))
    assert {d["name"]: d["has_recent_backup"] for d in databases} == {"orders": False, "(default)": False}
    assert backup_records[0]["database_listed"] is False and backup_records[0]["database_cmek"] is None
    # Only a READY backup counts: one still being made, one not available and one with no state do not.
    for state in ("CREATING", "NOT_AVAILABLE", "STATE_UNSPECIFIED", None):
        unfinished = backup("b", "2026-12-28T11:00:00Z", state=state)
        if state is None:
            del unfinished["state"]
        databases, _schedules, _backups = records(databases=(HARDENED_DB,), backups=(unfinished,))
        assert (databases[0]["has_recent_backup"], databases[0]["ready_backup_count"]) == (False, 0), state
        assert fetcher.summarize(databases, _schedules, _backups)["all_databases_have_recent_backup"] is False, state
    # Neither side reporting a uid is not a match.
    no_uid = {k: v for k, v in HARDENED_DB.items() if k != "uid"}
    orphan = {k: v for k, v in FRESH.items() if k != "databaseUid"}
    databases, _schedules, _backups = records(databases=(no_uid,), backups=(orphan,))
    assert (databases[0]["has_recent_backup"], databases[0]["backup_count"]) == (False, 0)


def test_the_location_type_comes_from_the_id_and_says_unknown_for_the_rest():
    assert [fetcher.location_type(i) for i in ("nam5", "nam7", "eur3")] == ["multi_region"] * 3
    assert [fetcher.location_type(i) for i in ("us-east4", "northamerica-northeast1", "me-central2")] == ["region"] * 3
    assert [fetcher.location_type(i) for i in ("us", "eu", "", None, "us-central")] == ["unknown"] * 5


def test_durations_and_timestamps_that_cannot_be_read_are_none():
    assert fetcher.duration_seconds("604800s") == 604800 and fetcher.duration_seconds("3.5s") == 3
    assert fetcher.duration_seconds(None) is None and fetcher.duration_seconds("7 days") is None
    assert fetcher.duration_days("8467200s") == 98
    assert fetcher.parse_time("2026-12-28T03:00:00.123456789Z") == datetime(2026, 12, 28, 3, 0, 0, 123456, tzinfo=timezone.utc)
    assert fetcher.parse_time("yesterday") is None and fetcher.parse_time(None) is None


def test_a_schedule_names_its_database_recurrence_and_retention():
    daily, weekly = fetcher.schedule_record(DAILY), fetcher.schedule_record(WEEKLY)
    assert (daily["name"], daily["database"], daily["recurrence"], daily["weekly_day"]) == ("daily-1", "orders", "DAILY", None)
    assert (daily["retention"], daily["retention_days"]) == ("604800s", 7)
    assert (weekly["recurrence"], weekly["weekly_day"], weekly["retention_days"]) == ("WEEKLY", "SUNDAY", 98)
    assert fetcher.schedule_record({"name": "projects/p/databases/d/backupSchedules/s"})["recurrence"] is None


def test_a_backup_takes_its_key_from_the_database_with_the_same_uid():
    databases = [fetcher.database_record(d) for d in (HARDENED_DB, DEFAULT_DB)]
    record = fetcher.backup_record(FRESH, databases)
    assert (record["name"], record["location_id"], record["database"]) == ("b-fresh", "us-east4", "orders")
    assert record["database_listed"] is True and record["database_cmek"] is True and record["database_kms_key_name"] == KEY
    assert (record["state"], record["size_bytes"], record["document_count"]) == ("READY", 2048, 12)
    assert record["snapshot_time"] == "2026-12-28T03:00:00.123456789Z" and record["expire_time"] == "2027-01-10T03:00:00Z"
    plain = fetcher.backup_record(backup("b", "2026-12-28T03:00:00Z", uid="uid-default", database="(default)"), databases)
    assert plain["database_cmek"] is False and plain["database_kms_key_name"] is None


def test_a_backup_of_a_database_that_is_gone_has_no_known_key():
    databases = [fetcher.database_record(HARDENED_DB)]
    record = fetcher.backup_record(ORPHAN, databases)
    assert record["database_listed"] is False and record["database_cmek"] is None and record["database_kms_key_name"] is None
    # A database made again under the same id is a different database: the uid decides, not the name.
    reborn = fetcher.backup_record(backup("b", "2026-12-01T03:00:00Z", uid="uid-earlier"), databases)
    assert reborn["database"] == "orders" and reborn["database_listed"] is False


def test_a_database_with_a_daily_schedule_needs_a_ready_backup_from_the_last_day():
    databases, _schedules, _backups = records()
    orders = next(d for d in databases if d["name"] == "orders")
    assert (orders["backup_schedule_count"], orders["has_backup_schedule"]) == (2, True)
    assert orders["backup_recurrences"] == ["DAILY", "WEEKLY"] and orders["longest_backup_retention_days"] == 98
    assert (orders["backup_count"], orders["ready_backup_count"]) == (3, 2)
    # The CREATING backup is newer but is not a finished backup.
    assert orders["latest_ready_backup_snapshot_time"] == "2026-12-28T03:00:00.123456789Z"
    assert (orders["latest_ready_backup_age_days"], orders["recent_backup_max_age_days"]) == (0, 1)
    assert orders["has_recent_backup"] is True

    stale, _s, _b = records(databases=(HARDENED_DB,), backups=(backup("b", "2026-12-26T11:00:00Z"),))
    assert (stale[0]["latest_ready_backup_age_days"], stale[0]["has_recent_backup"]) == (2, False)
    weekly, _s, _b = records(databases=(HARDENED_DB,), schedules=(WEEKLY,), backups=(backup("b", "2026-12-21T11:00:00Z"),))
    assert (weekly[0]["latest_ready_backup_age_days"], weekly[0]["recent_backup_max_age_days"]) == (7, 7)
    assert weekly[0]["has_recent_backup"] is True


def test_a_database_with_no_schedule_and_no_backup_says_so():
    databases, _schedules, _backups = records()
    default = next(d for d in databases if d["name"] == "(default)")
    assert (default["backup_schedule_count"], default["has_backup_schedule"], default["backup_recurrences"]) == (0, False, [])
    assert (default["backup_count"], default["ready_backup_count"]) == (0, 0)
    assert default["latest_ready_backup_snapshot_time"] is None and default["latest_ready_backup_age_days"] is None
    assert (default["recent_backup_max_age_days"], default["has_recent_backup"]) == (7, False)


def test_a_backup_dated_just_ahead_of_the_clock_is_zero_days_old():
    databases, _s, _b = records(databases=(HARDENED_DB,), backups=(backup("b", "2026-12-28T12:00:30Z"),))
    assert (databases[0]["latest_ready_backup_age_days"], databases[0]["has_recent_backup"]) == (0, True)


def test_unread_schedules_or_backups_leave_the_verdicts_unknown():
    no_schedules, _s, _b = records(schedules=None)
    assert no_schedules[0]["has_backup_schedule"] is None and no_schedules[0]["has_recent_backup"] is None
    assert no_schedules[0]["backup_count"] == 3 and no_schedules[0]["latest_ready_backup_age_days"] == 0
    no_backups, _s, _b = records(backups=None)
    assert no_backups[0]["has_backup_schedule"] is True
    assert no_backups[0]["backup_count"] is None and no_backups[0]["has_recent_backup"] is None


def test_only_the_newest_backups_of_each_database_are_listed():
    databases = [fetcher.database_record(HARDENED_DB)]
    many = [fetcher.backup_record(backup(f"b{day:02d}", f"2026-11-{day:02d}T03:00:00Z"), databases) for day in range(1, 31)]
    many.append(fetcher.backup_record(ORPHAN, databases))
    listed = fetcher.newest_backups(many, limit=3)
    assert [b["name"] for b in listed] == ["b28", "b29", "b30", "b-orphan"]
    assert fetcher.newest_backups(list(reversed(many)), limit=3) == listed
    assert len(fetcher.newest_backups(many)) == 31 and fetcher.MAX_BACKUPS_LISTED_PER_DATABASE == 30


def test_summary_counts_and_is_documented(assert_summary_documented):
    databases, schedules, backups = records()
    summary = fetcher.summarize(databases, schedules, backups, backups_listed=3)
    assert summary == {
        "firestore_api_readable": True,
        "backup_schedules_readable": True,
        "backups_readable": True,
        "total_databases": 2,
        "firestore_native_databases": 1,
        "datastore_mode_databases": 1,
        "multi_region_databases": 1,
        "single_region_databases": 1,
        "unknown_location_type_databases": 0,
        "database_locations": ["nam5", "us-east4"],
        "cmek_databases": 1,
        "google_managed_databases": 1,
        "all_databases_cmek": False,
        "databases_without_cmek": ["(default)"],
        "kms_keys_in_use": [KEY],
        "pitr_enabled_databases": 1,
        "pitr_disabled_databases": 1,
        "all_databases_pitr_enabled": False,
        "shortest_version_retention_days": 0,
        "delete_protected_databases": 1,
        "total_backup_schedules": 2,
        "databases_with_backup_schedule": 1,
        "databases_without_backup_schedule": ["(default)"],
        "all_databases_have_backup_schedule": False,
        "total_backups": 4,
        "ready_backups": 3,
        "backups_listed": 3,
        "backups_truncated": True,
        "backups_of_cmek_databases": 3,
        "backups_of_google_managed_databases": 0,
        "backups_of_unlisted_databases": 1,
        "databases_with_recent_backup": 1,
        "databases_without_recent_backup": ["(default)"],
        "all_databases_have_recent_backup": False,
    }
    assert_summary_documented("gcp/firestore_database_configuration", summary)


def test_summary_of_a_fully_hardened_project_answers_yes():
    databases, schedules, backups = records(databases=(HARDENED_DB,), backups=(FRESH, OLDER))
    summary = fetcher.summarize(databases, schedules, backups, backups_listed=2)
    assert summary["all_databases_cmek"] is True and summary["databases_without_cmek"] == []
    assert summary["all_databases_pitr_enabled"] is True and summary["shortest_version_retention_days"] == 7
    assert summary["all_databases_have_backup_schedule"] is True and summary["all_databases_have_recent_backup"] is True
    assert summary["backups_truncated"] is False and summary["backups_of_unlisted_databases"] == 0


def test_summary_never_reads_nothing_as_yes_or_unread_as_none():
    empty = fetcher.summarize([], [], [], backups_listed=0)
    assert empty["total_databases"] == 0 and empty["total_backups"] == 0
    for verdict in ("all_databases_cmek", "all_databases_pitr_enabled", "all_databases_have_backup_schedule",
                    "all_databases_have_recent_backup"):
        assert empty[verdict] is None

    unread = fetcher.summarize([], None, None, api_readable=False)
    assert (unread["firestore_api_readable"], unread["backup_schedules_readable"], unread["backups_readable"]) == (False,) * 3
    assert unread["total_backup_schedules"] is None and unread["total_backups"] is None

    databases, schedules, backups = records(backups=None)
    partial = fetcher.summarize(databases, schedules, backups)
    assert partial["backup_schedules_readable"] is True and partial["backups_readable"] is False
    assert partial["databases_with_backup_schedule"] == 1
    for unknown in ("total_backups", "ready_backups", "backups_listed", "backups_truncated", "backups_of_cmek_databases",
                    "databases_with_recent_backup", "databases_without_recent_backup", "all_databases_have_recent_backup"):
        assert partial[unknown] is None, unknown


# --- main() through the discovery client (needs the gcp extra) ---

DATABASES_URL = r"/v1/projects/proj-a/databases(\?|$)"
SCHEDULES_URL = r"/databases/[^/]+/backupSchedules"
BACKUPS_URL = r"/v1/projects/proj-a/locations/-/backups"


def test_fixtures_use_fields_the_api_defines(gcp_fake):
    for database in (HARDENED_DB, DEFAULT_DB):
        assert unknown_fields("firestore", "v1", "GoogleFirestoreAdminV1Database", database) == []
    for schedule in (DAILY, WEEKLY):
        assert unknown_fields("firestore", "v1", "GoogleFirestoreAdminV1BackupSchedule", schedule) == []
    for one in (FRESH, CREATING, ORPHAN):
        assert unknown_fields("firestore", "v1", "GoogleFirestoreAdminV1Backup", one) == []
    assert unknown_fields("firestore", "v1", "GoogleFirestoreAdminV1ListDatabasesResponse",
                          {"databases": [DEFAULT_DB], "unreachable": ["projects/proj-a/locations/us-east4"]}) == []
    assert unknown_fields("firestore", "v1", "GoogleFirestoreAdminV1ListBackupsResponse",
                          {"backups": [FRESH], "unreachable": ["us-east4"]}) == []
    assert unknown_fields("firestore", "v1", "GoogleFirestoreAdminV1ListBackupSchedulesResponse",
                          {"backupSchedules": [DAILY]}) == []


def route_happy_path(gcp_fake):
    gcp_fake.on(r"/databases/orders/backupSchedules", {"backupSchedules": [WEEKLY, DAILY]})
    gcp_fake.on(SCHEDULES_URL, {})
    gcp_fake.on(BACKUPS_URL, {"backups": [ORPHAN, CREATING, FRESH, OLDER]})
    gcp_fake.on(DATABASES_URL, {"databases": [HARDENED_DB, DEFAULT_DB]})


def test_main_reads_every_database_and_writes_sorted_evidence(gcp_fake, monkeypatch, tmp_path, assert_summary_documented):
    route_happy_path(gcp_fake)
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path, environment="prod")
    assert (code, status) == (0, None)
    assert gcp_fake.method_ids == [
        "firestore.projects.databases.list",
        "firestore.projects.databases.backupSchedules.list",
        "firestore.projects.databases.backupSchedules.list",
        "firestore.projects.locations.backups.list",
    ]
    # `(default)` is sent as a path segment the API accepts, and every location is asked for at once.
    assert any("databases/(default)/backupSchedules" in call or "databases/%28default%29/backupSchedules" in call
               for call in gcp_fake.calls)
    assert gcp_fake.calls[-1].endswith("/v1/projects/proj-a/locations/-/backups?alt=json")

    results = evidence["results"]
    assert [d["name"] for d in results["databases"]] == ["(default)", "orders"]
    assert [s["name"] for s in results["backup_schedules"]] == ["daily-1", "weekly-1"]
    assert [b["name"] for b in results["backups"]] == ["b-older", "b-fresh", "b-creating", "b-orphan"]
    orders = results["databases"][1]
    assert orders["kms_key_name"] == KEY and orders["has_backup_schedule"] is True
    assert orders["latest_ready_backup_snapshot_time"] == FRESH["snapshotTime"]
    assert isinstance(orders["latest_ready_backup_age_days"], int)

    summary = evidence["summary"]
    assert (summary["total_databases"], summary["cmek_databases"], summary["total_backup_schedules"]) == (2, 1, 2)
    assert (summary["total_backups"], summary["backups_listed"], summary["backups_truncated"]) == (4, 4, False)
    assert summary["databases_without_backup_schedule"] == ["(default)"]
    assert_summary_documented("gcp/firestore_database_configuration", summary)

    metadata = evidence["metadata"]
    assert (metadata["project"], metadata["environment"]) == ("proj-a", "prod")
    assert metadata["partial_failure"] is False and metadata["api_failures"] == []
    assert "skipped_calls" not in metadata
    assert (tmp_path / "evidence" / "gcp_firestore_database_configuration_proj-a.json").exists()
    gcp_fake.assert_clean()


def test_a_project_with_no_database_still_reads_its_backups(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(BACKUPS_URL, {"backups": [ORPHAN]})
    gcp_fake.on(DATABASES_URL, {})
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 0
    assert evidence["summary"]["total_databases"] == 0 and evidence["summary"]["all_databases_cmek"] is None
    assert evidence["summary"]["backups_of_unlisted_databases"] == 1
    assert evidence["results"]["backups"][0]["database_listed"] is False
    gcp_fake.assert_clean()


def test_an_api_that_was_never_enabled_is_evidence_not_a_failure(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/databases", service_disabled("firestore.googleapis.com"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    summary = evidence["summary"]
    assert summary["firestore_api_readable"] is False and summary["total_databases"] == 0
    assert summary["backup_schedules_readable"] is False and summary["backups_readable"] is False
    assert summary["all_databases_cmek"] is None and summary["total_backups"] is None
    assert evidence["metadata"]["partial_failure"] is False
    assert [s["operation"] for s in evidence["metadata"]["skipped_calls"]] == ["firestore.projects.databases.list"]
    assert len(gcp_fake.calls) == 1


def test_a_denied_list_fails_the_run_and_says_why(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/databases", permission_denied("datastore.databases.list"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert status["code"] == "not_authorized" and "firestore.projects.databases.list" in status["error"]
    assert evidence["metadata"]["partial_failure"] is True
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == ["firestore.projects.databases.list"]
    assert evidence["summary"]["firestore_api_readable"] is False


def test_denied_backups_fail_the_run_and_leave_the_backup_verdicts_unknown(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/databases/orders/backupSchedules", {"backupSchedules": [DAILY]})
    gcp_fake.on(SCHEDULES_URL, {})
    gcp_fake.on(BACKUPS_URL, permission_denied("datastore.backups.list"))
    gcp_fake.on(DATABASES_URL, {"databases": [HARDENED_DB, DEFAULT_DB]})
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "not_authorized"
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == ["firestore.projects.locations.backups.list"]
    summary = evidence["summary"]
    assert summary["firestore_api_readable"] is True and summary["backup_schedules_readable"] is True
    assert summary["backups_readable"] is False and summary["total_backups"] is None
    assert summary["all_databases_have_recent_backup"] is None and summary["databases_with_backup_schedule"] == 1
    assert evidence["results"]["backups"] == []
    assert [d["has_recent_backup"] for d in evidence["results"]["databases"]] == [None, None]


def test_schedules_that_fail_part_way_keep_no_partial_list(gcp_fake, monkeypatch, tmp_path):
    # `(default)` sorts first and answers; `orders` is denied. The one schedule read must not stand for all of them.
    gcp_fake.on(r"/databases/orders/backupSchedules", permission_denied("datastore.backupSchedules.list"))
    gcp_fake.on(SCHEDULES_URL, {"backupSchedules": [{**DAILY, "name": "projects/proj-a/databases/(default)/backupSchedules/d"}]})
    gcp_fake.on(BACKUPS_URL, {"backups": [FRESH]})
    gcp_fake.on(DATABASES_URL, {"databases": [HARDENED_DB, DEFAULT_DB]})
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "not_authorized"
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == [
        "firestore.projects.databases.backupSchedules.list (orders)"]
    assert evidence["results"]["backup_schedules"] == []
    summary = evidence["summary"]
    assert summary["backup_schedules_readable"] is False and summary["total_backup_schedules"] is None
    assert summary["all_databases_have_backup_schedule"] is None and summary["databases_without_backup_schedule"] is None
    assert [d["has_backup_schedule"] for d in evidence["results"]["databases"]] == [None, None]
    # The backups were still read, and are reported.
    assert summary["backups_readable"] is True and summary["total_backups"] == 1


def test_a_location_firestore_could_not_reach_fails_the_run_instead_of_hiding_backups(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(SCHEDULES_URL, {})
    gcp_fake.on(BACKUPS_URL, {"backups": [FRESH], "unreachable": ["nam5"]})
    gcp_fake.on(DATABASES_URL, {"databases": [HARDENED_DB]})
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "target_unreachable" and "nam5" in status["error"]
    assert evidence["results"]["backups"] == [] and evidence["summary"]["backups_readable"] is False


def test_an_unreachable_location_in_the_database_list_fails_the_run(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(DATABASES_URL, {"databases": [DEFAULT_DB], "unreachable": ["projects/proj-a/locations/us-east4"]})
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "target_unreachable"
    assert evidence["results"]["databases"] == [] and evidence["summary"]["firestore_api_readable"] is False
    assert len(gcp_fake.calls) == 1


def test_a_server_error_is_a_failure_not_an_empty_project(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/databases", ApiError(500, "backend error", grpc_status="INTERNAL"))
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and evidence["metadata"]["partial_failure"] is True
    assert evidence["summary"]["firestore_api_readable"] is False
