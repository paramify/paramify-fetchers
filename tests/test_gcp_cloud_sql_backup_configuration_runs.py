"""gcp_cloud_sql_backup_configuration: the recent backup runs of each instance, and main() against a fake Cloud SQL Admin API."""

from __future__ import annotations

from datetime import datetime, timezone

from tests.gcp_fake import (
    gcp_fake_fixture,  # noqa: F401
    load_fetcher,
    permission_denied,
    service_disabled,
    unknown_fields,
)

fetcher = load_fetcher("cloud_sql_backup_configuration")

NOW = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc)
KEY = "projects/keys-proj/locations/us-east4/keyRings/data/cryptoKeys/cloudsql"
KEY_VERSION = f"{KEY}/cryptoKeyVersions/4"

CMEK_INSTANCE = {
    "name": "pg-main",
    "region": "us-east4",
    "databaseVersion": "POSTGRES_16",
    "state": "RUNNABLE",
    "instanceType": "CLOUD_SQL_INSTANCE",
    "diskEncryptionConfiguration": {"kind": "sql#diskEncryptionConfiguration", "kmsKeyName": KEY},
    "settings": {
        "activationPolicy": "ALWAYS",
        "availabilityType": "REGIONAL",
        "backupConfiguration": {
            "enabled": True,
            "startTime": "08:00",
            "backupTier": "STANDARD",
            "pointInTimeRecoveryEnabled": True,
            "transactionLogRetentionDays": 7,
            "backupRetentionSettings": {"retainedBackups": 7, "retentionUnit": "COUNT"},
        },
    },
}
PLAIN_INSTANCE = {
    "name": "mysql-legacy",
    "databaseVersion": "MYSQL_8_0",
    "state": "RUNNABLE",
    "instanceType": "CLOUD_SQL_INSTANCE",
    "settings": {"activationPolicy": "ALWAYS", "backupConfiguration": {"enabled": True, "startTime": "02:00"}},
}
NO_BACKUP_INSTANCE = {
    "name": "scratch",
    "databaseVersion": "POSTGRES_16",
    "instanceType": "CLOUD_SQL_INSTANCE",
    "settings": {"backupConfiguration": {"enabled": False}},
}
EXTERNAL_INSTANCE = {"name": "onprem-source", "databaseVersion": "MYSQL_8_0", "instanceType": "ON_PREMISES_INSTANCE"}


def run(run_id: str, day: int, status: str = "SUCCESSFUL", *, instance: str = "pg-main", cmek: bool = True, **extra) -> dict:
    """A backup run of 2026-12-<day>: queued at 08:00, ended at 08:20 unless it has not finished."""
    resource = {
        "kind": "sql#backupRun",
        "id": run_id,
        "instance": instance,
        "status": status,
        "type": "AUTOMATED",
        "backupKind": "SNAPSHOT",
        "location": "us",
        "enqueuedTime": f"2026-12-{day:02d}T08:00:01.094Z",
        "windowStartTime": f"2026-12-{day:02d}T08:00:00Z",
        "startTime": f"2026-12-{day:02d}T08:00:05.120Z",
    }
    if status not in ("ENQUEUED", "RUNNING"):
        resource["endTime"] = f"2026-12-{day:02d}T08:20:00.500Z"
    if cmek:
        resource["diskEncryptionConfiguration"] = {"kind": "sql#diskEncryptionConfiguration", "kmsKeyName": KEY}
        resource["diskEncryptionStatus"] = {"kind": "sql#diskEncryptionStatus", "kmsKeyVersionName": KEY_VERSION}
    resource.update(extra)
    return resource


FAILED_RUN = run("1700000000026", 26, "FAILED", cmek=False,
                 error={"kind": "sql#operationError", "code": "INTERNAL_ERROR", "message": "Backup failed."})
HEALTHY_RUNS = [run("1700000000028", 28), run("1700000000027", 27), FAILED_RUN, run("1700000000025", 25)]


def records(*runs: dict) -> list[dict]:
    return [fetcher.backup_run_record(r) for r in runs]


def instance_with(instance: dict, runs, **kwargs) -> dict:
    record = fetcher.instance_record(instance)
    record.update(fetcher.backup_run_facts(runs, NOW, **kwargs))
    return record


# --- pure transforms (no SDK) ---

def test_a_run_names_its_key_and_key_version():
    record = fetcher.backup_run_record(run("1700000000028", 28))
    assert record["id"] == "1700000000028" and record["instance"] == "pg-main"
    assert (record["status"], record["successful"], record["type"]) == ("SUCCESSFUL", True, "AUTOMATED")
    assert (record["backup_kind"], record["location"]) == ("SNAPSHOT", "us")
    assert record["window_start_time"] == "2026-12-28T08:00:00Z"
    assert record["start_time"] == "2026-12-28T08:00:05.120Z" and record["end_time"] == "2026-12-28T08:20:00.500Z"
    assert record["cmek"] is True and record["kms_key_name"] == KEY
    assert (record["kms_key_version_name"], record["kms_key_version_id"]) == (KEY_VERSION, "4")
    assert (record["error_code"], record["error_message"]) == (None, None)


def test_a_run_without_a_key_is_not_cmek_and_a_failed_run_keeps_its_error():
    record = fetcher.backup_run_record(FAILED_RUN)
    assert record["cmek"] is False and record["kms_key_name"] is None and record["kms_key_version_id"] is None
    assert (record["status"], record["successful"]) == ("FAILED", False)
    assert (record["error_code"], record["error_message"]) == ("INTERNAL_ERROR", "Backup failed.")
    bare = fetcher.backup_run_record({})
    assert bare["status"] is None and bare["id"] is None and bare["successful"] is False and bare["cmek"] is False


def test_instance_record_keeps_its_fields_and_adds_the_key_and_tier():
    record = fetcher.instance_record(CMEK_INSTANCE)
    assert record["backup_enabled"] is True and record["retained_backup_count"] == 7 and record["high_availability"] is True
    assert (record["cmek"], record["kms_key_name"], record["backup_tier"]) == (True, KEY, "STANDARD")
    assert record["activation_policy"] == "ALWAYS"
    # Until the runs are read, the run fields say so.
    assert record["backup_runs_readable"] is False and record["backup_runs_read"] is None
    plain = fetcher.instance_record(PLAIN_INSTANCE)
    assert (plain["cmek"], plain["kms_key_name"], plain["backup_tier"]) == (False, None, None)


def test_run_facts_find_the_latest_finished_run_and_the_age_of_the_latest_success():
    facts = fetcher.backup_run_facts(records(*HEALTHY_RUNS), NOW, more_exist=True)
    assert facts["backup_runs_readable"] is True and facts["backup_runs_read"] == 4
    assert facts["more_backup_runs_exist"] is True
    assert facts["backup_runs_by_status"] == {"FAILED": 1, "SUCCESSFUL": 3}
    assert (facts["successful_backup_runs"], facts["failed_backup_runs"]) == (3, 1)
    assert (facts["latest_backup_run_status"], facts["latest_backup_run_type"]) == ("SUCCESSFUL", "AUTOMATED")
    assert facts["latest_backup_run_time"] == "2026-12-28T08:00:01.094Z"
    assert facts["latest_successful_backup_time"] == "2026-12-28T08:20:00.500Z"
    # 08:20 to 12:00 the same day.
    assert facts["days_since_latest_successful_backup"] == 0 and facts["successful_backup_in_last_day"] is True
    assert facts["successful_backup_runs_without_kms_key"] == 0
    assert facts["backup_kms_key_names"] == [KEY] and facts["backup_kms_key_version_names"] == [KEY_VERSION]


def test_run_order_does_not_depend_on_the_order_received_or_on_fraction_digits():
    shuffled = records(run("3", 25), run("1", 28, enqueuedTime="2026-12-28T08:00:01Z"), run("2", 26, "FAILED"))
    assert [r["id"] for r in fetcher.newest_first(shuffled)] == ["1", "2", "3"]
    assert fetcher.backup_run_facts(shuffled, NOW)["latest_backup_run_status"] == "SUCCESSFUL"


def test_a_run_in_progress_is_not_the_latest_run_and_an_old_success_is_not_recent():
    runs = records(run("3", 28, "RUNNING"), run("2", 27, "FAILED", cmek=False), run("1", 25))
    facts = fetcher.backup_run_facts(runs, NOW)
    assert facts["latest_backup_run_status"] == "FAILED" and facts["latest_backup_run_time"] == "2026-12-27T08:00:01.094Z"
    assert facts["backup_runs_by_status"] == {"FAILED": 1, "RUNNING": 1, "SUCCESSFUL": 1}
    # Ended 2026-12-25T08:20, collected 2026-12-28T12:00: three whole days.
    assert facts["days_since_latest_successful_backup"] == 3 and facts["successful_backup_in_last_day"] is False
    yesterday = fetcher.backup_run_facts(records(run("1", 27)), NOW)
    assert yesterday["days_since_latest_successful_backup"] == 1 and yesterday["successful_backup_in_last_day"] is False


def test_no_runs_and_unread_runs_are_different():
    empty = fetcher.backup_run_facts([], NOW)
    assert empty["backup_runs_readable"] is True and empty["backup_runs_read"] == 0
    assert empty["latest_backup_run_status"] is None and empty["latest_successful_backup_time"] is None
    assert empty["days_since_latest_successful_backup"] is None and empty["successful_backup_in_last_day"] is False
    assert empty["backup_kms_key_names"] == [] and empty["more_backup_runs_exist"] is False
    unread = fetcher.backup_run_facts(None, unread_reason="api_error")
    assert unread["backup_runs_readable"] is False and unread["backup_runs_unread_reason"] == "api_error"
    assert unread["backup_runs_read"] is None and unread["failed_backup_runs"] is None
    assert unread["successful_backup_in_last_day"] is None and unread["backup_kms_key_names"] is None
    # A successful run whose end time is missing still counts, with an unknown age.
    odd = fetcher.backup_run_facts(records({"id": "9", "status": "SUCCESSFUL"}), NOW)
    assert odd["successful_backup_runs"] == 1 and odd["days_since_latest_successful_backup"] is None
    assert odd["successful_backup_in_last_day"] is None


def test_summary_answers_the_backup_run_questions():
    instances = [
        instance_with(CMEK_INSTANCE, records(*HEALTHY_RUNS), more_exist=True),
        # Backups on, but the only successful run is three days old, names no key, and the newest run failed.
        instance_with(PLAIN_INSTANCE, records(run("12", 27, "FAILED", instance="mysql-legacy", cmek=False),
                                              run("11", 25, instance="mysql-legacy", cmek=False))),
        instance_with(NO_BACKUP_INSTANCE, []),
        instance_with(EXTERNAL_INSTANCE, None, unread_reason="external_source_instance"),
    ]
    summary = fetcher.summarize(instances)
    assert summary["total_instances"] == 4 and summary["backup_enabled_instances"] == 2
    assert summary["backup_run_limit_per_instance"] == fetcher.BACKUP_RUN_LIMIT == 30
    assert (summary["instances_with_backup_runs_read"], summary["instances_with_backup_runs_unread"]) == (3, 1)
    assert summary["instances_with_more_backup_runs"] == 1 and summary["total_backup_runs_read"] == 6
    assert summary["backup_runs_by_status"] == {"FAILED": 2, "SUCCESSFUL": 4}
    assert (summary["successful_backup_runs"], summary["failed_backup_runs"]) == (4, 2)
    assert summary["instances_with_failed_backup_runs"] == 2
    assert summary["backup_enabled_instances_with_successful_run"] == 2
    assert summary["backup_enabled_instances_without_successful_run"] == 0
    assert summary["backup_enabled_instances_with_successful_run_in_last_day"] == 1
    assert summary["backup_enabled_instances_with_latest_run_successful"] == 1
    assert summary["maximum_days_since_latest_successful_backup"] == 3
    assert summary["cmek_instances"] == 1
    assert summary["successful_backup_runs_without_kms_key_on_cmek_instances"] == 0
    assert summary["backup_kms_keys_in_use"] == [KEY]


def test_summary_flags_a_cmek_instance_whose_backup_names_no_key_and_an_instance_never_backed_up():
    instances = [
        instance_with(CMEK_INSTANCE, records(run("2", 28), run("1", 27, cmek=False))),
        instance_with(PLAIN_INSTANCE, records(run("5", 28, "FAILED", instance="mysql-legacy", cmek=False))),
    ]
    summary = fetcher.summarize(instances)
    assert summary["successful_backup_runs_without_kms_key_on_cmek_instances"] == 1
    assert summary["backup_enabled_instances_without_successful_run"] == 1
    # Review r6: this was 0, the age of the one instance that has a backup. The other has none, so it is unknown.
    assert summary["maximum_days_since_latest_successful_backup"] is None
    # summarize() over records with no run fields at all, as before the runs were collected.
    old_shape = {k: v for k, v in fetcher.instance_record(CMEK_INSTANCE).items() if "backup_run" not in k}
    before = fetcher.summarize([old_shape])
    assert before["backup_enabled_instances"] == 1 and before["high_availability_instances"] == 1
    assert (before["instances_with_backup_runs_read"], before["instances_with_backup_runs_unread"]) == (0, 1)
    assert before["total_backup_runs_read"] == 0 and before["maximum_days_since_latest_successful_backup"] is None


# --- main() through the discovery client (needs the gcp extra) ---

def route_instances(gcp_fake, *pages):
    return gcp_fake.on(r"/sql/v1beta4/projects/proj-a/instances\?", *pages)


def test_fixtures_use_fields_the_api_defines(gcp_fake):
    for version in ("v1beta4", "v1"):
        for instance in (CMEK_INSTANCE, PLAIN_INSTANCE, NO_BACKUP_INSTANCE, EXTERNAL_INSTANCE):
            assert unknown_fields("sqladmin", version, "DatabaseInstance", instance) == []
        for backup_run in (*HEALTHY_RUNS, run("7", 28, "RUNNING")):
            assert unknown_fields("sqladmin", version, "BackupRun", backup_run) == []
        page = {"kind": "sql#backupRunsList", "items": HEALTHY_RUNS, "nextPageToken": "older"}
        assert unknown_fields("sqladmin", version, "BackupRunsListResponse", page) == []


def test_main_reads_the_newest_runs_of_every_instance(gcp_fake, monkeypatch, tmp_path):
    monkeypatch.setattr(fetcher, "datetime", type("FixedClock", (datetime,), {"now": classmethod(lambda cls, tz=None: NOW)}))
    # Older runs exist behind the page token; they are flagged, not fetched.
    gcp_fake.on(r"/instances/pg-main/backupRuns", {"items": HEALTHY_RUNS, "nextPageToken": "older"})
    gcp_fake.on(r"/instances/mysql-legacy/backupRuns", {"kind": "sql#backupRunsList"})
    route_instances(gcp_fake, {"items": [CMEK_INSTANCE], "nextPageToken": "page2"}, {"items": [PLAIN_INSTANCE, EXTERNAL_INSTANCE]})
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path, environment="prod")
    assert (code, status) == (0, None)
    assert gcp_fake.method_ids == ["sql.instances.list", "sql.instances.list", "sql.backupRuns.list", "sql.backupRuns.list"]
    assert "pageToken=page2" in gcp_fake.calls[1]
    run_calls = [c for c in gcp_fake.calls if "/backupRuns" in c]
    assert all("maxResults=30" in c and "pageToken" not in c for c in run_calls)
    assert not [c for c in gcp_fake.calls if "onprem-source" in c] and gcp_fake.unrouted == []

    runs = evidence["results"]["backup_runs"]
    assert [(r["instance"], r["id"]) for r in runs] == [
        ("pg-main", "1700000000028"), ("pg-main", "1700000000027"),
        ("pg-main", "1700000000026"), ("pg-main", "1700000000025"),
    ]
    by_name = {i["name"]: i for i in evidence["results"]["instances"]}
    assert list(by_name) == ["mysql-legacy", "onprem-source", "pg-main"]
    main_db = by_name["pg-main"]
    assert main_db["backup_runs_read"] == 4 and main_db["more_backup_runs_exist"] is True
    assert main_db["latest_backup_run_status"] == "SUCCESSFUL" and main_db["days_since_latest_successful_backup"] == 0
    assert main_db["backup_kms_key_names"] == [main_db["kms_key_name"]] == [KEY]
    assert by_name["mysql-legacy"]["backup_runs_readable"] is True and by_name["mysql-legacy"]["backup_runs_read"] == 0
    assert by_name["onprem-source"]["backup_runs_unread_reason"] == "external_source_instance"

    summary = evidence["summary"]
    assert summary["cloud_sql_api_readable"] is True and summary["total_instances"] == 3
    assert (summary["total_backup_runs_read"], summary["instances_with_more_backup_runs"]) == (4, 1)
    assert (summary["instances_with_backup_runs_read"], summary["instances_with_backup_runs_unread"]) == (2, 1)
    assert summary["backup_enabled_instances_with_successful_run"] == 1
    assert summary["backup_enabled_instances_without_successful_run"] == 1
    assert summary["backup_enabled_instances_with_successful_run_in_last_day"] == 1
    assert summary["failed_backup_runs"] == 1 and summary["backup_kms_keys_in_use"] == [KEY]
    metadata = evidence["metadata"]
    assert (metadata["project"], metadata["environment"]) == ("proj-a", "prod")
    assert metadata["partial_failure"] is False and metadata["api_failures"] == []
    assert "skipped_calls" not in metadata
    assert (tmp_path / "evidence" / "gcp_cloud_sql_backup_configuration_proj-a.json").exists()


def test_a_page_longer_than_the_limit_is_cut_to_the_newest_and_says_so(gcp_fake, monkeypatch, tmp_path):
    monkeypatch.setattr(fetcher, "BACKUP_RUN_LIMIT", 2)
    gcp_fake.on(r"/backupRuns", {"items": list(reversed(HEALTHY_RUNS))})
    route_instances(gcp_fake, {"items": [CMEK_INSTANCE]})
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 0 and "maxResults=2" in gcp_fake.calls[1]
    assert [r["id"] for r in evidence["results"]["backup_runs"]] == ["1700000000028", "1700000000027"]
    instance = evidence["results"]["instances"][0]
    assert (instance["backup_runs_read"], instance["more_backup_runs_exist"]) == (2, True)
    assert evidence["summary"]["backup_run_limit_per_instance"] == 2


def test_an_api_that_was_never_enabled_is_evidence_not_a_failure(gcp_fake, monkeypatch, tmp_path):
    route_instances(gcp_fake, service_disabled("sqladmin.googleapis.com"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    assert gcp_fake.method_ids == ["sql.instances.list"]
    assert evidence["summary"]["cloud_sql_api_readable"] is False
    assert evidence["results"] == {"instances": [], "backup_runs": []}
    assert evidence["summary"]["total_backup_runs_read"] == 0
    assert [s["operation"] for s in evidence["metadata"]["skipped_calls"]] == ["sqladmin.instances.list"]


def test_a_denied_run_list_fails_the_run_and_says_why(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/backupRuns", permission_denied("cloudsql.backupRuns.list", "projects/proj-a/instances/pg-main"))
    route_instances(gcp_fake, {"items": [CMEK_INSTANCE]})
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert status["code"] == "not_authorized" and "sqladmin.backupRuns.list (pg-main)" in status["error"]
    assert evidence["metadata"]["partial_failure"] is True
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == ["sqladmin.backupRuns.list (pg-main)"]
    instance = evidence["results"]["instances"][0]
    assert (instance["backup_runs_readable"], instance["backup_runs_unread_reason"]) == (False, "api_error")
    # The backup settings that were read are still written.
    assert instance["backup_enabled"] is True and evidence["summary"]["backup_enabled_instances"] == 1


def test_a_run_list_that_fails_part_way_leaves_no_count_that_reads_as_complete(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/instances/mysql-legacy/backupRuns", {"items": [run("5", 28, instance="mysql-legacy", cmek=False)]})
    gcp_fake.on(r"/instances/pg-main/backupRuns", permission_denied("cloudsql.backupRuns.list"))
    route_instances(gcp_fake, {"items": [CMEK_INSTANCE, PLAIN_INSTANCE]})
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    by_name = {i["name"]: i for i in evidence["results"]["instances"]}
    assert by_name["mysql-legacy"]["backup_runs_read"] == 1
    assert by_name["pg-main"]["backup_runs_read"] is None and by_name["pg-main"]["latest_backup_run_status"] is None
    assert by_name["pg-main"]["successful_backup_runs_without_kms_key"] is None
    assert [r["instance"] for r in evidence["results"]["backup_runs"]] == ["mysql-legacy"]
    summary = evidence["summary"]
    assert (summary["instances_with_backup_runs_read"], summary["instances_with_backup_runs_unread"]) == (1, 1)
    # The unread instance is in neither count, so the two do not add up to backup_enabled_instances.
    assert summary["backup_enabled_instances"] == 2
    assert summary["backup_enabled_instances_with_successful_run"] == 1
    assert summary["backup_enabled_instances_without_successful_run"] == 0


# --- review r6: states that made a summary field read better than the truth ---

def on_demand(run_id: str, day: int, status: str = "SUCCESSFUL", **extra) -> dict:
    return run(run_id, day, status, type="ON_DEMAND", description="before the migration", **extra)


def test_an_on_demand_backup_does_not_hide_a_schedule_that_is_failing():
    # The schedule last worked on the 20th and has failed since; someone took a manual backup today.
    runs = records(on_demand("9", 28), run("8", 27, "FAILED", cmek=False), run("7", 26, "FAILED", cmek=False), run("6", 20))
    facts = fetcher.backup_run_facts(runs, NOW)
    # The fields that count every run still read as before.
    assert (facts["latest_backup_run_status"], facts["latest_backup_run_type"]) == ("SUCCESSFUL", "ON_DEMAND")
    assert facts["days_since_latest_successful_backup"] == 0
    # The schedule is answered on its own.
    assert facts["automated_backup_runs_read"] == 3 and facts["successful_automated_backup_runs"] == 1
    assert facts["latest_automated_backup_run_status"] == "FAILED"
    assert facts["latest_automated_backup_run_time"] == "2026-12-27T08:00:01.094Z"
    assert facts["latest_successful_automated_backup_time"] == "2026-12-20T08:20:00.500Z"
    assert facts["days_since_latest_successful_automated_backup"] == 8
    summary = fetcher.summarize([instance_with(CMEK_INSTANCE, runs)])
    assert summary["backup_enabled_instances_with_latest_run_successful"] == 1
    assert summary["backup_enabled_instances_with_latest_automated_run_successful"] == 0
    assert summary["backup_enabled_instances_without_successful_automated_run"] == 0
    assert summary["maximum_days_since_latest_successful_automated_backup"] == 8


def test_only_on_demand_backups_means_the_schedule_never_produced_one():
    facts = fetcher.backup_run_facts(records(on_demand("2", 28), on_demand("1", 27)), NOW)
    assert facts["automated_backup_runs_read"] == 0 and facts["successful_automated_backup_runs"] == 0
    assert facts["latest_automated_backup_run_status"] is None
    assert facts["days_since_latest_successful_automated_backup"] is None
    # A run whose type the API left out is not taken for a scheduled one.
    untyped = fetcher.backup_run_facts(records({"id": "3", "status": "SUCCESSFUL", "endTime": "2026-12-28T08:20:00Z"}), NOW)
    assert untyped["automated_backup_runs_read"] == 0 and untyped["latest_automated_backup_run_status"] is None
    summary = fetcher.summarize([instance_with(CMEK_INSTANCE, records(on_demand("2", 28)))])
    assert summary["backup_enabled_instances_without_successful_automated_run"] == 1
    assert summary["backup_enabled_instances_with_latest_automated_run_successful"] == 0
    assert summary["maximum_days_since_latest_successful_automated_backup"] is None
    # An automated run still in progress is passed over, as for the all-runs field.
    running = fetcher.backup_run_facts(records(run("5", 28, "RUNNING"), run("4", 27)), NOW)
    assert running["latest_automated_backup_run_status"] == "SUCCESSFUL"
    assert fetcher.backup_run_facts(None)["latest_automated_backup_run_status"] is None
    assert fetcher.backup_run_facts(None)["automated_backup_runs_read"] is None


def test_the_oldest_backup_age_is_unknown_when_a_backup_enabled_instance_has_no_successful_backup():
    healthy = instance_with(CMEK_INSTANCE, records(run("2", 28)))
    never = instance_with(PLAIN_INSTANCE, records(run("5", 28, "FAILED", instance="mysql-legacy", cmek=False)))
    # One instance backed up today, one never: "0 days" would read as every instance being current.
    summary = fetcher.summarize([healthy, never])
    assert summary["backup_enabled_instances_without_successful_run"] == 1
    assert summary["maximum_days_since_latest_successful_backup"] is None
    assert summary["maximum_days_since_latest_successful_automated_backup"] is None
    # The same when the instance's runs could not be read, or its successful run has no readable end time.
    unread = instance_with(PLAIN_INSTANCE, None, unread_reason="api_error")
    assert fetcher.summarize([healthy, unread])["maximum_days_since_latest_successful_backup"] is None
    no_end = instance_with(PLAIN_INSTANCE, records({"id": "9", "status": "SUCCESSFUL", "type": "AUTOMATED"}))
    assert fetcher.summarize([healthy, no_end])["maximum_days_since_latest_successful_backup"] is None
    # An instance with backups off does not make it unknown: the question is not asked of it.
    off = instance_with(NO_BACKUP_INSTANCE, [])
    assert fetcher.summarize([healthy, off])["maximum_days_since_latest_successful_backup"] == 0
    assert fetcher.summarize([healthy, off])["maximum_days_since_latest_successful_automated_backup"] == 0
    assert fetcher.summarize([off])["maximum_days_since_latest_successful_backup"] is None


def test_a_malformed_run_fails_the_run_with_evidence_written_instead_of_crashing(gcp_fake, monkeypatch, tmp_path):
    # Each of these gets through the record function and used to raise outside the guard, in the per-instance counts.
    for number, odd in enumerate((
        {"id": "7", "status": ["SUCCESSFUL"]},
        {"id": "7", "status": {"x": 1}, "type": ["AUTOMATED"]},
        {"id": "7", "status": "SUCCESSFUL", "diskEncryptionConfiguration": {"kmsKeyName": ["k"]}},
        {"id": "7", "status": 5},
    )):
        fake = type(gcp_fake)()
        fake.on(r"/backupRuns", {"items": [odd, run("2", 28), "not-a-run", None]})
        route_instances(fake, {"items": [CMEK_INSTANCE]})
        out = tmp_path / str(number)
        out.mkdir()
        # No exception leaves main(), and an evidence file is written either way.
        code, evidence, _status = fake.run_main(fetcher, monkeypatch, out)
        assert code in (0, 1) and evidence is not None
        instance = evidence["results"]["instances"][0]
        if code == 0:
            # The odd run is never counted as a successful backup that it may not be.
            assert instance["backup_runs_read"] == 4 and instance["successful_backup_runs"] in (1, 2)
        else:
            assert instance["backup_runs_readable"] is False and evidence["metadata"]["partial_failure"] is True
