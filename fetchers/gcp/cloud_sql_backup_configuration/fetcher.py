#!/usr/bin/env python3
"""
GCP Cloud SQL Backup & High Availability Configuration

Recovery-planning evidence for each Cloud SQL instance in one project: whether
automated backups run and in which window, whether point-in-time recovery is on,
how many backups and days of transaction log are retained, and whether the
instance is regional (standby in a second zone, automatic failover) or zonal.
Also the most recent backup runs of each instance: status, times, and the Cloud KMS
key and key version each run names.
Siblings gcp_cloud_sql_network_configuration and gcp_cloud_sql_encryption_status
project different slices of the same `instances.list` response.

Ported from Prowler's GCP Cloud SQL service (Apache-2.0).
"""

import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
import gcp_common  # noqa: E402
from gcp_common import (  # noqa: E402
    Collector,
    basename,
    build_payload,
    coverage_percentage,
    credentials,
    dig_any,
    resolve_project,
    rest_service,
    sanitize_for_filename,
    service_disabled,
    write_evidence,
    report_failure,
)

logger = logging.getLogger("gcp_cloud_sql_backup_configuration")

# Cloud SQL Admin has no read-only scope: its methods accept cloud-platform or sqlservice.admin. The IAM role limits it to reads.
SCOPES = ["https://www.googleapis.com/auth/cloud-platform"]

# The instanceType of a primary; READ_REPLICA_INSTANCE and the legacy first-generation
# type inherit availability from their primary.
_PRIMARY_INSTANCE_TYPE = "CLOUD_SQL_INSTANCE"

# availabilityType that provisions a standby in a second zone with automatic
# failover. ZONAL (the default) has neither.
_REGIONAL_AVAILABILITY = "REGIONAL"

# How many backup runs are read per instance: the newest ones, in one backupRuns.list page.
# A month of daily backups; the summary says how many were read and where more exist.
BACKUP_RUN_LIMIT = 30

_SUCCESSFUL_RUN = "SUCCESSFUL"
_FAILED_RUN = "FAILED"
# The run type of a backup the schedule made. ON_DEMAND is one a person or a tool asked for.
_AUTOMATED_RUN = "AUTOMATED"
# A run that has not finished says nothing yet about whether the backup worked.
_IN_PROGRESS_RUNS = frozenset({"ENQUEUED", "RUNNING"})

# Not a Cloud SQL database: a stand-in for an external server, which Cloud SQL does not back up.
_EXTERNAL_SOURCE_INSTANCE_TYPE = "ON_PREMISES_INSTANCE"


# --- pure transforms ---

def is_mysql(database_version) -> bool:
    """MySQL is the engine whose PITR signal is binaryLogEnabled, not the toggle."""
    return "MYSQL" in str(database_version or "").upper()


def point_in_time_recovery(backup: dict, database_version) -> bool:
    """Whether the instance can be restored to an arbitrary moment.

    Per engine, not OR-ed: a MySQL instance must not look protected by an unused field.
    """
    if is_mysql(database_version):
        return bool(dig_any(backup, "binary_log_enabled"))
    return bool(dig_any(backup, "point_in_time_recovery_enabled"))


def parse_timestamp(value) -> datetime | None:
    """RFC 3339 timestamp string to an aware datetime, or None when absent or odd."""
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _text(value) -> str | None:
    """A value the counts key on, as text; None when absent. The API sends strings, so this changes nothing it sends."""
    return str(value) if value not in (None, "") else None


def backup_run_record(run: dict) -> dict:
    """Normalize one backup run. The key fields are absent on a run that no customer-managed key encrypted."""
    error = dig_any(run, "error") or {}
    status = _text(dig_any(run, "status"))
    kms_key = _text(dig_any(run, "disk_encryption_configuration", "kms_key_name"))
    kms_key_version = _text(dig_any(run, "disk_encryption_status", "kms_key_version_name"))
    return {
        "instance": dig_any(run, "instance") or None,
        "id": str(dig_any(run, "id")) if dig_any(run, "id") is not None else None,
        "status": status,
        "successful": status == _SUCCESSFUL_RUN,
        # AUTOMATED or ON_DEMAND.
        "type": _text(dig_any(run, "type")),
        "backup_kind": dig_any(run, "backup_kind") or None,
        "location": dig_any(run, "location") or None,
        "enqueued_time": dig_any(run, "enqueued_time") or None,
        "window_start_time": dig_any(run, "window_start_time") or None,
        "start_time": dig_any(run, "start_time") or None,
        "end_time": dig_any(run, "end_time") or None,
        "error_code": dig_any(error, "code") or None,
        "error_message": dig_any(error, "message") or None,
        # --- encryption of this backup ---
        "cmek": bool(kms_key or kms_key_version),
        "kms_key_name": kms_key,
        "kms_key_version_name": kms_key_version,
        "kms_key_version_id": basename(kms_key_version),
    }


def _run_time(run: dict) -> datetime:
    """When a run was queued, for ordering; a run with no readable time sorts as the oldest."""
    for field in ("enqueued_time", "start_time", "window_start_time", "end_time"):
        parsed = parse_timestamp(run.get(field))
        if parsed:
            return parsed
    return datetime.min.replace(tzinfo=timezone.utc)


def newest_first(runs: list[dict]) -> list[dict]:
    return sorted(runs, key=lambda r: (_run_time(r), r.get("id") or ""), reverse=True)


def _latest_success(successful: list[dict], now: datetime | None) -> tuple:
    """The end time of the newest of these successful runs, and whole days from it to `now`.

    Both None when there is none; a successful run with no readable end time has no age.
    """
    ended = [(parse_timestamp(r["end_time"]), r["end_time"]) for r in successful]
    ended = sorted(((at, text) for at, text in ended if at), reverse=True)
    if not ended:
        return None, None
    last_at, last_text = ended[0]
    return last_text, (max((now - last_at).days, 0) if now else None)


def _weakest_age(instances: list[dict], field: str):
    """The largest `field` (days since a backup) among these instances, or None when any of them has none.

    An instance with no successful backup, or one whose runs were not read, has no age: leaving it
    out would let the largest age of the others read as the answer for all of them.
    """
    ages = [i.get(field) for i in instances]
    if not ages or any(age is None for age in ages):
        return None
    return max(ages)


def backup_run_facts(runs, now: datetime | None = None, *, more_exist: bool = False, unread_reason=None) -> dict:
    """The per-instance backup run fields. `runs` is None when the list was not read; the fields are then None, not 0."""
    if runs is None:
        return {
            "backup_runs_readable": False,
            "backup_runs_unread_reason": unread_reason,
            "backup_runs_read": None,
            "more_backup_runs_exist": None,
            "backup_runs_by_status": None,
            "successful_backup_runs": None,
            "failed_backup_runs": None,
            "latest_backup_run_status": None,
            "latest_backup_run_type": None,
            "latest_backup_run_time": None,
            "latest_successful_backup_time": None,
            "days_since_latest_successful_backup": None,
            "successful_backup_in_last_day": None,
            "automated_backup_runs_read": None,
            "successful_automated_backup_runs": None,
            "latest_automated_backup_run_status": None,
            "latest_automated_backup_run_time": None,
            "latest_successful_automated_backup_time": None,
            "days_since_latest_successful_automated_backup": None,
            "successful_backup_runs_without_kms_key": None,
            "backup_kms_key_names": None,
            "backup_kms_key_version_names": None,
        }
    ordered = newest_first(runs)
    by_status: dict[str, int] = {}
    for run in ordered:
        status = run["status"] or "UNKNOWN"
        by_status[status] = by_status.get(status, 0) + 1
    finished = [r for r in ordered if r["status"] not in _IN_PROGRESS_RUNS]
    successful = [r for r in ordered if r["successful"]]
    latest = finished[0] if finished else None
    last_success, days_since = _latest_success(successful, now)
    # The schedule on its own: an on-demand backup must not read as the schedule working.
    automated = [r for r in ordered if r["type"] == _AUTOMATED_RUN]
    automated_finished = [r for r in automated if r["status"] not in _IN_PROGRESS_RUNS]
    automated_successful = [r for r in automated if r["successful"]]
    latest_automated = automated_finished[0] if automated_finished else None
    last_automated_success, automated_days_since = _latest_success(automated_successful, now)
    return {
        "backup_runs_readable": True,
        "backup_runs_unread_reason": None,
        "backup_runs_read": len(ordered),
        # True when the instance has more runs than the BACKUP_RUN_LIMIT newest ones read here.
        "more_backup_runs_exist": bool(more_exist),
        "backup_runs_by_status": dict(sorted(by_status.items())),
        "successful_backup_runs": len(successful),
        "failed_backup_runs": by_status.get(_FAILED_RUN, 0),
        # The newest run that has finished: one still ENQUEUED or RUNNING is passed over.
        "latest_backup_run_status": latest["status"] if latest else None,
        "latest_backup_run_type": latest["type"] if latest else None,
        "latest_backup_run_time": (latest["enqueued_time"] or latest["start_time"]) if latest else None,
        "latest_successful_backup_time": last_success,
        # Whole days from the end of the newest successful run to collection time.
        "days_since_latest_successful_backup": days_since,
        # None when a successful run exists but its end time could not be read.
        "successful_backup_in_last_day": days_since == 0 if days_since is not None else (None if successful else False),
        # --- the runs the backup schedule made (type AUTOMATED), without the on-demand ones ---
        "automated_backup_runs_read": len(automated),
        "successful_automated_backup_runs": len(automated_successful),
        "latest_automated_backup_run_status": latest_automated["status"] if latest_automated else None,
        "latest_automated_backup_run_time": (
            (latest_automated["enqueued_time"] or latest_automated["start_time"]) if latest_automated else None
        ),
        "latest_successful_automated_backup_time": last_automated_success,
        "days_since_latest_successful_automated_backup": automated_days_since,
        "successful_backup_runs_without_kms_key": sum(1 for r in successful if not r["cmek"]),
        "backup_kms_key_names": sorted({r["kms_key_name"] for r in ordered if r["kms_key_name"]}),
        "backup_kms_key_version_names": sorted(
            {r["kms_key_version_name"] for r in ordered if r["kms_key_version_name"]}
        ),
    }


def instance_record(inst: dict) -> dict:
    settings = dig_any(inst, "settings") or {}
    backup = dig_any(settings, "backup_configuration") or {}
    retention = dig_any(backup, "backup_retention_settings") or {}
    failover_replica = dig_any(inst, "failover_replica") or {}

    database_version = dig_any(inst, "database_version")
    instance_type = dig_any(inst, "instance_type") or None
    availability_type = dig_any(settings, "availability_type") or None
    replica_names = sorted(dig_any(inst, "replica_names") or [])
    kms_key = dig_any(inst, "disk_encryption_configuration", "kms_key_name") or None

    return {
        "name": dig_any(inst, "name"),
        "region": dig_any(inst, "region"),
        "database_version": database_version,
        "state": dig_any(inst, "state"),
        "instance_type": instance_type,
        "is_primary": instance_type == _PRIMARY_INSTANCE_TYPE,
        "master_instance_name": dig_any(inst, "master_instance_name") or None,
        "create_time": dig_any(inst, "create_time") or None,
        # --- automated backups ---
        "backup_enabled": bool(dig_any(backup, "enabled")),
        # HH:MM UTC — the start of the daily backup window.
        "backup_start_time": dig_any(backup, "start_time") or None,
        "backup_location": dig_any(backup, "location") or None,
        "retained_backup_count": dig_any(retention, "retained_backups"),
        "retention_unit": dig_any(retention, "retention_unit") or None,
        # --- point-in-time recovery ---
        "point_in_time_recovery_enabled": point_in_time_recovery(backup, database_version),
        # Both raw fields kept so the engine-specific derivation above is auditable.
        "pitr_toggle_enabled": bool(dig_any(backup, "point_in_time_recovery_enabled")),
        "binary_log_enabled": bool(dig_any(backup, "binary_log_enabled")),
        "transaction_log_retention_days": dig_any(backup, "transaction_log_retention_days"),
        "transactional_log_storage_state": dig_any(
            backup, "transactional_log_storage_state"
        ) or None,
        # --- high availability / topology ---
        "availability_type": availability_type,
        "high_availability": availability_type == _REGIONAL_AVAILABILITY,
        "zone": dig_any(inst, "gce_zone") or None,
        "secondary_zone": dig_any(inst, "secondary_gce_zone") or None,
        "failover_replica_name": dig_any(failover_replica, "name") or None,
        "failover_replica_available": bool(dig_any(failover_replica, "available")),
        "read_replica_names": replica_names,
        "read_replica_count": len(replica_names),
        # Not a backup, but what stops a recovery plan being defeated by a delete.
        "deletion_protection_enabled": bool(dig_any(settings, "deletion_protection_enabled")),
        # --- what the backup runs are read against ---
        # NEVER means the instance is stopped, which also stops its automated backups.
        "activation_policy": dig_any(settings, "activation_policy") or None,
        # STANDARD, or ENHANCED / ADVANCED when the Backup and DR service manages the backups.
        "backup_tier": dig_any(backup, "backup_tier") or None,
        # The instance's customer-managed key; a backup of the instance should name the same key.
        "cmek": kms_key is not None,
        "kms_key_name": kms_key,
        # Filled in by collect_backup_runs; None until the runs have been read.
        **backup_run_facts(None),
    }


def summarize(instances: list[dict], *, api_readable: bool = True) -> dict:
    # HA is a primary's property — replicas inherit it, so they would dilute the rate.
    primaries = [i for i in instances if i["is_primary"]]
    backed_up = sum(1 for i in instances if i["backup_enabled"])
    pitr = sum(1 for i in instances if i["point_in_time_recovery_enabled"])
    regional = sum(1 for i in primaries if i["high_availability"])

    retained = [
        i["retained_backup_count"] for i in instances if i["retained_backup_count"] is not None
    ]
    log_days = [
        i["transaction_log_retention_days"]
        for i in instances
        if i["transaction_log_retention_days"] is not None
    ]
    runs_read = [i for i in instances if i.get("backup_runs_readable")]
    # The backup run questions are asked of instances with automated backups on.
    enabled_read = [i for i in runs_read if i["backup_enabled"]]
    run_statuses: dict[str, int] = {}
    for inst in runs_read:
        for status, count in inst["backup_runs_by_status"].items():
            run_statuses[status] = run_statuses.get(status, 0) + count
    # Every instance with automated backups on, read or not: the "oldest newest backup" is asked of all of them.
    enabled = [i for i in instances if i["backup_enabled"]]
    return {
        # False when sqladmin.googleapis.com is not enabled (recorded in
        # metadata.skipped_calls) — "no instances" and "could not look" are different.
        "cloud_sql_api_readable": api_readable,
        "total_instances": len(instances),
        "primary_instances": len(primaries),
        "read_replica_instances": len(instances) - len(primaries),
        "backup_enabled_instances": backed_up,
        "backup_enabled_percentage": coverage_percentage(backed_up, len(instances)),
        "point_in_time_recovery_instances": pitr,
        "point_in_time_recovery_percentage": coverage_percentage(pitr, len(instances)),
        "high_availability_instances": regional,
        "high_availability_percentage": coverage_percentage(regional, len(primaries)),
        "zonal_primary_instances": len(primaries) - regional,
        "instances_with_failover_replica": sum(
            1 for i in instances if i["failover_replica_name"]
        ),
        "instances_with_read_replicas": sum(1 for i in instances if i["read_replica_count"]),
        "deletion_protection_instances": sum(
            1 for i in instances if i["deletion_protection_enabled"]
        ),
        # The weakest link, not the average: recovery is bounded by the shortest one.
        "minimum_retained_backup_count": min(retained) if retained else None,
        "maximum_retained_backup_count": max(retained) if retained else None,
        "minimum_transaction_log_retention_days": min(log_days) if log_days else None,
        "maximum_transaction_log_retention_days": max(log_days) if log_days else None,
        # --- backup runs: the BACKUP_RUN_LIMIT newest per instance, over the instances whose runs were read ---
        "backup_run_limit_per_instance": BACKUP_RUN_LIMIT,
        "instances_with_backup_runs_read": len(runs_read),
        # Above 0 means the run counts below do not cover every instance.
        "instances_with_backup_runs_unread": len(instances) - len(runs_read),
        "instances_with_more_backup_runs": sum(1 for i in runs_read if i["more_backup_runs_exist"]),
        "total_backup_runs_read": sum(i["backup_runs_read"] for i in runs_read),
        "backup_runs_by_status": dict(sorted(run_statuses.items())),
        "successful_backup_runs": sum(i["successful_backup_runs"] for i in runs_read),
        "failed_backup_runs": sum(i["failed_backup_runs"] for i in runs_read),
        "instances_with_failed_backup_runs": sum(1 for i in runs_read if i["failed_backup_runs"]),
        "backup_enabled_instances_with_successful_run": sum(
            1 for i in enabled_read if i["successful_backup_runs"]
        ),
        "backup_enabled_instances_without_successful_run": sum(
            1 for i in enabled_read if not i["successful_backup_runs"]
        ),
        "backup_enabled_instances_with_successful_run_in_last_day": sum(
            1 for i in enabled_read if i["successful_backup_in_last_day"]
        ),
        "backup_enabled_instances_with_latest_run_successful": sum(
            1 for i in enabled_read if i["latest_backup_run_status"] == _SUCCESSFUL_RUN
        ),
        # The weakest link: the oldest "newest successful backup" among backup-enabled instances.
        # None when any of them has no successful backup with a readable end time, or was not read.
        "maximum_days_since_latest_successful_backup": _weakest_age(enabled, "days_since_latest_successful_backup"),
        # --- the same questions asked of the scheduled (AUTOMATED) runs only ---
        "backup_enabled_instances_with_latest_automated_run_successful": sum(
            1 for i in enabled_read if i.get("latest_automated_backup_run_status") == _SUCCESSFUL_RUN
        ),
        "backup_enabled_instances_without_successful_automated_run": sum(
            1 for i in enabled_read if not i.get("successful_automated_backup_runs")
        ),
        "maximum_days_since_latest_successful_automated_backup": _weakest_age(
            enabled, "days_since_latest_successful_automated_backup"
        ),
        "cmek_instances": sum(1 for i in instances if i.get("cmek")),
        # The finding: a backup of an instance with a customer-managed key that names no key.
        "successful_backup_runs_without_kms_key_on_cmek_instances": sum(
            i["successful_backup_runs_without_kms_key"] for i in runs_read if i.get("cmek")
        ),
        "backup_kms_keys_in_use": sorted({k for i in runs_read for k in i["backup_kms_key_names"]}),
    }


# --- collection ---

def collect_instances(project, creds, collector: Collector) -> list[dict] | None:
    """Every Cloud SQL instance in the project, or None when it could not list."""

    def _list():
        service = rest_service("sqladmin", "v1beta4", creds)
        items, page_token = [], None
        while True:
            resp = service.instances().list(project=project, pageToken=page_token).execute()
            items.extend(resp.get("items", []) or [])
            page_token = resp.get("nextPageToken")
            if not page_token:
                break
        return [instance_record(i) for i in items]

    # A project that has never run Cloud SQL has the API disabled and 403s here rather
    # than returning an empty list — evidence, not a failure.
    records = collector.guard("sqladmin.instances.list", _list, tolerate=service_disabled)
    if records is None:
        return None
    return sorted(records, key=lambda r: r.get("name") or "")


def collect_backup_runs(project, creds, instances: list[dict], collector: Collector, now: datetime) -> list[dict]:
    """The newest BACKUP_RUN_LIMIT backup runs of every instance, adding the per-instance fields to each record.

    One page per instance: backupRuns.list returns the newest runs first, and a nextPageToken
    on that page means older runs exist that are not read.
    """
    service = collector.guard(
        "sqladmin.backupRuns.list (client)", lambda: rest_service("sqladmin", "v1beta4", creds)
    )
    runs: list[dict] = []
    for inst in instances:
        name = inst["name"]
        if service is None:
            inst.update(backup_run_facts(None, unread_reason="api_error"))
            continue
        if inst.get("instance_type") == _EXTERNAL_SOURCE_INSTANCE_TYPE:
            inst.update(backup_run_facts(None, unread_reason="external_source_instance"))
            continue

        def _list(name=name):
            response = service.backupRuns().list(
                project=project, instance=name, maxResults=BACKUP_RUN_LIMIT
            ).execute(num_retries=gcp_common.API_RETRIES) or {}
            # The instance comes from the request, so a run that omits it still joins to its instance.
            found = newest_first([{**backup_run_record(r), "instance": name} for r in response.get("items") or []])
            more_exist = bool(response.get("nextPageToken")) or len(found) > BACKUP_RUN_LIMIT
            found = found[:BACKUP_RUN_LIMIT]
            # Counted here, inside the guard: a response this code cannot read fails the run, it does not crash it.
            return found, backup_run_facts(found, now, more_exist=more_exist)

        page = collector.guard(f"sqladmin.backupRuns.list ({name})", _list)
        if page is None:
            inst.update(backup_run_facts(None, unread_reason="api_error"))
            continue
        found, facts = page
        inst.update(facts)
        # Instances arrive sorted by name, so the list is by instance, newest run first inside each.
        runs += found
    return runs


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    collector = Collector(logger)
    now = datetime.now(timezone.utc)

    proj = resolve_project(collector)
    project = proj["project"]
    creds = collector.guard("google.auth.default (credentials)", lambda: credentials(SCOPES))

    instances: list[dict] | None = None
    backup_runs: list[dict] = []
    if project and creds is not None:
        instances = collect_instances(project, creds, collector)
        if instances:
            backup_runs = collect_backup_runs(project, creds, instances, collector, now)
    elif not project:
        collector.record("resolve_project", RuntimeError("no project id (set GOOGLE_CLOUD_PROJECT or configure ADC)"))

    evidence = build_payload(
        project=project,
        project_source=proj["project_source"],
        collector=collector,
        results={"instances": instances or [], "backup_runs": backup_runs},
        summary=summarize(instances or [], api_readable=instances is not None),
    )

    filename = (
        f"gcp_cloud_sql_backup_configuration_{sanitize_for_filename(project or 'unknown')}.json"
    )
    path = write_evidence(output_dir, filename, evidence)

    if not collector.ok:
        reason, code = collector.failure_report()
        report_failure(reason, code)
        return 1
    logger.info("Evidence saved to %s", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
