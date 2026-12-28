#!/usr/bin/env python3
"""Firestore databases in one project: encryption key, point-in-time recovery, location, backup schedules and backups."""

import logging
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
import gcp_common  # noqa: E402
from gcp_common import (  # noqa: E402
    CLOUD_PLATFORM_SCOPE,
    Collector,
    basename,
    build_payload,
    credentials,
    dig,
    first,
    resolve_project,
    rest_service,
    sanitize_for_filename,
    service_disabled,
    write_evidence,
    report_failure,
)

logger = logging.getLogger("gcp_firestore_database_configuration")

# Firestore has no read-only scope: its admin methods accept cloud-platform or datastore, and both can write.
SCOPES = [CLOUD_PLATFORM_SCOPE]

# The multi-region location ids on Google's Firestore locations page. The API has no field for the location type.
MULTI_REGION_LOCATIONS = frozenset({"eur3", "nam5", "nam7"})
_REGION_ID = re.compile(r"^[a-z]+-[a-z]+[0-9]+$")

# Backups expire (14 weeks at most), so the list is bounded; the newest of each database are enough to show the runs.
MAX_BACKUPS_LISTED_PER_DATABASE = 30

# Whole days a database's newest READY backup may be old: one schedule period, plus a day for the backup to finish.
RECENT_BACKUP_MAX_AGE_DAYS = {"DAILY": 1, "WEEKLY": 7}

_SECONDS_PER_DAY = 86400


class LocationServiceUnavailable(RuntimeError):
    """A list call answered, but named locations it could not read, so the list is not whole."""


# --- pure transforms ---

def parse_time(value) -> datetime | None:
    """An RFC 3339 timestamp as an aware datetime, or None when absent or unreadable."""
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def duration_seconds(value) -> int | None:
    """Seconds of a REST duration such as "604800s", or None when absent or unreadable."""
    match = re.fullmatch(r"(\d+)(?:\.\d+)?s", str(value or ""))
    return int(match.group(1)) if match else None


def duration_days(value) -> int | None:
    seconds = duration_seconds(value)
    return seconds // _SECONDS_PER_DAY if seconds is not None else None


def segment(resource_name, key: str) -> str | None:
    """The path segment after `key` in a resource name, e.g. the location of a backup."""
    parts = str(resource_name or "").split("/")
    return parts[parts.index(key) + 1] if key in parts[:-1] else None


def location_type(location_id) -> str:
    """multi_region, region or unknown, from the location id alone."""
    if location_id in MULTI_REGION_LOCATIONS:
        return "multi_region"
    if _REGION_ID.fullmatch(str(location_id or "")):
        return "region"
    return "unknown"


def kms_key_parts(key_name) -> dict:
    """Project and location of a `projects/*/locations/*/keyRings/*/cryptoKeys/*` name, or None for each."""
    parts = str(key_name or "").split("/")
    well_formed = len(parts) == 8 and parts[0::2] == ["projects", "locations", "keyRings", "cryptoKeys"]
    return {
        "kms_key_project": parts[1] if well_formed else None,
        "kms_key_location": parts[3] if well_formed else None,
    }


def database_record(database: dict) -> dict:
    """Normalize one Database resource. CMEK is the presence of cmekConfig; without it Google-managed encryption applies."""
    name = first(database, "name")
    cmek_config = first(database, "cmekConfig")
    kms = first(cmek_config, "kmsKeyName")
    pitr = first(database, "pointInTimeRecoveryEnablement")
    delete_protection = first(database, "deleteProtectionState")
    location_id = first(database, "locationId")
    return {
        "name": basename(name),
        "resource_name": name,
        "uid": first(database, "uid"),
        "type": first(database, "type"),
        "database_edition": first(database, "databaseEdition"),
        "location_id": location_id,
        "location_type": location_type(location_id),
        "cmek": cmek_config is not None,
        "kms_key_name": kms,
        **kms_key_parts(kms),
        "active_key_versions": sorted(first(cmek_config, "activeKeyVersion") or []),
        "point_in_time_recovery": pitr,
        "point_in_time_recovery_enabled": pitr == "POINT_IN_TIME_RECOVERY_ENABLED",
        "version_retention_period": first(database, "versionRetentionPeriod"),
        "version_retention_days": duration_days(first(database, "versionRetentionPeriod")),
        "earliest_version_time": first(database, "earliestVersionTime"),
        "delete_protection": delete_protection,
        "delete_protection_enabled": delete_protection == "DELETE_PROTECTION_ENABLED",
        "app_engine_integration_mode": first(database, "appEngineIntegrationMode"),
        "restored_from_backup": dig(database, "sourceInfo", "backup", "backup"),
        "create_time": first(database, "createTime"),
        "update_time": first(database, "updateTime"),
    }


def schedule_record(schedule: dict) -> dict:
    """Normalize one BackupSchedule. The recurrence is whichever of dailyRecurrence and weeklyRecurrence is present."""
    name = first(schedule, "name")
    weekly = first(schedule, "weeklyRecurrence")
    if first(schedule, "dailyRecurrence") is not None:
        recurrence = "DAILY"
    elif weekly is not None:
        recurrence = "WEEKLY"
    else:
        recurrence = None
    return {
        "name": basename(name),
        "resource_name": name,
        "database": segment(name, "databases"),
        "recurrence": recurrence,
        "weekly_day": first(weekly, "day"),
        "retention": first(schedule, "retention"),
        "retention_days": duration_days(first(schedule, "retention")),
        "create_time": first(schedule, "createTime"),
        "update_time": first(schedule, "updateTime"),
    }


def _whole_number(value) -> int | None:
    return int(value) if str(value or "").isdigit() else None


def backup_record(backup: dict, databases: list[dict]) -> dict:
    """Normalize one Backup. It reports no key of its own, so the key is that of the database with the same uid."""
    name = first(backup, "name")
    uid = first(backup, "databaseUid")
    source = next((d for d in databases if uid and d["uid"] == uid), None)
    return {
        "name": basename(name),
        "resource_name": name,
        "location_id": segment(name, "locations"),
        "database": basename(first(backup, "database")),
        "database_resource_name": first(backup, "database"),
        "database_uid": uid,
        "database_listed": source is not None,
        "database_cmek": source["cmek"] if source else None,
        "database_kms_key_name": source["kms_key_name"] if source else None,
        "state": first(backup, "state"),
        "snapshot_time": first(backup, "snapshotTime"),
        "expire_time": first(backup, "expireTime"),
        "size_bytes": _whole_number(dig(backup, "stats", "sizeBytes")),
        "document_count": _whole_number(dig(backup, "stats", "documentCount")),
    }


def _backup_order(backup: dict) -> tuple:
    return (backup["database_uid"] or "", parse_time(backup["snapshot_time"]) or datetime.min.replace(tzinfo=timezone.utc),
            backup["resource_name"] or "")


def newest_backups(backups: list[dict], limit: int = MAX_BACKUPS_LISTED_PER_DATABASE) -> list[dict]:
    """The `limit` newest backups of each database, by snapshot time, in a stable order."""
    kept: list[dict] = []
    by_database: dict[str, list[dict]] = {}
    for backup in sorted(backups, key=_backup_order):
        by_database.setdefault(backup["database_uid"] or "", []).append(backup)
    for uid in sorted(by_database):
        kept.extend(by_database[uid][-limit:])
    return sorted(kept, key=lambda b: (b["database"] or "", b["database_uid"] or "", b["snapshot_time"] or "", b["resource_name"] or ""))


def backup_status(database: dict, schedules: list[dict] | None, backups: list[dict] | None, now: datetime) -> dict:
    """The schedule and backup fields of one database record. None for whatever could not be read."""
    status: dict = {
        "backup_schedule_count": None, "has_backup_schedule": None, "backup_recurrences": None,
        "longest_backup_retention_days": None,
        "backup_count": None, "ready_backup_count": None,
        "latest_ready_backup_snapshot_time": None, "latest_ready_backup_age_days": None,
        "recent_backup_max_age_days": None, "has_recent_backup": None,
    }
    recurrences: list[str] = []
    if schedules is not None:
        own = [s for s in schedules if s["database"] == database["name"]]
        recurrences = sorted({s["recurrence"] for s in own if s["recurrence"]})
        retentions = [s["retention_days"] for s in own if s["retention_days"] is not None]
        status.update({
            "backup_schedule_count": len(own),
            "has_backup_schedule": bool(own),
            "backup_recurrences": recurrences,
            "longest_backup_retention_days": max(retentions) if retentions else None,
        })
    if backups is not None:
        own_backups = [b for b in backups if database["uid"] and b["database_uid"] == database["uid"]]
        ready = [b for b in own_backups if b["state"] == "READY" and parse_time(b["snapshot_time"])]
        latest = max(ready, key=lambda b: parse_time(b["snapshot_time"])) if ready else None
        # A snapshot a moment ahead of this machine's clock is zero days old, not minus one.
        age = max(0, (now - parse_time(latest["snapshot_time"])).days) if latest else None
        status.update({
            "backup_count": len(own_backups),
            "ready_backup_count": sum(1 for b in own_backups if b["state"] == "READY"),
            "latest_ready_backup_snapshot_time": latest["snapshot_time"] if latest else None,
            "latest_ready_backup_age_days": age,
        })
        if schedules is not None:
            limit = RECENT_BACKUP_MAX_AGE_DAYS["DAILY" if "DAILY" in recurrences else "WEEKLY"]
            status["recent_backup_max_age_days"] = limit
            status["has_recent_backup"] = age is not None and age <= limit
    return status


def _all(records: list[dict], field: str) -> bool | None:
    """True when every record has `field` true, None when there is no record or any is unknown."""
    if not records or any(r[field] is None for r in records):
        return None
    return all(r[field] for r in records)


def summarize(
    databases: list[dict],
    schedules: list[dict] | None,
    backups: list[dict] | None,
    *,
    backups_listed: int = 0,
    api_readable: bool = True,
) -> dict:
    """`databases` carry their backup_status fields; `backups` is every backup read, before the per-database limit."""
    cmek = [d for d in databases if d["cmek"]]
    pitr = [d for d in databases if d["point_in_time_recovery_enabled"]]
    retentions = [d["version_retention_days"] for d in databases if d["version_retention_days"] is not None]
    with_schedule = [d for d in databases if d["has_backup_schedule"]]
    with_recent = [d for d in databases if d["has_recent_backup"]]
    schedules_known = api_readable and schedules is not None
    backups_known = api_readable and backups is not None
    recency_known = schedules_known and backups_known

    def names(records: list[dict]) -> list[str]:
        return sorted(d["name"] or "" for d in records)

    return {
        "firestore_api_readable": api_readable,
        "backup_schedules_readable": schedules_known,
        "backups_readable": backups_known,
        "total_databases": len(databases),
        "firestore_native_databases": sum(1 for d in databases if d["type"] == "FIRESTORE_NATIVE"),
        "datastore_mode_databases": sum(1 for d in databases if d["type"] == "DATASTORE_MODE"),
        "cmek_databases": len(cmek),
        "google_managed_databases": len(databases) - len(cmek),
        "all_databases_cmek": _all(databases, "cmek"),
        "databases_without_cmek": names([d for d in databases if not d["cmek"]]),
        "kms_keys_in_use": sorted({d["kms_key_name"] for d in databases if d["kms_key_name"]}),
        "pitr_enabled_databases": len(pitr),
        "pitr_disabled_databases": len(databases) - len(pitr),
        "all_databases_pitr_enabled": _all(databases, "point_in_time_recovery_enabled"),
        "shortest_version_retention_days": min(retentions) if retentions else None,
        "delete_protected_databases": sum(1 for d in databases if d["delete_protection_enabled"]),
        "multi_region_databases": sum(1 for d in databases if d["location_type"] == "multi_region"),
        "single_region_databases": sum(1 for d in databases if d["location_type"] == "region"),
        "unknown_location_type_databases": sum(1 for d in databases if d["location_type"] == "unknown"),
        "database_locations": sorted({d["location_id"] for d in databases if d["location_id"]}),
        "total_backup_schedules": len(schedules) if schedules_known else None,
        "databases_with_backup_schedule": len(with_schedule) if schedules_known else None,
        "databases_without_backup_schedule": names([d for d in databases if not d["has_backup_schedule"]]) if schedules_known else None,
        "all_databases_have_backup_schedule": _all(databases, "has_backup_schedule") if schedules_known else None,
        "total_backups": len(backups) if backups_known else None,
        "ready_backups": sum(1 for b in backups if b["state"] == "READY") if backups_known else None,
        "backups_listed": backups_listed if backups_known else None,
        "backups_truncated": backups_listed < len(backups) if backups_known else None,
        "backups_of_cmek_databases": sum(1 for b in backups if b["database_cmek"] is True) if backups_known else None,
        "backups_of_google_managed_databases": sum(1 for b in backups if b["database_cmek"] is False) if backups_known else None,
        "backups_of_unlisted_databases": sum(1 for b in backups if not b["database_listed"]) if backups_known else None,
        "databases_with_recent_backup": len(with_recent) if recency_known else None,
        "databases_without_recent_backup": names([d for d in databases if not d["has_recent_backup"]]) if recency_known else None,
        "all_databases_have_recent_backup": _all(databases, "has_recent_backup") if recency_known else None,
    }


# --- collection ---

def execute(request) -> dict:
    """One call of a method that has no pages."""
    return request.execute(num_retries=gcp_common.API_RETRIES) or {}


def whole_list(response: dict, items_key: str) -> list[dict]:
    """The items of a list response, refusing one that names locations it could not read."""
    unreachable = response.get("unreachable") or []
    if unreachable:
        raise LocationServiceUnavailable(f"Firestore could not read these locations: {', '.join(sorted(unreachable))}")
    return response.get(items_key) or []


def collect_schedules(projects, databases: list[dict], collector: Collector) -> list[dict] | None:
    """Every database's backup schedules, or None when any database's could not be listed."""
    records: list[dict] = []
    for database in databases:
        def _list(parent=database["resource_name"]):
            response = execute(projects.databases().backupSchedules().list(parent=parent))
            return [schedule_record(s) for s in response.get("backupSchedules") or []]

        found = collector.guard(f"firestore.projects.databases.backupSchedules.list ({database['name']})", _list)
        if found is None:
            return None
        records += found
    return sorted(records, key=lambda r: r.get("resource_name") or "")


def collect_firestore(project, creds, collector: Collector):
    """(databases, schedules, backups) as records. Databases are None when Firestore could not be listed, and the
    other two are None when their own calls failed."""
    api: dict = {}
    parent = f"projects/{project}"

    def _databases():
        api["projects"] = rest_service("firestore", "v1", creds).projects()
        response = execute(api["projects"].databases().list(parent=parent))
        return [database_record(d) for d in whole_list(response, "databases")]

    databases = collector.guard("firestore.projects.databases.list", _databases, tolerate=service_disabled)
    if databases is None:
        return None, None, None
    databases = sorted(databases, key=lambda r: r.get("resource_name") or "")

    schedules = collect_schedules(api["projects"], databases, collector)

    def _backups():
        # `-` is every location: the method's own description documents it.
        response = execute(api["projects"].locations().backups().list(parent=f"{parent}/locations/-"))
        return [backup_record(b, databases) for b in whole_list(response, "backups")]

    backups = collector.guard("firestore.projects.locations.backups.list", _backups)
    return databases, schedules, backups


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    collector = Collector(logger)

    proj = resolve_project(collector)
    project = proj["project"]
    creds = collector.guard("google.auth.default (credentials)", lambda: credentials(SCOPES))

    databases = schedules = backups = None
    if project and creds is not None:
        databases, schedules, backups = collect_firestore(project, creds, collector)
    elif not project:
        collector.record(
            "resolve_project",
            RuntimeError("no project id (set GOOGLE_CLOUD_PROJECT or configure ADC)"),
        )

    now = datetime.now(timezone.utc)
    records = [{**d, **backup_status(d, schedules, backups, now)} for d in databases or []]
    listed = newest_backups(backups or [])

    evidence = build_payload(
        project=project,
        project_source=proj["project_source"],
        collector=collector,
        results={"databases": records, "backup_schedules": schedules or [], "backups": listed},
        summary=summarize(records, schedules, backups, backups_listed=len(listed), api_readable=databases is not None),
    )

    filename = f"gcp_firestore_database_configuration_{sanitize_for_filename(project or 'unknown')}.json"
    path = write_evidence(output_dir, filename, evidence)

    if not collector.ok:
        reason, code = collector.failure_report()
        report_failure(reason, code)
        return 1
    logger.info("Evidence saved to %s", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
