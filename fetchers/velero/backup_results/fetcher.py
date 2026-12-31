"""The result of every Velero backup on record, and whether the storage that holds them can be reached."""

import logging
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
import velero_records as velero  # noqa: E402
from fetcher_run import run_fetcher  # noqa: E402

NAME = "velero_backup_results"
RESULTS = {"Completed": "completed", **velero.FAILURES, "Deleting": "deleting"}
RESULT_NAMES = (*dict.fromkeys(RESULTS.values()), "unfinished")
# The encryption settings of the AWS and Google Cloud plugins. Azure has none: the storage account decides.
ENCRYPTION_SETTINGS = ("serverSideEncryption", "kmsKeyId", "customerKeyEncryptionFile", "customerKeyEncryptionSecret",
                       "kmsKeyName")
logger = logging.getLogger(NAME)
Record = Dict[str, Any]


def location_record(location: Record, now: datetime) -> Record:
    config = velero.spec(location, "config") or {}
    store, url = velero.spec(location, "objectStorage") or {}, str(config.get("s3Url") or "").lower()
    return {
        "name": velero.meta(location, "name"), "default": bool(velero.spec(location, "default")),
        "provider": velero.spec(location, "provider"), "bucket": store.get("bucket"), "prefix": store.get("prefix"),
        "phase": velero.status(location, "phase"), "messages": velero.messages(location),
        "read_only": velero.spec(location, "accessMode") == "ReadOnly",
        "last_checked_at": velero.status(location, "lastValidationTime"),
        "hours_since_check": velero.hours_since(velero.status(location, "lastValidationTime"), now),
        "encryption_settings": sorted(k for k in ENCRYPTION_SETTINGS if config.get(k)),
        "plain_http": url.startswith("http://"),
        "tls_check_skipped": str(config.get("insecureSkipTLSVerify")).lower() == "true",
    }


def failure_is_current(backup: Record, backups: List[Record]) -> bool:
    """Failed, with no later completed backup of its schedule. One taken here does not settle one copied
    from storage, nor the reverse: another cluster's schedule can have the same name.
    One with filters settles only a failure with the same ones."""
    if velero.status(backup, "phase") not in velero.FAILURES:
        return False
    schedule, made = velero.label(backup, velero.SCHEDULE_LABEL), velero.when(velero.meta(backup, "creationTimestamp"))
    ran = velero.when(velero.status(backup, "startTimestamp")) or made
    left_out = velero.filters(backup.get("spec") or {})
    return not any(schedule and velero.label(b, velero.SCHEDULE_LABEL) == schedule
                   and velero.status(b, "phase") == "Completed" and velero.synced(b) == velero.synced(backup)
                   and velero.filters(b.get("spec") or {}) in ([], left_out)
                   and ran and (later := velero.when(velero.status(b, "startTimestamp"))) and later > ran
                   for b in backups)


def backup_record(backup: Record, backups: List[Record], now: datetime) -> Record:
    phase, expires = velero.status(backup, "phase"), velero.status(backup, "expiration")
    past = velero.hours_between(expires, now.isoformat())
    result = RESULTS.get(phase, "unfinished")
    return {
        "name": velero.meta(backup, "name"), "schedule": velero.label(backup, velero.SCHEDULE_LABEL),
        "copied_from_storage": velero.synced(backup), "phase": phase, "result": result,
        "failure_is_current": failure_is_current(backup, backups), "messages": velero.messages(backup),
        "started_at": velero.status(backup, "startTimestamp"), "completed_at": velero.status(backup, "completionTimestamp"),
        "minutes": velero.minutes_taken(backup),
        "hours_unfinished": velero.hours_since(velero.status(backup, "startTimestamp")
                                               or velero.meta(backup, "creationTimestamp"), now)
        if result == "unfinished" else None,
        "expires_at": expires, "hours_past_expiration": past if past is not None and past > 0 else None,
        "errors": velero.count(backup, "errors"), "warnings": velero.count(backup, "warnings"),
        "items": (velero.status(backup, "progress") or {}).get("itemsBackedUp"),
        "snapshots_attempted": velero.count(backup, "volumeSnapshotsAttempted")
        + velero.count(backup, "csiVolumeSnapshotsAttempted"),
        "snapshots_completed": velero.count(backup, "volumeSnapshotsCompleted")
        + velero.count(backup, "csiVolumeSnapshotsCompleted"),
        "hooks_failed": int((velero.status(backup, "hookStatus") or {}).get("hooksFailed") or 0),
        "storage_location": velero.spec(backup, "storageLocation"),
    }


def summarize(backups: Optional[List[Record]], locations: Optional[List[Record]]) -> Record:
    """Null where a read the field depends on failed."""
    items, stores = backups or [], locations or []
    done = [b for b in items if b["result"] == "completed"]
    available = {s["name"] for s in stores if s["phase"] == "Available"}
    b_read, l_read = backups is not None, locations is not None

    def names(selected: List[Record]) -> List[str]:
        return [str(i["name"]) for i in selected]

    return {
        "backups": len(items) if b_read else None,
        "backups_by_result": {r: sum(1 for b in items if b["result"] == r) if b_read else None for r in RESULT_NAMES},
        "backups_copied_from_storage": sum(1 for b in items if b["copied_from_storage"]) if b_read else None,
        "backups_with_current_failure": names([b for b in items if b["failure_is_current"]]) if b_read else None,
        "backups_completed_with_warnings": sum(1 for b in done if b["warnings"]) if b_read else None,
        "backups_with_missing_snapshots": names([
            b for b in items if b["result"] != "unfinished" and b["phase"] not in velero.RUNNING_WITH_ERRORS
            and b["snapshots_completed"] < b["snapshots_attempted"]])
        if b_read else None,
        "longest_completed_backup_minutes": velero.largest([b["minutes"] for b in done]) if b_read else None,
        "longest_unfinished_hours": velero.largest([b["hours_unfinished"] for b in items if b["result"] == "unfinished"])
        if b_read else None,
        "backups_past_expiration": sum(1 for b in items if b["hours_past_expiration"]) if b_read else None,
        "longest_past_expiration_hours": velero.largest([b["hours_past_expiration"] for b in items
                                                         if b["hours_past_expiration"]]) if b_read else None,
        "storage_locations": len(stores) if l_read else None,
        "storage_locations_not_available": names([s for s in stores if s["name"] not in available]) if l_read else None,
        "storage_locations_read_only": names([s for s in stores if s["read_only"]]) if l_read else None,
        "oldest_location_check_hours": velero.largest([s["hours_since_check"] for s in stores]) if l_read else None,
        "completed_backups_out_of_reach": sum(1 for b in done if b["storage_location"] not in available)
        if b_read and l_read else None,
        "storage_locations_with_encryption_setting": sum(1 for s in stores if s["encryption_settings"])
        if l_read else None,
        "storage_locations_without_verified_tls": names([s for s in stores if s["plain_http"] or s["tls_check_skipped"]])
        if l_read else None,
    }


def collect(reader: velero.ClusterReader, now: datetime) -> Dict[str, Any]:
    locations = reader.locations()
    backups = reader.velero("backups") if locations is not None else None
    stores = None if locations is None else [location_record(s, now) for s in locations]
    items = None if backups is None else [backup_record(b, backups, now) for b in backups]
    return reader.evidence(now, summarize(items, stores), {"storage_locations": stores, "backups": items})


def run() -> Dict[str, Any]:
    return collect(velero.connect(), velero.utc_now())


if __name__ == "__main__":
    sys.exit(run_fetcher(f"{NAME}.json", run, logger))
