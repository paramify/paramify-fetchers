"""Every Velero restore on record: from which backup, when, with what result, and how long since one last worked."""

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

NAME = "velero_restore_tests"
VOLUME_KINDS = ("podvolumerestores", "datadownloads")
logger = logging.getLogger(NAME)
Record = Dict[str, Any]


def result(restore: Record) -> str:
    """Velero also calls a restore Completed when its filters selected nothing, so that is its own result."""
    phase = velero.status(restore, "phase")
    if phase == "Completed":
        return "completed" if (velero.status(restore, "progress") or {}).get("itemsRestored") else "restored_nothing"
    return velero.FAILURES.get(str(phase), "unfinished")


def restore_record(restore: Record, backups: velero.Records, volumes: velero.Records, now: datetime) -> Record:
    name, uid, source = velero.meta(restore, "name"), velero.meta(restore, "uid"), velero.spec(restore, "backupName")
    backup = next((b for b in backups or [] if velero.meta(b, "name") == source), {})
    mine = None if volumes is None else [v for v in volumes if uid and velero.label(v, velero.RESTORE_LABEL) == uid]
    plan = restore.get("spec") or {}
    return {
        "name": name, "backup": source, "schedule": velero.spec(restore, "scheduleName"),
        "backup_started_at": velero.status(backup, "startTimestamp"),
        "backup_age_hours_at_restore": velero.hours_between(velero.status(backup, "startTimestamp"),
                                                            velero.status(restore, "startTimestamp")),
        "phase": velero.status(restore, "phase"), "result": result(restore), "messages": velero.messages(restore),
        "created_at": velero.meta(restore, "creationTimestamp"), "started_at": velero.status(restore, "startTimestamp"),
        "completed_at": velero.status(restore, "completionTimestamp"), "minutes": velero.minutes_taken(restore),
        "days_ago": days(velero.hours_since(velero.status(restore, "completionTimestamp"), now)),
        "included_namespaces": plan.get("includedNamespaces") or ["*"],
        "excluded_namespaces": plan.get("excludedNamespaces") or [],
        "filters": velero.filters(plan, velero.NEVER_RESTORED), "restore_pvs": plan.get("restorePVs"),
        "into_other_namespaces": plan.get("namespaceMapping") or {},
        "items": int((velero.status(restore, "progress") or {}).get("itemsRestored") or 0),
        "errors": velero.count(restore, "errors"), "warnings": velero.count(restore, "warnings"),
        "volumes_restored": None if mine is None else sum(1 for v in mine if velero.status(v, "phase") == "Completed"),
        "volumes_not_restored": None if mine is None else sum(1 for v in mine if velero.status(v, "phase") != "Completed"),
    }


def days(hours: Optional[float]) -> Optional[float]:
    return None if hours is None else round(hours / 24, 1)


def settled(failure: Record, completed: List[Record]) -> bool:
    """A later completed restore settles a failure, but one with filters settles only a failure with the same ones."""
    return any(str(r["created_at"]) > str(failure["created_at"]) and r["filters"] in ([], failure["filters"])
               for r in completed)


def summarize(restores: Optional[List[Record]], volumes_read: bool, interval: Optional[int], now: datetime) -> Record:
    """Null where a read the field depends on failed. With no restore on record, the age fields are null as well."""
    items, read = restores or [], restores is not None
    done = [r for r in items if r["result"] == "completed" and velero.when(r["completed_at"])]
    good = [r for r in done if not r["filters"]]
    with_data = [r for r in good if r["volumes_restored"] and not r["volumes_not_restored"]]
    last = max(good, key=lambda r: r["completed_at"], default=None)
    last_data = max(with_data, key=lambda r: r["completed_at"], default=None)
    newest = max(items, key=lambda r: str(r["created_at"]), default=None)

    def recent(restore: Optional[Record], known: bool) -> Optional[bool]:
        return bool(restore and velero.within(restore["completed_at"], interval * 24, now)) if interval and known else None

    def named(selected: List[Record]) -> List[str]:
        return [str(r["name"]) for r in selected]

    return {
        "restore_on_record": bool(items) if read else None,
        "restores": len(items) if read else None,
        "restores_by_result": {k: sum(1 for r in items if r["result"] == k) if read else None for k in (
            "completed", "restored_nothing", "partially_failed", "failed", "refused", "unfinished")},
        "restores_completed_with_filters": named([r for r in done if r["filters"]]) if read else None,
        "last_restore_result": newest["result"] if newest else None,
        "last_completed_restore": last["name"] if last else None,
        "days_since_completed_restore": last["days_ago"] if last else None,
        "restores_failed_since_last_completed": named([
            r for r in items if r["result"] in velero.FAILURES.values() and not settled(r, done)]) if read else None,
        "restores_completed_with_volume_data": len(with_data) if read and volumes_read else None,
        "days_since_restore_with_volume_data": last_data["days_ago"] if last_data and volumes_read else None,
        "longest_completed_restore_minutes": velero.largest([r["minutes"] for r in done]),
        "restore_test_interval_days": interval,
        "completed_restore_within_interval": recent(last, read),
        "restore_with_volume_data_within_interval": recent(last_data, read and volumes_read),
    }


def collect(reader: velero.ClusterReader, interval: Optional[int], now: datetime) -> Dict[str, Any]:
    restores = backups = volumes = None
    if reader.locations() is not None:
        restores, backups = reader.velero("restores"), reader.velero("backups")
        parts = [reader.velero(kind) for kind in VOLUME_KINDS]
        volumes = None if None in parts else [v for part in parts for v in part or []]
    items = None if restores is None else [restore_record(r, backups, volumes, now) for r in restores]
    return reader.evidence(now, summarize(items, volumes is not None, interval, now), {"restores": items})


def run() -> Dict[str, Any]:
    reader = velero.connect()
    interval = velero.limit_setting(reader, "VELERO_RESTORE_TEST_INTERVAL_DAYS", "restore_test_interval_days")
    return collect(reader, interval, velero.utc_now())


if __name__ == "__main__":
    sys.exit(run_fetcher(f"{NAME}.json", run, logger))
