"""Each Velero schedule, and whether every namespace and volume in the cluster is in a completed backup."""

import logging
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
import velero_records as velero  # noqa: E402
from fetcher_run import run_fetcher  # noqa: E402

NAME = "velero_backup_coverage"
DEFAULT_EXCLUDED = "kube-system,kube-public,kube-node-lease"
EXCLUDE_LABEL = "velero.io/exclude-from-backup"
COPIES = {"podvolumebackups": "file_copy", "datauploads": "snapshot_moved"}
logger = logging.getLogger(NAME)
Record = Dict[str, Any]


def excluded_namespaces() -> Set[str]:
    raw = os.environ.get("VELERO_EXCLUDED_NAMESPACES")
    return {n.strip() for n in (DEFAULT_EXCLUDED if raw is None else raw).split(",") if n.strip()}


def runs(schedule: Record) -> bool:
    return not velero.spec(schedule, "paused") and velero.status(schedule, "phase") == "Enabled"


def template(schedule: Record) -> Record:
    return velero.spec(schedule, "template") or {}


def backup_ref(backup: Optional[Record], now: datetime) -> Optional[Record]:
    """A backup is as old as its start: a later change is not in it."""
    if backup is None:
        return None
    return {"name": velero.meta(backup, "name"), "started_at": velero.status(backup, "startTimestamp"),
            "age_hours": velero.hours_since(velero.status(backup, "startTimestamp"), now),
            "expires_at": velero.status(backup, "expiration"), "filters": velero.filters(backup.get("spec") or {})}


def schedule_record(schedule: Record, backups: velero.Records, now: datetime) -> Record:
    plan, name = template(schedule), velero.meta(schedule, "name")
    mine = None if backups is None else [b for b in backups if velero.label(b, velero.SCHEDULE_LABEL) == name
                                         and not velero.synced(b)]
    # A schedule with filters is judged on its own filtered backups; one without them needs a backup without them.
    good = None if mine is None else velero.newest([b for b in mine if velero.usable(b, now) and (
        velero.filters(plan) or not velero.filters(b.get("spec") or {}))])
    kept = velero.duration_hours(plan.get("ttl"))
    if kept is None and good is not None:
        kept = velero.hours_between(velero.status(good, "startTimestamp"), velero.status(good, "expiration"))
    return {
        "name": name, "cron": velero.spec(schedule, "schedule"), "running": runs(schedule),
        "paused": bool(velero.spec(schedule, "paused")), "phase": velero.status(schedule, "phase"),
        "validation_errors": velero.messages(schedule),
        "included_namespaces": plan.get("includedNamespaces") or ["*"],
        "excluded_namespaces": plan.get("excludedNamespaces") or [], "filters": velero.filters(plan),
        "file_copy_by_default": plan.get("defaultVolumesToFsBackup"), "snapshot_volumes": plan.get("snapshotVolumes"),
        "move_snapshots_to_storage": plan.get("snapshotMoveData"), "storage_location": plan.get("storageLocation"),
        "retention_hours": kept, "last_started_at": velero.status(schedule, "lastBackup"),
        "backups_on_record": None if mine is None else len(mine),
        "last_completed_backup": backup_ref(good, now),
    }


def held_by(backups: List[Record], namespace: str, since: Any) -> List[Record]:
    """Backups that select the namespace and started after the object was made: an earlier one cannot hold it."""
    made = velero.when(since)
    return [b for b in backups if velero.selects(b.get("spec") or {}, namespace)
            and made and (started := velero.when(velero.status(b, "startTimestamp"))) and started >= made]


def namespace_record(namespace: Record, schedules: velero.Records, backups: velero.Records, now: datetime) -> Record:
    name = velero.meta(namespace, "name")
    left_out = velero.label(namespace, EXCLUDE_LABEL) == "true"  # Velero then drops the whole namespace
    chosen = [] if left_out else [s for s in schedules or [] if velero.selects(template(s), name)]
    held = held_by(backups or [], name, velero.meta(namespace, "creationTimestamp"))
    whole = [b for b in held if not velero.filters(b.get("spec") or {})]

    def names(items: List[Record]) -> Optional[List[str]]:
        return None if schedules is None else sorted(str(velero.meta(s, "name")) for s in items)

    return {"name": name, "excluded_by_label": left_out,
            "schedules": names([s for s in chosen if runs(s) and not velero.filters(template(s))]),
            "schedules_with_filters": names([s for s in chosen if runs(s) and velero.filters(template(s))]),
            "schedules_not_running": names([s for s in chosen if not runs(s)]),
            "last_completed_backup": backup_ref(velero.newest(whole), now),
            "last_filtered_backup": backup_ref(velero.newest([b for b in held if b not in whole]), now)}


def claim_uid(copy: Record) -> Optional[str]:
    return velero.label(copy, "velero.io/pvc-uid") or (velero.spec(copy, "tags") or {}).get("pvc-uid")


def volume_record(claim: Record, backups: List[Record], copies: List[Record], now: datetime) -> Record:
    """The newest copy of the volume's data in a completed backup. `unknown`: a backup of the namespace took
    snapshots, and Velero records only how many, not of which volumes."""
    namespace, uid = velero.meta(claim, "namespace"), velero.meta(claim, "uid")
    by_uid = {velero.meta(b, "uid"): b for b in backups if velero.meta(b, "uid")}
    found = [(c, by_uid[velero.label(c, velero.BACKUP_LABEL)]) for c in copies
             if uid and claim_uid(c) == uid and velero.status(c, "phase") == "Completed"
             and velero.label(c, velero.BACKUP_LABEL) in by_uid]
    last = velero.newest([b for _, b in found])
    held = held_by(backups, namespace, velero.meta(claim, "creationTimestamp"))
    if last is not None:
        state = next(COPIES[c["plural"]] for c, b in found if b is last)
    elif any(velero.count(b, "volumeSnapshotsCompleted") + velero.count(b, "csiVolumeSnapshotsCompleted") for b in held):
        state = "unknown"
    else:
        state = "none"
    return {"namespace": namespace, "claim": velero.meta(claim, "name"), "storage_class": velero.spec(claim, "storageClassName"),
            "data_copy": state, "last_copy": backup_ref(last, now)}


def summarize(schedules: Optional[List[Record]], namespaces: Optional[List[Record]], volumes: Optional[List[Record]],
              backups: velero.Records, limit: Optional[int], now: datetime) -> Record:
    """Null where a read the field depends on failed."""
    plans, spaces, claims = schedules or [], namespaces or [], volumes or []
    running = [s for s in plans if s["running"]]
    s_read, b_read = schedules is not None, backups is not None
    n_sched, n_back = namespaces is not None and s_read, namespaces is not None and b_read

    def over(items: List[Record], ref: str) -> List[Record]:
        return [i for i in items if i[ref] is None or not velero.within(i[ref]["started_at"], limit or 0, now)]

    def named(items: List[Record]) -> List[str]:
        return [i["name"] for i in items]

    def claimed(items: List[Record]) -> List[str]:
        return [f"{v['namespace']}/{v['claim']}" for v in items]

    return {
        "schedules": len(plans) if s_read else None,
        "schedules_running": len(running) if s_read else None,
        "schedules_paused": named([s for s in plans if s["paused"]]) if s_read else None,
        "schedules_running_with_filters": named([s for s in running if s["filters"]]) if s_read else None,
        "schedules_refused": named([s for s in plans if s["phase"] == "FailedValidation"]) if s_read else None,
        "shortest_retention_hours": (min(s["retention_hours"] for s in running) if running and all(
            s["retention_hours"] for s in running) else None) if s_read and b_read else None,
        "namespaces": len(spaces) if namespaces is not None else None,
        "namespaces_excluded_by_label": named([n for n in spaces if n["excluded_by_label"]])
        if namespaces is not None else None,
        "namespaces_scheduled": sum(1 for n in spaces if n["schedules"]) if n_sched else None,
        "namespaces_scheduled_with_filters_only": named([n for n in spaces if not n["schedules"]
                                                         and n["schedules_with_filters"]]) if n_sched else None,
        "namespaces_not_scheduled": named([n for n in spaces if not n["schedules"]
                                           and not n["schedules_with_filters"]]) if n_sched else None,
        "schedules_without_completed_backup": named([s for s in running if not s["last_completed_backup"]])
        if s_read and b_read else None,
        "namespaces_without_completed_backup": named([n for n in spaces if not n["last_completed_backup"]])
        if n_back else None,
        "namespaces_with_filtered_backups_only": named([
            n for n in spaces if not n["last_completed_backup"] and n["last_filtered_backup"]]) if n_back else None,
        "backups_from_storage_not_counted": sum(1 for b in backups or [] if velero.synced(b)) if b_read else None,
        "max_backup_age_hours": limit,
        "schedules_over_max_age": named(over(running, "last_completed_backup"))
        if limit and s_read and b_read else None,
        "namespaces_over_max_age": named(over(spaces, "last_completed_backup")) if limit and n_back else None,
        "volumes": len(claims) if volumes is not None else None,
        "volumes_with_data_copy": sum(1 for v in claims if v["last_copy"]) if volumes is not None else None,
        "volumes_data_copy_unknown": sum(1 for v in claims if v["data_copy"] == "unknown")
        if volumes is not None else None,
        "volumes_without_data_copy": claimed([v for v in claims if v["data_copy"] == "none"])
        if volumes is not None else None,
        "volumes_copy_over_max_age": claimed(over([v for v in claims if v["last_copy"]], "last_copy"))
        if limit and volumes is not None else None,
    }


def collect(reader: velero.ClusterReader, excluded: Set[str], limit: Optional[int], now: datetime) -> Dict[str, Any]:
    schedules = backups = claims = namespaces = None
    copies: Optional[List[Record]] = None
    if reader.locations() is not None:
        schedules, backups = reader.velero("schedules"), reader.velero("backups")
        parts = {plural: reader.velero(plural) for plural in COPIES}
        if all(p is not None for p in parts.values()):
            copies = [{**c, "plural": plural} for plural, part in parts.items() for c in part or []]
        namespaces, claims = reader.namespaces(), reader.claims()
    usable = None if backups is None else [b for b in backups if velero.usable(b, now)]

    plans = None if schedules is None else [schedule_record(s, backups, now) for s in schedules]
    spaces = None if namespaces is None else [
        namespace_record(n, schedules, usable, now) for n in namespaces
        if velero.meta(n, "name") not in excluded and velero.status(n, "phase") != "Terminating"]
    volumes = None if claims is None or usable is None or copies is None else [
        volume_record(c, usable, copies, now) for c in claims
        if velero.meta(c, "namespace") not in excluded and velero.status(c, "phase") == "Bound"]
    return reader.evidence(now, summarize(plans, spaces, volumes, backups, limit, now),
                           {"schedules": plans, "namespaces": spaces, "volumes": volumes},
                           excluded_namespaces=sorted(excluded))


def run() -> Dict[str, Any]:
    reader = velero.connect()
    limit = velero.limit_setting(reader, "VELERO_MAX_BACKUP_AGE_HOURS", "max_backup_age_hours")
    return collect(reader, excluded_namespaces(), limit, velero.utc_now())


if __name__ == "__main__":
    sys.exit(run_fetcher(f"{NAME}.json", run, logger))
