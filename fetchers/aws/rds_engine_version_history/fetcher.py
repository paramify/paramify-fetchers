#!/usr/bin/env python3
"""AWS RDS engine version history.

The engine versions each RDS instance and Aurora cluster has run, rebuilt from
snapshot metadata: RDS keeps its own event log for 14 days only.

Snapshot identifiers are read but never kept: their names carry internal naming,
and the claim needs only the version and when it was first seen.

Output: $EVIDENCE_DIR/aws_rds_engine_version_history_<target>.json
Optional env: RDS_HISTORY_LOOKBACK_DAYS (default 400).
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def snapshots(answer: Dict[str, Any], kind: str, snapshot_type: str) -> List[Dict[str, Any]]:
    listing, source = (("DBClusterSnapshots", "DBClusterIdentifier") if kind == "cluster"
                       else ("DBSnapshots", "DBInstanceIdentifier"))
    # A snapshot that is still being made has no creation time yet.
    return [{"source": s[source], "kind": kind, "version": s.get("EngineVersion"),
             "created_at": s["SnapshotCreateTime"], "snapshot_type": snapshot_type}
            for s in answer.get(listing) or []
            if s.get(source) is not None and s.get("SnapshotCreateTime") is not None]


def history(identifier: str, snaps: List[Dict[str, Any]]) -> Dict[str, Any]:
    """One timeline entry per version CHANGE, not per snapshot: a daily automated
    snapshot would otherwise give 400 identical rows per resource."""
    timeline: List[Dict[str, Any]] = []
    for snap in snaps:
        if not timeline or timeline[-1]["version"] != snap["version"]:
            timeline.append({"version": snap["version"], "first_seen_at": snap["created_at"],
                             "snapshot_type": snap["snapshot_type"]})
    return {
        "identifier": identifier,
        "kind": snaps[0]["kind"],
        "snapshots_read": len(snaps),
        "timeline": timeline,
        "window_start_at": snaps[0]["created_at"],
        "window_end_at": snaps[-1]["created_at"],
        "current_version": timeline[-1]["version"],
        "last_change_at": timeline[-1]["first_seen_at"] if len(timeline) > 1 else None,
    }


def collect(run: aws.Run) -> None:
    setting = os.environ.get("RDS_HISTORY_LOOKBACK_DAYS") or "400"
    if not re.fullmatch("[0-9]+", setting):
        raise aws.Stop(f"RDS_HISTORY_LOOKBACK_DAYS must be a whole number, got '{setting}'")
    lookback = int(setting)

    found: List[Dict[str, Any]] = []
    unread = False
    for snapshot_type in ("automated", "manual", "awsbackup"):
        answer = run.call("rds", "describe_db_snapshots", SnapshotType=snapshot_type,
                          label=f"aws rds describe-db-snapshots --snapshot-type {snapshot_type} failed")
        unread = unread or answer is None
        found += snapshots(answer or {}, "instance", snapshot_type)
        answer = run.call("rds", "describe_db_cluster_snapshots", SnapshotType=snapshot_type,
                          label=f"aws rds describe-db-cluster-snapshots --snapshot-type {snapshot_type} failed")
        unread = unread or answer is None
        found += snapshots(answer or {}, "cluster", snapshot_type)

    cutoff = int(run.now.timestamp()) - lookback * 86400
    dated = [(created, s) for s in found if (created := aws.epoch(s["created_at"])) is not None]
    # AWS lists snapshots in no fixed order.
    timed = sorted((pair for pair in dated if pair[0] >= cutoff), key=lambda pair: pair[0])
    # An instance and a cluster can have the same identifier.
    by_source: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    for _, snap in timed:
        by_source.setdefault((snap["source"], snap["kind"]), []).append(snap)
    results = [history(source, by_source[source, kind]) for source, kind in sorted(by_source)]

    counts = {
        "resources": len(results),
        "snapshots_read": sum(r["snapshots_read"] for r in results),
        "version_changes": sum(len(r["timeline"]) - 1 for r in results),
        "resources_with_one_version": sum(len(r["timeline"]) == 1 for r in results),
    }
    run.evidence = {
        "metadata": {**run.metadata, "lookback_days": lookback, **run.failed_calls()},
        "summary": {"lookback_days": lookback, **(dict.fromkeys(counts) if unread else counts)},
        "results": None if unread and not results else results,
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_rds_engine_version_history", collect, results=[]))
