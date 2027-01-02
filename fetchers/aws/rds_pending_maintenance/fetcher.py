#!/usr/bin/env python3
"""AWS RDS minor version currency and pending maintenance.

How many minor versions each RDS instance and Aurora cluster is behind, from the
upgrade targets that AWS offers for its running version, and the maintenance
that AWS has queued for it.

Output: $EVIDENCE_DIR/aws_rds_pending_maintenance_<target>.json
Optional env: RDS_MAX_MINOR_VERSIONS_BEHIND (default 1), the lag allowed before past_threshold;
RDS_EXCLUDE_IDENTIFIERS, comma-separated, keeps those rows out of the summary counts.
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def version_key(version: Any) -> List[Tuple[int, int, str]]:
    """Orders versions by number: as text, 16.10 sorts before 16.9. A part that is not a number sorts last."""
    return [(0, int(part), "") if re.fullmatch("[0-9]+", part) else (1, 0, part) for part in str(version or "").split(".")]


def upgrade_targets(run: aws.Run, engine: str, version: str) -> Optional[List[Dict[str, Any]]]:
    """None when it is not known: the call failed, or AWS does not recognize the
    version. That is not the same as [], no upgrade available."""
    answer = run.call("rds", "describe_db_engine_versions", Engine=engine, EngineVersion=version,
                      label=f"aws rds describe-db-engine-versions ({engine} {version}) failed") or {}
    known = answer.get("DBEngineVersions")
    return [t for v in known for t in v.get("ValidUpgradeTarget") or []] if known else None


def pending_action(action: Dict[str, Any], now: float) -> Dict[str, Any]:
    forced = aws.epoch(action.get("ForcedApplyDate"))
    return {
        "action": action.get("Action"),
        "description": action.get("Description"),
        "auto_applied_after": action.get("AutoAppliedAfterDate"),
        "forced_apply": action.get("ForcedApplyDate"),
        "current_apply": action.get("CurrentApplyDate"),
        "opt_in_status": action.get("OptInStatus"),
        "forced_apply_in_the_past": forced is not None and forced < now,
    }


def status_of(behind: Optional[int], allowed: int) -> str:
    if behind is None:
        return "unavailable"
    if behind == 0:
        return "current"
    return "behind" if behind <= allowed else "past_threshold"


def summarize(results: List[Dict[str, Any]], allowed: int) -> Dict[str, Any]:
    scope = [r for r in results if not r["excluded"]]

    def count(status: str) -> int:
        return sum(r["status"] == status for r in scope)

    unread = any(r["pending_actions"] is None for r in scope)
    return {
        "total": len(scope),
        "max_minor_versions_behind": allowed,
        "current": count("current"),
        "behind": count("behind"),
        "past_threshold": count("past_threshold"),
        "unavailable": count("unavailable"),
        "resources_past_threshold": [r["resource"] for r in scope if r["status"] == "past_threshold"],
        "no_auto_upgrade_target": [r["resource"] for r in scope
                                   if r["minor_versions_behind"] and not r["auto_upgrade_target_available"]],
        "pending_actions": None if unread else sum(len(r["pending_actions"]) for r in scope),
        "resources_with_pending_actions": None if unread else [r["resource"] for r in scope if r["pending_actions"]],
        "forced_apply_in_the_past": None if unread else [
            r["resource"] for r in scope if any(a["forced_apply_in_the_past"] for a in r["pending_actions"])],
        "excluded": [r["resource"] for r in results if r["excluded"]],
    }


def collect(run: aws.Run) -> None:
    setting = os.environ.get("RDS_MAX_MINOR_VERSIONS_BEHIND") or "1"
    if not re.fullmatch("[0-9]+", setting):
        raise aws.Stop(f"RDS_MAX_MINOR_VERSIONS_BEHIND must be a whole number, got '{setting}'")
    allowed = int(setting)
    excluded = [name.strip(" ") for name in os.environ.get("RDS_EXCLUDE_IDENTIFIERS", "").split(",") if name.strip(" ")]

    instances = aws.listed(run.call("rds", "describe_db_instances"), "DBInstances")
    clusters = aws.listed(run.call("rds", "describe_db_clusters"), "DBClusters")
    resources = [("instance", r.get("DBInstanceIdentifier"), r.get("DBInstanceArn"), r.get("DBClusterIdentifier"), r)
                 for r in instances or []]
    resources += [("cluster", r.get("DBClusterIdentifier"), r.get("DBClusterArn"), None, r)
                  for r in clusters or []]

    # One lookup per engine and version, not per resource: an Aurora cluster and
    # its member instances all report the same version.
    running = {(r["Engine"], r["EngineVersion"]) for *_, r in resources if r.get("Engine") and r.get("EngineVersion")}
    targets = {pair: upgrade_targets(run, *pair) for pair in sorted(running)}
    pending = aws.listed(run.call("rds", "describe_pending_maintenance_actions"), "PendingMaintenanceActions")
    actions = {p.get("ResourceIdentifier"): p.get("PendingMaintenanceActionDetails") or [] for p in pending or []}

    results = []
    for kind, identifier, arn, cluster, resource in resources:
        engine, version = resource.get("Engine"), resource.get("EngineVersion")
        offered = targets.get((engine, version))
        minor = None if offered is None else [t for t in offered if t.get("IsMajorVersionUpgrade") is not True]
        behind = None if minor is None else len(minor)
        results.append({
            "resource": identifier,
            "identifier": identifier,
            "kind": kind,
            "cluster_identifier": cluster,
            "engine": engine,
            "observed": version,
            "latest_available": max((t.get("EngineVersion") for t in minor), key=version_key) if minor else None,
            # RDS publishes no release date for an engine version, so an age here would be invented.
            "available_since": None,
            "days_behind": None,
            "reference_source": "rds:DescribeDBEngineVersions",
            "reference_retrieved_at": run.datetime,
            "minor_versions_behind": behind,
            "auto_upgrade_target_available": None if minor is None else any(t.get("AutoUpgrade") is True for t in minor),
            "pending_actions": None if pending is None else [pending_action(a, run.now.timestamp()) for a in actions.get(arn, [])],
            "status": status_of(behind, allowed),
            "excluded": identifier in excluded,
        })
    summary, unlisted = summarize(results, allowed), instances is None or clusters is None
    if unlisted:
        summary = {**dict.fromkeys(summary), "max_minor_versions_behind": allowed}
    run.evidence = {"metadata": {**run.metadata, **run.failed_calls()}, "summary": summary,
                    "results": None if unlisted and not results else results}


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_rds_pending_maintenance", collect, results=[]))
