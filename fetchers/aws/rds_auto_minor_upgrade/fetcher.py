#!/usr/bin/env python3
"""AWS RDS automatic minor version upgrade.

Every RDS DB instance and Aurora or Multi-AZ DB cluster with its automatic minor
version upgrade setting and its maintenance window.

Output: $EVIDENCE_DIR/aws_rds_auto_minor_upgrade_<target>.json
Optional env: RDS_EXCLUDE_IDENTIFIERS, comma-separated, keeps those rows out of the summary counts.
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any, Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def row(resource: Dict[str, Any], kind: str, excluded: List[str]) -> Dict[str, Any]:
    identifier = resource.get("DBInstanceIdentifier" if kind == "instance" else "DBClusterIdentifier")
    return {
        "identifier": identifier,
        "kind": kind,
        "engine": resource.get("Engine"),
        "engine_version": resource.get("EngineVersion"),
        # null, not false, when AWS sends no value: not every engine returns the field
        # on a cluster, and "disabled" would manufacture a finding.
        "auto_minor_version_upgrade": resource.get("AutoMinorVersionUpgrade"),
        "preferred_maintenance_window": resource.get("PreferredMaintenanceWindow") or None,
        "cluster_identifier": resource.get("DBClusterIdentifier") if kind == "instance" else None,
        "excluded": identifier in excluded,
    }


def summarize(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    scope = [r for r in rows if not r["excluded"]]
    return {
        "total": len(scope),
        "auto_minor_upgrade_enabled": sum(r["auto_minor_version_upgrade"] is True for r in scope),
        "missing_auto_minor_upgrade": [r["identifier"] for r in scope if r["auto_minor_version_upgrade"] is False],
        "auto_minor_upgrade_unknown": [r["identifier"] for r in scope if r["auto_minor_version_upgrade"] is None],
        "missing_maintenance_window": [r["identifier"] for r in scope if r["preferred_maintenance_window"] is None],
        "excluded": [r["identifier"] for r in rows if r["excluded"]],
    }


def collect(run: aws.Run) -> None:
    excluded = [name.strip(" ") for name in os.environ.get("RDS_EXCLUDE_IDENTIFIERS", "").split(",") if name.strip(" ")]
    instances = aws.listed(run.call("rds", "describe_db_instances"), "DBInstances")
    clusters = aws.listed(run.call("rds", "describe_db_clusters"), "DBClusters")
    rows = aws.joined(None if instances is None else [row(r, "instance", excluded) for r in instances],
                      None if clusters is None else [row(r, "cluster", excluded) for r in clusters])
    summary = summarize(rows or [])
    run.evidence = {"metadata": {**run.metadata, **run.failed_calls()},
                    "summary": dict.fromkeys(summary) if instances is None or clusters is None else summary, "results": rows}


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_rds_auto_minor_upgrade", collect, results=[]))
