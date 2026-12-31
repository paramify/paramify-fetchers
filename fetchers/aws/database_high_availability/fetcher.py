#!/usr/bin/env python3
"""AWS database high availability.

The RDS DB instances and DB clusters of the account and region, with their Multi-AZ
and availability zone configuration. The RDS API lists Amazon DocumentDB and
Neptune too.

Output: $EVIDENCE_DIR/aws_database_high_availability_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def cluster_type(engine: str) -> str:
    if engine.startswith("aurora"):
        return "Aurora_Cluster"
    # What is left is an RDS Multi-AZ DB cluster.
    return {"docdb": "DocumentDB_Cluster", "neptune": "Neptune_Cluster"}.get(engine, "RDS_Cluster")


def collect(run: aws.Run) -> None:
    instances = aws.listed(run.call("rds", "describe_db_instances"), "DBInstances")
    clusters = aws.listed(run.call("rds", "describe_db_clusters"), "DBClusters")
    run.results = aws.joined(
        None if instances is None else [{"Type": "RDS_Instance", "InstanceInfo": db} for db in instances],
        None if clusters is None else [{"Type": cluster_type(cluster.get("Engine") or ""), "ClusterInfo": cluster}
                                       for cluster in clusters])


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_database_high_availability", collect, results=[]))
