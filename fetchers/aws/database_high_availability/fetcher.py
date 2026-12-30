#!/usr/bin/env python3
"""AWS database high availability.

The RDS DB instances and Aurora DB clusters of the account and region, with
their Multi-AZ and availability zone configuration.

Output: $EVIDENCE_DIR/aws_database_high_availability_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def collect(run: aws.Run) -> None:
    instances = run.call("rds", "describe_db_instances") or {}
    run.results += [{"Type": "RDS_Instance", "InstanceInfo": db} for db in instances.get("DBInstances") or []]
    clusters = run.call("rds", "describe_db_clusters") or {}
    run.results += [{"Type": "Aurora_Cluster", "ClusterInfo": cluster} for cluster in clusters.get("DBClusters") or []]


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_database_high_availability", collect, results=[]))
