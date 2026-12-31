#!/usr/bin/env python3
"""AWS RDS encryption at rest.

For each RDS instance and DB cluster in the account and region: the StorageEncrypted
flag, the KMS key and the engine, with a coverage percentage. The RDS API lists Amazon
DocumentDB and Neptune too.

Output: $EVIDENCE_DIR/aws_rds_encryption_status_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def cluster_type(engine: str) -> str:
    if engine.startswith("aurora"):
        return "rds_aurora"
    # What is left is an RDS Multi-AZ DB cluster.
    return {"docdb": "documentdb_cluster", "neptune": "neptune_cluster"}.get(engine, "rds_cluster")


def row(database: Dict[str, Any], name_key: str, kind: str) -> Dict[str, Any]:
    kms_key_id, engine = database.get("KmsKeyId"), database.get("Engine")
    return {
        "name": database.get(name_key),
        "type": kind,
        "encrypted": database.get("StorageEncrypted"),
        "kms_key_id": "None" if kms_key_id is None else kms_key_id,
        # A missing engine is the text "null", as this evidence always has.
        "engine": "null" if engine is None else engine,
    }


def collect(run: aws.Run) -> None:
    # One describe per resource type returns every encryption field.
    listed = run.call("rds", "describe_db_instances", label="aws rds describe-db-instances (list) failed") or {}
    instances = [row(i, "DBInstanceIdentifier", "rds_instance") for i in listed.get("DBInstances") or []]
    listed = run.call("rds", "describe_db_clusters", label="aws rds describe-db-clusters (list) failed") or {}
    clusters = [row(c, "DBClusterIdentifier", cluster_type(c.get("Engine") or "")) for c in listed.get("DBClusters") or []]
    total = len(instances) + len(clusters)
    encrypted = sum(database["encrypted"] is True for database in instances + clusters)
    run.results = {
        "storage_inventory": {"instances": instances, "clusters": clusters},
        "summary": {
            "total_storage": total,
            "encrypted_storage": encrypted,
            "encryption_percentage": encrypted * 100 // total if total else 0,
        },
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_rds_encryption_status", collect, results={}))
