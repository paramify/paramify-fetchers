#!/usr/bin/env python3
"""AWS Neptune encryption at rest.

For each Neptune DB cluster in the account and region: the StorageEncrypted flag
and the KMS key.

Output: $EVIDENCE_DIR/aws_neptune_encryption_status_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def collect(run: aws.Run) -> None:
    # The Neptune API also returns RDS and DocumentDB clusters without the filter.
    answer = run.call("neptune", "describe_db_clusters", Filters=[{"Name": "engine", "Values": ["neptune"]}],
                      label="aws neptune describe-db-clusters (list) failed")
    run.results = None if answer is None else [{
        "name": cluster.get("DBClusterIdentifier"),
        "arn": cluster.get("DBClusterArn", "None"),
        "type": "neptune_cluster",
        "encrypted": cluster.get("StorageEncrypted", False),
        "kms_key_id": cluster.get("KmsKeyId", "None"),
        "engine": cluster.get("Engine", "None"),
    } for cluster in answer.get("DBClusters", [])]


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_neptune_encryption_status", collect, results=[]))
