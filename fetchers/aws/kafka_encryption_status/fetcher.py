#!/usr/bin/env python3
"""AWS MSK (Kafka) encryption.

For each Amazon MSK cluster in the account and region: encryption in transit
(the client-broker setting) and at rest (the KMS key), with a coverage percentage.

Output: $EVIDENCE_DIR/aws_kafka_encryption_status_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def cluster_record(cluster: Dict[str, Any]) -> Dict[str, Any]:
    kind = cluster.get("ClusterType", "UNKNOWN")
    record = {
        "name": cluster.get("ClusterName", ""),
        "arn": cluster.get("ClusterArn", ""),
        "cluster_type": kind,
        "state": cluster.get("State", ""),
    }
    if kind == "SERVERLESS":
        # A serverless cluster has no encryption settings: it is always encrypted.
        return {
            **record,
            "kafka_version": "SERVERLESS",
            "encryption_in_transit_client_broker": "TLS",
            "encryption_in_transit_in_cluster": True,
            "encryption_at_rest_kms_key_id": "AWS_MANAGED",
        }
    config = cluster.get("Provisioned", {})
    encryption = config.get("EncryptionInfo", {})
    in_transit = encryption.get("EncryptionInTransit", {})
    return {
        **record,
        "kafka_version": config.get("CurrentBrokerSoftwareInfo", {}).get("KafkaVersion", ""),
        "encryption_in_transit_client_broker": in_transit.get("ClientBroker", "PLAINTEXT"),
        "encryption_in_transit_in_cluster": in_transit.get("InCluster", False),
        "encryption_at_rest_kms_key_id": encryption.get("EncryptionAtRest", {}).get("DataVolumeKMSKeyId", "None"),
    }


def collect(run: aws.Run) -> None:
    # The list returns the same objects describe-cluster-v2 does.
    answer = run.call("kafka", "list_clusters_v2", label=False)
    if answer is None:
        if run.service_unavailable:
            run.results["summary"] = {"total_clusters": 0, "encrypted_clusters": 0, "encryption_percentage": 0,
                                      "status": "not_enabled"}
            # This answer has always been a success, even when the identity call failed.
            run.failures.clear()
            return
        run.fail("aws kafka list-clusters-v2 (list) failed")
    rows = [cluster_record(cluster) for cluster in (answer or {}).get("ClusterInfoList", [])]
    encrypted = sum(row["encryption_in_transit_client_broker"] == "TLS"
                    and row["encryption_at_rest_kms_key_id"] not in ("None", "") for row in rows)
    run.results["clusters"] = rows
    run.results["summary"] = {
        "total_clusters": len(rows),
        "encrypted_clusters": encrypted,
        "encryption_percentage": encrypted * 100 // len(rows) if rows else 0,
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_kafka_encryption_status", collect, results={"clusters": [], "summary": {}}))
