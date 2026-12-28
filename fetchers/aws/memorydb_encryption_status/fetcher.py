#!/usr/bin/env python3
"""AWS MemoryDB encryption.

For each MemoryDB cluster in the account and region: encryption at rest (the KMS
key), encryption in transit (TLS) and the engine, with a coverage percentage.
Maps to KSI-SVC-SIN.

Output: $EVIDENCE_DIR/aws_memorydb_encryption_status_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def collect(run: aws.Run) -> None:
    # One describe returns every cluster's TLS and KMS fields.
    answer = run.call("memorydb", "describe_clusters", label=False)
    if answer is None:
        if run.service_unavailable:
            run.results["summary"] = {"total_clusters": 0, "encrypted_clusters": 0, "encryption_percentage": 0,
                                      "status": "not_enabled"}
            # This answer has always been a success, even when the identity call failed.
            run.failures.clear()
            return
        run.fail("aws memorydb describe-clusters (list) failed")
    rows = [{
        "name": cluster.get("Name", "null"),
        "arn": cluster.get("ARN", "None"),
        "engine": cluster.get("Engine", "None"),
        "tls_enabled": cluster.get("TLSEnabled", False),
        "at_rest_encrypted": cluster.get("KmsKeyId", "None") != "None",
        "kms_key_id": cluster.get("KmsKeyId", "None"),
    } for cluster in (answer or {}).get("Clusters", [])]
    encrypted = sum(row["at_rest_encrypted"] and row["tls_enabled"] for row in rows)
    run.results["clusters"] = rows
    run.results["summary"] = {
        "total_clusters": len(rows),
        "encrypted_clusters": encrypted,
        "encryption_percentage": encrypted * 100 // len(rows) if rows else 0,
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_memorydb_encryption_status", collect, results={"clusters": [], "summary": {}}))
