#!/usr/bin/env python3
"""AWS Redshift encryption, at rest and in transit.

For each Redshift cluster in the account and region: encryption at rest
(Encrypted, KMS key) and whether its parameter group enforces TLS
(require_ssl), with a coverage percentage for encryption at rest.

Output: $EVIDENCE_DIR/aws_redshift_encryption_status_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def requires_ssl(parameters: List[Dict[str, Any]]) -> bool:
    values = [p.get("ParameterValue") or "" for p in parameters if (p.get("ParameterName") or "").lower() == "require_ssl"]
    return bool(values) and values[0].lower() == "true"


def group_name(cluster: Dict[str, Any]) -> str:
    groups = cluster.get("ClusterParameterGroups") or [{}]
    return groups[0].get("ParameterGroupName") or ""


def collect(run: aws.Run) -> None:
    listed = run.call("redshift", "describe_clusters", label=False)
    if listed is None:
        if run.service_unavailable:
            run.logger.info("Redshift is not in use in this account; recording not-enabled status")
            run.results["summary"] = {"service_enabled": False, "total_clusters": 0, "encrypted_clusters": 0,
                                      "encryption_percentage": 0}
            return
        run.fail("aws redshift describe-clusters (list) failed")
        run.results["clusters"] = None
        run.results["summary"] = dict.fromkeys(
            ("service_enabled", "total_clusters", "encrypted_clusters", "encryption_percentage"))
        return
    clusters = listed.get("Clusters") or []

    # Clusters commonly share a parameter group, so each is read once. A group whose
    # parameters cannot be read gives require_ssl null.
    require_ssl: Dict[str, Optional[bool]] = {}
    for name in sorted({group_name(c) for c in clusters} - {""}):
        answer = run.call("redshift", "describe_cluster_parameters", ParameterGroupName=name,
                          label=f"aws redshift describe-cluster-parameters ({name}) failed")
        require_ssl[name] = None if answer is None else requires_ssl(answer.get("Parameters") or [])

    rows = [{
        "cluster_identifier": c.get("ClusterIdentifier"),
        "encrypted": c.get("Encrypted") or False,
        "kms_key_id": "None" if c.get("KmsKeyId") is None else c["KmsKeyId"],
        "parameter_group_name": group_name(c),
        "require_ssl": require_ssl.get(group_name(c), False),
    } for c in clusters]
    encrypted = sum(r["encrypted"] for r in rows)
    run.results["clusters"] = rows
    run.results["summary"] = {
        "service_enabled": True,
        "total_clusters": len(rows),
        "encrypted_clusters": encrypted,
        "encryption_percentage": encrypted * 100 // len(rows) if rows else 0,
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_redshift_encryption_status", collect, results={"clusters": [], "summary": {}}))
