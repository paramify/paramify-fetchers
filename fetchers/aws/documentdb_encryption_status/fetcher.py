#!/usr/bin/env python3
"""AWS DocumentDB encryption at rest and TLS.

For each DocumentDB cluster in the account and region: storage encryption, the KMS
key, and the tls parameter of its cluster parameter group.

Output: $EVIDENCE_DIR/aws_documentdb_encryption_status_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def tls_setting(run: aws.Run, group: str) -> str:
    """The group's tls parameter, "unknown" when it is not set or could not be read.

    A parameter list of several pages gives one line for each page, "None" where the
    page has no tls value, as this evidence always has.
    """
    lines: List[str] = []
    page: Dict[str, str] = {}
    while True:
        answer = run.call("docdb", "describe_db_cluster_parameters", paginate=False,
                          label=f"aws docdb describe-db-cluster-parameters ({group}) failed",
                          DBClusterParameterGroupName=group, **page)
        if answer is None:
            return "unknown"
        values = [p["ParameterValue"] for p in answer.get("Parameters") or []
                  if p.get("ParameterName") == "tls" and "ParameterValue" in p]
        lines.append(values[0] if values else "None")
        if not answer.get("Marker"):
            break
        page = {"Marker": answer["Marker"]}
    text = "\n".join(lines).rstrip("\n")
    return "unknown" if text in ("", "None") else text


def collect(run: aws.Run) -> None:
    listed = run.call("docdb", "describe_db_clusters", Filters=[{"Name": "engine", "Values": ["docdb"]}],
                      label="aws docdb describe-db-clusters (list) failed") or {}
    for cluster in listed.get("DBClusters") or []:
        group = cluster.get("DBClusterParameterGroup", "None")
        run.results.append({
            "id": cluster.get("DBClusterIdentifier", "null"),
            "arn": cluster.get("DBClusterArn", "None"),
            "engine": cluster.get("Engine", "null"),
            "encrypted": cluster.get("StorageEncrypted", False),
            "kms_key_id": cluster.get("KmsKeyId", "None"),
            "parameter_group": group,
            "tls": "unknown" if group == "None" else tls_setting(run, group),
        })


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_documentdb_encryption_status", collect, results=[]))
