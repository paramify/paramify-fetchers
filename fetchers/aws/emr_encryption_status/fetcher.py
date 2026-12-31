#!/usr/bin/env python3
"""AWS EMR encryption at rest and in transit.

For each active EMR cluster in the account and region: the at-rest and
in-transit encryption settings of the security configuration it names.

Output: $EVIDENCE_DIR/aws_emr_encryption_status_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

ACTIVE = ["STARTING", "BOOTSTRAPPING", "RUNNING", "WAITING", "TERMINATING"]


def encryption_flag(config: Optional[Dict[str, Any]], name: str) -> Any:
    """A flag of a security configuration, whose settings are a JSON string. False when
    they leave it out; None when there is no configuration or it cannot be read."""
    if not config:
        return None
    try:
        value = json.loads(config.get("SecurityConfiguration", "{}"))
    except ValueError:
        return None
    for key in ("EncryptionConfiguration", name):
        if value is None:
            return False
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return False if value is None else value


def collect(run: aws.Run) -> None:
    listed = run.call("emr", "list_clusters", ClusterStates=ACTIVE, label=False)
    if listed is None:
        if run.service_unavailable:
            run.results.append({"service": "emr", "status": "not_enabled"})
        else:
            run.fail("aws emr list-clusters (list) failed")
            run.results = None
        return

    # Each security configuration is described once, however many clusters name it.
    configs: Dict[str, Optional[Dict[str, Any]]] = {}
    for item in listed.get("Clusters", []):
        # The list does not carry the security configuration's name.
        answer = run.call("emr", "describe_cluster", ClusterId=item["Id"],
                          label=f"aws emr describe-cluster ({item['Id']}) failed")
        # The list has the rest, so a cluster that could not be described keeps its row.
        cluster = item if answer is None else answer.get("Cluster", {})
        name = cluster.get("SecurityConfiguration", "")
        if name:
            if name not in configs:
                configs[name] = run.call("emr", "describe_security_configuration", Name=name,
                                         label=f"aws emr describe-security-configuration ({name}) failed")
        config = configs.get(name)
        run.results.append({
            "id": item["Id"],
            "name": cluster.get("Name", "unknown"),
            "arn": cluster.get("ClusterArn", "unknown"),
            "state": cluster.get("Status", {}).get("State", "unknown"),
            "security_configuration": None if answer is None else name,
            "at_rest_encryption": encryption_flag(config, "EnableAtRestEncryption"),
            "in_transit_encryption": encryption_flag(config, "EnableInTransitEncryption"),
        })


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_emr_encryption_status", collect, results=[]))
