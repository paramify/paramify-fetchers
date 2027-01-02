#!/usr/bin/env python3
"""AWS DMS encryption status.

For each DMS replication instance in the account and region: the KMS key and
whether it is publicly accessible. For each DMS endpoint: the SSL mode and KMS key.

Output: $EVIDENCE_DIR/aws_dms_encryption_status_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def instance_record(instance: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": instance.get("ReplicationInstanceIdentifier"),
        "arn": instance.get("ReplicationInstanceArn"),
        "status": instance.get("ReplicationInstanceStatus"),
        "kms_key_id": instance.get("KmsKeyId", "None"),
        "publicly_accessible": instance.get("PubliclyAccessible"),
        "multi_az": instance.get("MultiAZ"),
    }


def endpoint_record(endpoint: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": endpoint.get("EndpointIdentifier"),
        "arn": endpoint.get("EndpointArn"),
        "engine_name": endpoint.get("EngineName"),
        "ssl_mode": endpoint.get("SslMode", "none"),
        "kms_key_id": endpoint.get("KmsKeyId", "None"),
    }


def collect(run: aws.Run) -> None:
    instances = aws.listed(run.call("dms", "describe_replication_instances"), "ReplicationInstances")
    run.results["replication_instances"] = None if instances is None else [instance_record(i) for i in instances]
    endpoints = aws.listed(run.call("dms", "describe_endpoints"), "Endpoints")
    run.results["endpoints"] = None if endpoints is None else [endpoint_record(e) for e in endpoints]


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_dms_encryption_status", collect,
                             results={"replication_instances": [], "endpoints": []}))
