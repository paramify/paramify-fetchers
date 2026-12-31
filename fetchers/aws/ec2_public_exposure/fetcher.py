#!/usr/bin/env python3
"""AWS EC2 public exposure.

Each EC2 instance in the account and region: its public IP and DNS name, its
instance metadata options (HttpTokens "required" means IMDSv2 only) and its
security groups. Maps to KSI-CNA-MAT.

Output: $EVIDENCE_DIR/aws_ec2_public_exposure_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def instance_record(instance: Dict[str, Any]) -> Dict[str, Any]:
    options = instance.get("MetadataOptions") or {}
    groups = instance.get("SecurityGroups")
    return {
        "InstanceId": instance.get("InstanceId"),
        "State": (instance.get("State") or {}).get("Name"),
        "PublicIpAddress": instance.get("PublicIpAddress"),
        "PublicDnsName": instance.get("PublicDnsName"),
        "PrivateIpAddress": instance.get("PrivateIpAddress"),
        "SubnetId": instance.get("SubnetId"),
        "HttpTokens": options.get("HttpTokens"),
        "HttpEndpoint": options.get("HttpEndpoint"),
        # null when AWS left the list out, which is not the same as no groups.
        "SecurityGroups": None if groups is None else [g["GroupId"] for g in groups if "GroupId" in g],
    }


def collect(run: aws.Run) -> None:
    answer = run.call("ec2", "describe_instances", label="aws ec2 describe-instances (list) failed")
    run.results = None if answer is None else [
        instance_record(instance) for reservation in answer.get("Reservations") or []
        for instance in reservation.get("Instances") or []]


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_ec2_public_exposure", collect, results=[]))
