#!/usr/bin/env python3
"""AWS network ACLs.

Each EC2 network ACL in the account and region, with its inbound and outbound
entries.

Output: $EVIDENCE_DIR/aws_network_acls_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def entry_record(entry: Dict[str, Any]) -> Dict[str, Any]:
    ports = entry.get("PortRange") or {}
    return {
        "RuleNumber": entry.get("RuleNumber"),
        "Direction": "OUTBOUND" if entry.get("Egress") else "INBOUND",
        "Protocol": entry.get("Protocol"),
        "RuleAction": entry.get("RuleAction"),
        "FromPort": ports.get("From"),
        "ToPort": ports.get("To"),
        "CidrBlock": entry.get("CidrBlock", entry.get("Ipv6CidrBlock")),
    }


def collect(run: aws.Run) -> None:
    # One describe returns every ACL with its entries.
    answer = run.call("ec2", "describe_network_acls", label="aws ec2 describe-network-acls (list) failed")
    run.results = None if answer is None else [{
        "NetworkAclId": acl.get("NetworkAclId"),
        "VpcId": acl.get("VpcId"),
        "IsDefault": acl.get("IsDefault"),
        "Entries": [entry_record(entry) for entry in acl.get("Entries") or []],
    } for acl in answer.get("NetworkAcls") or []]


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_network_acls", collect, results=[]))
