#!/usr/bin/env python3
"""AWS security groups.

Each EC2 security group in the account and region, with its inbound and
outbound rules.

Output: $EVIDENCE_DIR/aws_security_groups_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def joined(items: Optional[List[Dict[str, Any]]], key: str) -> str:
    return ", ".join(item[key] for item in items or [] if key in item)


def group_reference(pair: Dict[str, Any], account: str) -> str:
    """A group of another account is <account-id>/<group-id>, as the console shows it."""
    owner = pair.get("UserId", account)
    return pair["GroupId"] if owner == account else f"{owner}/{pair['GroupId']}"


def rule_records(permissions: Optional[List[Dict[str, Any]]], direction: str, account: str) -> List[Dict[str, Any]]:
    # Validators match on this shape by key order, so keys are only ever appended.
    #
    # A rule with no ports (protocol -1, "All traffic") is kept with null ports:
    # without it, an inbound all-traffic rule from 0.0.0.0/0 would be hidden.
    # IPv6 ranges, referenced groups and prefix lists are listed too: without
    # them, a rule open to ::/0 or to another group looks as if it allows nothing.
    return [{
        "Direction": direction,
        "Protocol": rule.get("IpProtocol", "None"),
        "FromPort": rule.get("FromPort"),
        "ToPort": rule.get("ToPort"),
        "CIDRs": joined(rule.get("IpRanges"), "CidrIp"),
        "IPv6CIDRs": joined(rule.get("Ipv6Ranges"), "CidrIpv6"),
        "SecurityGroupIds": ", ".join(group_reference(pair, account) for pair in rule.get("UserIdGroupPairs") or []
                                      if "GroupId" in pair),
        "PrefixListIds": joined(rule.get("PrefixListIds"), "PrefixListId"),
    } for rule in permissions or []]


def collect(run: aws.Run) -> None:
    # One describe returns every group with its rules.
    answer = run.call("ec2", "describe_security_groups", label="aws ec2 describe-security-groups (list) failed")
    run.results = None if answer is None else [{
        "GroupId": group.get("GroupId"),
        "Rules": rule_records(group.get("IpPermissions"), "INBOUND RULES", run.account_id)
        + rule_records(group.get("IpPermissionsEgress"), "OUTBOUND RULES", run.account_id),
        "GroupName": group.get("GroupName"),
        "VpcId": group.get("VpcId"),
    } for group in answer.get("SecurityGroups") or []]


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_security_groups", collect, results=[]))
