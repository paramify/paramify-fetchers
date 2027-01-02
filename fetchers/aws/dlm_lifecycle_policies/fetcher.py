#!/usr/bin/env python3
"""AWS Data Lifecycle Manager (DLM) lifecycle policies.

Each DLM policy in the account and region: its state, type, target tags,
schedules and retention rules, which govern the automated EBS snapshot and AMI
backups.

Output: $EVIDENCE_DIR/aws_dlm_lifecycle_policies_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def first(*values: Any) -> Any:
    """The first value that is set; "" and {} are values."""
    return next((value for value in values if value is not None), None)


def policy_record(summary: Dict[str, Any], answer: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """`summary` is the policy in the list, `answer` its detail. None: it was not read, and what
    only the detail has is null."""
    unread, policy = answer is None, (answer or {}).get("Policy") or {}
    details = policy.get("PolicyDetails") or {}
    return {
        "PolicyId": summary["PolicyId"],
        "State": first(summary.get("State"), policy.get("State")),
        "PolicyType": first(summary.get("PolicyType"), details.get("PolicyType")),
        "Description": policy.get("Description"),
        "Tags": first(summary.get("Tags"), policy.get("Tags"), None if unread else {}),
        "TargetTags": None if unread else details.get("TargetTags") or [],
        "ResourceTypes": None if unread else details.get("ResourceTypes") or [],
        "Schedules": None if unread else details.get("Schedules") or [],
        "PolicyDetails": None if unread else details,
    }


def collect(run: aws.Run) -> None:
    listed = aws.listed(run.call("dlm", "get_lifecycle_policies"), "Policies")
    if listed is None:
        run.results = None
    for summary in listed or []:
        ident = summary.get("PolicyId")
        if not ident:
            continue
        # One call per policy: the list has no schedules or retention rules.
        answer = run.call("dlm", "get_lifecycle_policy", PolicyId=ident,
                          label=f"aws dlm get-lifecycle-policy ({ident}) failed")
        run.results.append(policy_record(summary, answer))


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_dlm_lifecycle_policies", collect, results=[]))
