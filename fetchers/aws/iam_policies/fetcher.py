#!/usr/bin/env python3
"""AWS IAM customer-managed policies.

Each policy with the document of its default version, the groups, users and roles
that attach it, and the users and roles that use it as their permissions boundary.
What could not be read is null. External IDs in the policies are masked.

Output: $EVIDENCE_DIR/aws_iam_policies_<target>.json
Optional env (else the ambient identity; the region defaults to us-east-1): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

FIELDS = ("PolicyName", "PolicyId", "Arn", "CreateDate", "UpdateDate", "Description")
DETAILS = ("PolicyDocument", "AttachedGroups", "AttachedUsers", "AttachedRoles", "BoundaryUsers", "BoundaryRoles")


def default_document(policy: Dict[str, Any]) -> Dict[str, Any]:
    for version in policy.get("PolicyVersionList") or []:
        if version.get("IsDefaultVersion"):
            return version.get("Document") or {}
    return {}


def attaching(entities: List[Dict[str, Any]], name: str, arn: str) -> List[str]:
    return [e[name] for e in entities
            if any(p.get("PolicyArn") == arn for p in e.get("AttachedManagedPolicies") or [])]


def bounded_by(entities: List[Dict[str, Any]], name: str, arn: str) -> List[str]:
    return [e[name] for e in entities if (e.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn") == arn]


def collect(run: aws.Run) -> None:
    answer = run.call("iam", "list_policies", Scope="Local")
    if answer is None:
        run.results = None
        return
    listed = answer.get("Policies") or []
    if not listed:
        return
    # One paginated call describes every policy and names what each user, group and
    # role attaches; the entity lists are that relation inverted. Three calls per
    # policy ran past the runner's timeout in accounts with hundreds of policies.
    details = run.call("iam", "get_account_authorization_details",
                       Filter=["LocalManagedPolicy", "User", "Group", "Role"],
                       label="aws iam get-account-authorization-details (policies) failed")
    if details is None:
        run.results += [{**{field: p.get(field) for field in FIELDS}, **dict.fromkeys(DETAILS)} for p in listed]
        return
    by_arn = {p["Arn"]: p for p in details.get("Policies") or []}
    users, groups, roles = (details.get(key) or [] for key in ("UserDetailList", "GroupDetailList", "RoleDetailList"))
    for arn in (p["Arn"] for p in listed):
        policy = by_arn.get(arn)
        if policy is None:
            continue
        # Attached* name the entities that attach the policy and nothing else. A
        # permissions boundary only caps what an entity may do and grants nothing,
        # so its users and roles are listed apart. Groups cannot have one.
        run.results.append(aws.mask_external_ids({
            **{field: policy.get(field) for field in FIELDS},
            "PolicyDocument": default_document(policy),
            "AttachedGroups": attaching(groups, "GroupName", arn),
            "AttachedUsers": attaching(users, "UserName", arn),
            "AttachedRoles": attaching(roles, "RoleName", arn),
            "BoundaryUsers": bounded_by(users, "UserName", arn),
            "BoundaryRoles": bounded_by(roles, "RoleName", arn),
        }))


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_iam_policies", collect, results=[], regional=False, default_region="us-east-1"))
