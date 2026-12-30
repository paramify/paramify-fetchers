#!/usr/bin/env python3
"""AWS IAM roles.

Each role with its trust policy, attached managed policies, inline policies,
permissions boundary, instance profiles and tags, then the account password
policy. External IDs in the policies are masked.

Output: $EVIDENCE_DIR/aws_iam_roles_<target>.json
Optional env: EXCLUDE_AWS_MANAGED_ROLES=true skips arn:aws:iam::aws:role/* roles.
Optional env (else the ambient identity; the region defaults to us-east-1): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any, Dict, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def role_record(role: Dict[str, Any], detail: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """`detail` is None when the role's details were not read. Its inline policies and
    boundary are then null: [] and false mean the role has none."""
    known = detail or {}
    boundary = known.get("PermissionsBoundary")
    return {
        "RoleName": role["RoleName"],
        "Arn": role["Arn"],
        "CreateDate": role.get("CreateDate"),
        "Description": role.get("Description"),
        "MaxSessionDuration": role.get("MaxSessionDuration"),
        "TrustPolicy": role.get("AssumeRolePolicyDocument"),
        "AttachedPolicies": [[p.get("PolicyName"), p.get("PolicyArn")]
                             for p in known.get("AttachedManagedPolicies") or []],
        "InstanceProfiles": [[p.get("InstanceProfileName"), p.get("InstanceProfileId")]
                             for p in known.get("InstanceProfileList") or []],
        "Tags": known.get("Tags") or [],
        "InlinePolicies": None if detail is None else [
            {"PolicyName": p.get("PolicyName"), "PolicyDocument": p.get("PolicyDocument")}
            for p in known.get("RolePolicyList") or []],
        "HasPermissionsBoundary": None if detail is None else boundary is not None,
        "PermissionsBoundary": None if boundary is None else {"PolicyArn": boundary.get("PermissionsBoundaryArn")},
    }


def collect(run: aws.Run) -> None:
    skip_managed = os.environ.get("EXCLUDE_AWS_MANAGED_ROLES") == "true"
    # Two paginated calls cover every role; four calls per role ran past the
    # runner's timeout in accounts with hundreds of roles.
    listed = run.call("iam", "list_roles")
    if listed is not None:
        details = run.call("iam", "get_account_authorization_details", Filter=["Role"],
                           label="aws iam get-account-authorization-details (roles) failed") or {}
        by_name = {d["RoleName"]: d for d in details.get("RoleDetailList") or []}
        run.results += [aws.mask_external_ids(role_record(role, by_name.get(role["RoleName"])))
                        for role in listed.get("Roles") or []
                        if not (skip_managed and role["Arn"].startswith("arn:aws:iam::aws:role/"))]
    # NoSuchEntity: the account has no password policy. Policy is null then, and also when it was not read.
    policy = run.call("iam", "get_account_password_policy", absent="NoSuchEntity") or {}
    run.results.append({"Type": "PasswordPolicy", "Policy": policy.get("PasswordPolicy")})


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_iam_roles", collect, results=[], regional=False, default_region="us-east-1"))
