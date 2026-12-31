#!/usr/bin/env python3
"""AWS IAM users and groups, for access reviews.

Each user with its groups, access keys, MFA devices, login profile, and the
policies and permissions boundary set on the user itself. Each group with its
attached and inline policies.

Output: $EVIDENCE_DIR/aws_iam_users_groups_<target>.json
Optional env (else the ambient identity; the region defaults to us-east-1): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def rows(items: Optional[List[Dict[str, Any]]], *fields: str) -> List[List[Any]]:
    return [[item.get(field) for field in fields] for item in items or []]


def inline(policies: Optional[List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    return [{"PolicyName": p.get("PolicyName"), "PolicyDocument": aws.mask_external_ids(p.get("PolicyDocument"))}
            for p in policies or []]


def user_record(run: aws.Run, user: Dict[str, Any], detail: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """`detail` is None when the user's details were not read. What was not read is null:
    [] and false mean the user has none."""
    name, known = user["UserName"], detail or {}
    boundary = known.get("PermissionsBoundary")
    # These have no bulk source that is current (the credential report can be four
    # hours old), so they stay one call each per user.
    keys = run.call("iam", "list_access_keys", UserName=name, label=f"aws iam list-access-keys ({name}) failed")
    devices = run.call("iam", "list_mfa_devices", UserName=name, label=f"aws iam list-mfa-devices ({name}) failed")
    # NoSuchEntity: the user has no console password.
    login = run.call("iam", "get_login_profile", UserName=name, absent="NoSuchEntity",
                     label=f"aws iam get-login-profile ({name}) failed")
    return {
        "UserName": name,
        "CreateDate": user.get("CreateDate"),
        "PasswordLastUsed": user.get("PasswordLastUsed"),
        "Groups": None if detail is None else known.get("GroupList") or [],
        "AccessKeys": None if keys is None else rows(
            keys.get("AccessKeyMetadata"), "AccessKeyId", "Status", "CreateDate"),
        "MFADevices": None if devices is None else rows(devices.get("MFADevices"), "SerialNumber", "EnableDate"),
        "HasLoginProfile": None if login is None else bool(login),
        "AttachedPolicies": None if detail is None else rows(
            known.get("AttachedManagedPolicies"), "PolicyName", "PolicyArn"),
        "InlinePolicies": None if detail is None else inline(known.get("UserPolicyList")),
        "HasPermissionsBoundary": None if detail is None else boundary is not None,
        "PermissionsBoundary": None if boundary is None else {"PolicyArn": boundary.get("PermissionsBoundaryArn")},
    }


def group_record(group: Dict[str, Any], detail: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    known = detail or {}
    return {
        "GroupName": group["GroupName"],
        "CreateDate": group.get("CreateDate"),
        "Policies": None if detail is None else rows(
            known.get("AttachedManagedPolicies"), "PolicyName", "PolicyArn"),
        "InlinePolicies": None if detail is None else inline(known.get("GroupPolicyList")),
    }


def collect(run: aws.Run) -> None:
    listed_users, listed_groups = run.call("iam", "list_users"), run.call("iam", "list_groups")
    users, groups = (listed_users or {}).get("Users") or [], (listed_groups or {}).get("Groups") or []
    details: Dict[str, Any] = {}
    if users or groups:
        # One paginated call, instead of several per user and per group.
        details = run.call("iam", "get_account_authorization_details", Filter=["User", "Group"],
                           label="aws iam get-account-authorization-details (users, groups) failed") or {}
    user_details = {d["UserName"]: d for d in details.get("UserDetailList") or []}
    group_details = {d["GroupName"]: d for d in details.get("GroupDetailList") or []}
    run.results["users"] = None if listed_users is None else [
        user_record(run, u, user_details.get(u["UserName"])) for u in users]
    run.results["groups"] = None if listed_groups is None else [
        group_record(g, group_details.get(g["GroupName"])) for g in groups]


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_iam_users_groups", collect, results={"users": [], "groups": []},
                             regional=False, default_region="us-east-1"))
