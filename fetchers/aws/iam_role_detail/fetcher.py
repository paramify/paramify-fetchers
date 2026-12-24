#!/usr/bin/env python3
"""AWS IAM role detail: one named role in depth.

Creation date, last activity, ARN, maximum session duration, trust policy,
attached and inline permission statements, permissions boundary and tags.

Required env (from the manifest target): IAM_ROLE, a role name or a role ARN

Output: $EVIDENCE_DIR/aws_iam_role_detail_<target>_<role>.json
Optional env (else the ambient identity; the region defaults to us-east-1): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402
from aws_common import report_failure  # noqa: E402


def role_name(asked: str) -> str:
    """The bare name, which is what the IAM API takes. A role ARN carries the path and
    the name after its first "/"."""
    return asked.rsplit("/", 1)[-1]


def record_failure(run: aws.Run, operation: str, message: str, kind: str = "AwsCliError") -> None:
    run.fail(f"{operation} failed", operation=operation, kind=kind, message=message)


def managed_policy(run: aws.Run, arn: str) -> Dict[str, Any]:
    """The policy with the statements of its default version. Resolved says whether
    the document behind it was actually read."""
    answer = run.call("iam", "get_policy", PolicyArn=arn, label=False)
    if answer is None:
        record_failure(run, f"aws iam get-policy ({arn})", f"could not read the policy attached as {arn}")
        return {"PolicyArn": arn, "PolicyDocument": None, "Resolved": False}
    policy = answer.get("Policy") or {}
    version, document = policy.get("DefaultVersionId"), None
    if version:
        read = run.call("iam", "get_policy_version", PolicyArn=arn, VersionId=version, label=False)
        if read is None:
            record_failure(run, f"aws iam get-policy-version ({arn})", f"could not read version {version} of {arn}")
        else:
            document = (read.get("PolicyVersion") or {}).get("Document") or None
    return {
        "PolicyName": policy.get("PolicyName"),
        "PolicyArn": policy.get("Arn"),
        "PolicyId": policy.get("PolicyId"),
        "DefaultVersionId": version,
        "AttachmentCount": policy.get("AttachmentCount"),
        "AwsManaged": re.match(r"arn:[^:]*:iam::aws:policy/", policy.get("Arn") or "") is not None,
        "CreateDate": policy.get("CreateDate"),
        "UpdateDate": policy.get("UpdateDate"),
        "Description": policy.get("Description"),
        "PolicyDocument": document,
        "Resolved": document is not None,
    }


def inline_policy(run: aws.Run, role: str, name: str) -> Dict[str, Any]:
    answer = run.call("iam", "get_role_policy", RoleName=role, PolicyName=name, label=False)
    if answer is None:
        record_failure(run, f"aws iam get-role-policy ({name})", f"could not read the inline policy {name} on {role}")
    document = (answer or {}).get("PolicyDocument") or None
    return {"PolicyName": name, "PolicyDocument": document, "Resolved": document is not None}


# [] means the role carries none; null means the call did not answer. Collapsing the
# two would read as least privilege achieved by a read that simply failed.
def attached_policies(run: aws.Run, role: str) -> Optional[List[Dict[str, Any]]]:
    listed = run.call("iam", "list_attached_role_policies", RoleName=role, label=False)
    if listed is None:
        record_failure(run, f"aws iam list-attached-role-policies ({role})",
                       f"could not list the managed policies attached to {role}")
        return None
    return [managed_policy(run, p["PolicyArn"]) for p in listed.get("AttachedPolicies") or [] if p.get("PolicyArn")]


def inline_policies(run: aws.Run, role: str) -> Optional[List[Dict[str, Any]]]:
    listed = run.call("iam", "list_role_policies", RoleName=role, label=False)
    if listed is None:
        record_failure(run, f"aws iam list-role-policies ({role})", f"could not list the inline policies on {role}")
        return None
    return [inline_policy(run, role, name) for name in listed.get("PolicyNames") or [] if name]


def last_activity(run: aws.Run, role: Dict[str, Any]) -> Dict[str, Any]:
    last = role.get("RoleLastUsed") or {}
    used = aws.epoch(last.get("LastUsedDate"))
    return {
        "LastUsedDate": last.get("LastUsedDate"),
        "Region": last.get("Region"),
        # Computed here because a validator regex cannot: it has no "now". Clock skew
        # between this machine and IAM must not give a negative age.
        "DaysSinceLastUsed": None if used is None else max(0, (int(run.now.timestamp()) - used) // 86400),
    }


def read_role(run: aws.Run, name: str) -> Dict[str, Any]:
    answer = run.call("iam", "get_role", RoleName=name, label=False)
    if answer is not None:
        return answer.get("Role") or {}
    operation = f"aws iam get-role ({name})"
    # A named role that is absent is a manifest pointing at the wrong role, not a
    # flaky API: the operator fixes the target, not the run.
    if "NoSuchEntity" in run.error:
        record_failure(run, operation, f"no IAM role named {name} in account {run.account_id}", kind="NoSuchEntity")
        raise aws.Stop(f"IAM role {name} does not exist in account {run.account_id}", keep_evidence=True)
    record_failure(run, operation, f"could not read the role {name}")
    raise aws.Stop(f"aws iam get-role failed for {name}", code="", keep_evidence=True)


def role_record(run: aws.Run, name: str) -> Dict[str, Any]:
    role = read_role(run, name)
    attached, inline = attached_policies(run, name), inline_policies(run, name)
    # A boundary caps every permission above it, so the statements it allows are part
    # of what the role can actually do.
    boundary = (role.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn")
    return {
        "RoleName": role.get("RoleName"),
        "RoleId": role.get("RoleId"),
        "Arn": role.get("Arn"),
        "Path": role.get("Path"),
        "Description": role.get("Description"),
        "CreateDate": role.get("CreateDate"),
        "LastActivity": last_activity(run, role),
        "MaxSessionDuration": role.get("MaxSessionDuration"),
        "TrustPolicy": role.get("AssumeRolePolicyDocument"),
        "PermissionsBoundary": managed_policy(run, boundary) if boundary else None,
        "AttachedPolicies": attached,
        "InlinePolicies": inline,
        "Tags": role.get("Tags") or [],
    }


def collect(run: aws.Run) -> None:
    asked = os.environ["IAM_ROLE"]
    name = role_name(asked)
    # Two roles in one account must not overwrite each other's file.
    run.target_id += "_" + re.sub(r"[^A-Za-z0-9._-]", "_", name)
    # A failed identity call fails the run but is not one of the role's own failures.
    run.api_failures.clear()
    try:
        run.results.append(role_record(run, name))
    finally:
        run.evidence = {"metadata": {**run.metadata, "role_requested": asked, "role_name": name, **run.failed_calls()},
                        "results": run.results}


def main() -> int:
    # Checked before run_fetcher: without a role there is nothing to ask AWS.
    env_file = aws.dotenv_path()
    if env_file:
        aws.load_dotenv(env_file)
    asked = os.environ.get("IAM_ROLE", "")
    if not asked:
        report_failure("IAM_ROLE is not set; name the role in the manifest target (role name or role ARN)", "bad_config")
        return 1
    if not role_name(asked):
        report_failure(f"IAM_ROLE={asked} names no role; give a role name or a role ARN ending in one", "bad_config")
        return 1
    return aws.run_fetcher("aws_iam_role_detail", collect, results=[], regional=False, default_region="us-east-1")


if __name__ == "__main__":
    sys.exit(main())
