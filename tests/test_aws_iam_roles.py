"""aws_iam_roles keeps each role's inline policies and permissions boundary.

Before 0.3.0 the evidence named only the attached managed policies, so a role
that could read a secret or stop a trail through an inline policy looked the
same as one that could not. The tests run the real fetcher against a fake AWS.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from tests import aws_parity
from tests.aws_fake import on

TRUST = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
READ_SECRET = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": "*"}]}
CHANGE_TRAIL = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Action": ["cloudtrail:StopLogging", "cloudtrail:DeleteTrail"], "Resource": "*"}]}
ATTACHED = [{"PolicyName": "ReadOnlyAccess", "PolicyArn": "arn:aws-us-gov:iam::aws:policy/ReadOnlyAccess"}]
OLD_KEYS = ["RoleName", "Arn", "CreateDate", "Description", "MaxSessionDuration", "TrustPolicy",
            "AttachedPolicies", "InstanceProfiles", "Tags"]
NEW_KEYS = ["InlinePolicies", "HasPermissionsBoundary", "PermissionsBoundary"]
BOUNDARY_ARN = "arn:aws-us-gov:iam::111111111111:policy/example-boundary"


def _role(name: str) -> dict:
    return {"RoleName": name, "Arn": f"arn:aws-us-gov:iam::111111111111:role/{name}",
            "CreateDate": "2026-01-01T00:00:00+00:00", "Description": "example", "MaxSessionDuration": 3600,
            "AssumeRolePolicyDocument": TRUST}


def _detail(name: str, **inline: dict) -> dict:
    return {"RoleName": name, "AttachedManagedPolicies": ATTACHED,
            "RolePolicyList": [{"PolicyName": k, "PolicyDocument": v} for k, v in inline.items()],
            "InstanceProfileList": [{"InstanceProfileName": name, "InstanceProfileId": "AIPAEXAMPLE"}],
            "Tags": [{"Key": "env", "Value": "example"}]}


def _new(role: dict) -> list:
    return [role[k] for k in NEW_KEYS]


def _run(tmp_path: Path, state: dict) -> tuple[int, dict, int, dict | None]:
    operations = {"Roles": "list_roles", "RoleDetailList": "get_account_authorization_details"}
    rules = [on("iam", operations[key], error="AccessDenied") if operations[key] in state.get("denied", [])
             else on("iam", operations[key], *({key: page} for page in state[key])) for key in operations]
    policy = on("iam", "get_account_password_policy",
                {"PasswordPolicy": {"MinimumPasswordLength": 14, "ExpirePasswords": False}})
    run = aws_parity.run_python("iam_roles", aws_parity.case(*rules, policy), tmp_path)
    (evidence,) = run["files"].values()
    return run["exit"], evidence["results"], run["calls"], run["failure"]


def test_inline_policies_and_boundary_are_kept_from_every_page(tmp_path):
    code, results, calls, _ = _run(tmp_path, {
        "Roles": [[_role("example-app"), _role("example-plain")], [_role("example-ops")]],
        "RoleDetailList": [[_detail("example-app", read=READ_SECRET), _detail("example-plain")],
                           [_detail("example-ops", trail=CHANGE_TRAIL, read=READ_SECRET) | {"PermissionsBoundary": {
                               "PermissionsBoundaryType": "PermissionsBoundaryPolicy", "PermissionsBoundaryArn": BOUNDARY_ARN}}]],
    })
    assert code == 0
    roles = {r["RoleName"]: r for r in results[:-1]}
    assert roles["example-app"]["InlinePolicies"] == [{"PolicyName": "read", "PolicyDocument": READ_SECRET}]
    # IAM leaves PermissionsBoundary out for a role that has none.
    assert _new(roles["example-plain"]) == [[], False, None]
    assert _new(roles["example-ops"])[1:] == [True, {"PolicyArn": BOUNDARY_ARN}]
    assert roles["example-ops"]["InlinePolicies"] == [
        {"PolicyName": "trail", "PolicyDocument": CHANGE_TRAIL},
        {"PolicyName": "read", "PolicyDocument": READ_SECRET},
    ]
    # The new keys are appended, so patterns that read the existing order still match.
    assert all(list(r) == OLD_KEYS + NEW_KEYS for r in roles.values())
    assert roles["example-app"]["AttachedPolicies"] == [
        ["ReadOnlyAccess", "arn:aws-us-gov:iam::aws:policy/ReadOnlyAccess"]]
    assert roles["example-app"]["InstanceProfiles"] == [["example-app", "AIPAEXAMPLE"]]
    assert results[-1] == {"Type": "PasswordPolicy", "Policy": {"MinimumPasswordLength": 14, "ExpirePasswords": False}}
    assert calls == 4


def test_denied_details_read_as_null_and_fail_the_run(tmp_path):
    code, results, _, reported = _run(tmp_path, {
        "denied": ["get_account_authorization_details"],
        "Roles": [[_role("example-app")]],
        "RoleDetailList": [[_detail("example-app", read=READ_SECRET)]],
    })
    assert code == 1
    assert reported["code"] == "not_authorized"
    assert "get-account-authorization-details (roles) failed" in reported["error"]
    role, password_policy = results
    assert _new(role) == [None, None, None]
    # The evidence from the other calls is still written, as before.
    assert role["TrustPolicy"] == TRUST
    assert (role["AttachedPolicies"], role["InstanceProfiles"], role["Tags"]) == ([], [], [])
    assert password_policy["Policy"] == {"MinimumPasswordLength": 14, "ExpirePasswords": False}


@pytest.mark.parametrize("error, code", [("NoSuchEntity", 0), ("AccessDenied", 1), ("Throttling", 1)])
def test_a_password_policy_that_was_not_read_fails_the_run(tmp_path, error, code):
    run = aws_parity.run_python("iam_roles", aws_parity.case(
        on("iam", "list_roles", {"Roles": []}), on("iam", "get_account_authorization_details", {"RoleDetailList": []}),
        on("iam", "get_account_password_policy", error=error)), tmp_path)
    (evidence,) = run["files"].values()
    assert (run["exit"], evidence["results"]) == (code, [{"Type": "PasswordPolicy", "Policy": None}])
    assert not code or "aws iam get-account-password-policy failed" in run["failure"]["error"]


def test_role_absent_from_the_details_reads_as_null(tmp_path):
    # A role created between the two calls: its details were never read.
    code, results, _, _ = _run(tmp_path, {
        "Roles": [[_role("example-app"), _role("example-new")]],
        "RoleDetailList": [[_detail("example-app")]],
    })
    assert code == 0
    assert [_new(r) for r in results[:-1]] == [[[], False, None], [None, None, None]]


def test_large_inline_policies_are_kept_whole(tmp_path):
    # About 3 MB of documents.
    document = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": [f"arn:aws:s3:::example-{i:04}/*" for i in range(300)]}]}
    names = [f"example-{i}" for i in range(300)]
    code, results, calls, _ = _run(tmp_path, {
        "Roles": [[_role(n) for n in names]],
        "RoleDetailList": [[_detail(n, big=document) for n in names]],
    })
    assert code == 0
    assert len(results) == 301
    assert all(r["InlinePolicies"][0]["PolicyDocument"] == document for r in results[:-1])
    assert calls == 4


def test_the_same_calls_at_any_role_count(tmp_path):
    # Four calls per role ran past the runner's timeout in accounts with hundreds of roles.
    counts = []
    for size in (3, 200):
        names = [f"role-{i}" for i in range(size)]
        folder = tmp_path / str(size)
        folder.mkdir()
        _, results, calls, _ = _run(folder, {"Roles": [[_role(n) for n in names]],
                                             "RoleDetailList": [[_detail(n) for n in names]]})
        assert len(results) == size + 1
        counts.append(calls)
    assert counts == [4, 4]


def test_external_ids_are_masked_and_still_counted(tmp_path):
    external_id = "00000000-0000-4000-8000-00000000abcd"
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"AWS": "arn:aws-us-gov:iam::222222222222:root"}, "Action": "sts:AssumeRole",
         "Condition": {"StringEquals": {"sts:ExternalId": external_id}}}]}
    code, results, _, _ = _run(tmp_path, {
        "Roles": [[_role("example-vendor") | {"AssumeRolePolicyDocument": trust}, _role("example-app")]],
        "RoleDetailList": [[_detail("example-vendor", assume=trust), _detail("example-app")]],
    })
    assert code == 0
    vendor, app = results[:-1]
    text = json.dumps(vendor)
    assert external_id not in text
    masked = "#" * 32 + "abcd"
    # A validator that counts the external IDs in the evidence still finds each of them.
    assert re.findall(r'"sts:ExternalId":\s*"([^"]+)"', text) == [masked, masked]
    assert vendor["TrustPolicy"]["Statement"][0]["Principal"] == trust["Statement"][0]["Principal"]
    assert app["TrustPolicy"] == TRUST
