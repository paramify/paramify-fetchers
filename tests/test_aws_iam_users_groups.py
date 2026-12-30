"""aws_iam_users_groups keeps the policies set on the user itself and group inline policies.

Before 0.3.0 the evidence held only each user's groups and each group's
attached policies, so a user with AdministratorAccess attached directly looked the same
as a user with no privilege. The tests run the real fetcher against a fake AWS.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from tests import aws_parity
from tests.aws_fake import on

DOCUMENT = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": "*"}]}
ADMIN = {"PolicyName": "AdministratorAccess", "PolicyArn": "arn:aws-us-gov:iam::aws:policy/AdministratorAccess"}
BOUNDARY_ARN = "arn:aws-us-gov:iam::111111111111:policy/example-boundary"
OLD_KEYS = ["UserName", "CreateDate", "PasswordLastUsed", "Groups", "AccessKeys", "MFADevices", "HasLoginProfile"]
NEW_KEYS = ["AttachedPolicies", "InlinePolicies", "HasPermissionsBoundary", "PermissionsBoundary"]
GROUPS = {
    "Groups": [[{"GroupName": "example-admins", "CreateDate": "2026-01-01T00:00:00+00:00"}],
               [{"GroupName": "example-readers", "CreateDate": "2026-01-01T00:00:00+00:00"}]],
    "GroupDetailList": [[{"GroupName": "example-admins", "AttachedManagedPolicies": [ADMIN], "GroupPolicyList": []}],
                        [{"GroupName": "example-readers", "AttachedManagedPolicies": [],
                          "GroupPolicyList": [{"PolicyName": "read", "PolicyDocument": DOCUMENT}]}]],
}


def _user(name: str) -> dict:
    return {"UserName": name, "CreateDate": "2026-01-01T00:00:00+00:00"}


def _new(user: dict) -> list:
    return [user[k] for k in NEW_KEYS]


def _run(tmp_path: Path, state: dict) -> tuple[int, dict, int, dict | None]:
    def pages(operation: str, *keys: str) -> dict:
        if operation in state.get("denied", []):
            return on("iam", operation, error="AccessDenied")
        count = max(len(state[key]) for key in keys)
        return on("iam", operation, *({k: state[k][i] for k in keys if i < len(state[k])} for i in range(count)))

    run = aws_parity.run_python("iam_users_groups", aws_parity.case(
        pages("list_users", "Users"), pages("list_groups", "Groups"),
        pages("get_account_authorization_details", "UserDetailList", "GroupDetailList"),
        on("iam", "list_access_keys", {"AccessKeyMetadata": [
            {"AccessKeyId": "AKIAEXAMPLE", "Status": "Active", "CreateDate": "2026-01-01T00:00:00+00:00"}]}),
        on("iam", "list_mfa_devices", {"MFADevices": []}),
        on("iam", "get_login_profile", error="NoSuchEntity")), tmp_path)
    (evidence,) = run["files"].values()
    return run["exit"], evidence["results"], run["calls"], run["failure"]


def test_direct_policies_and_boundary_are_kept_from_every_page(tmp_path):
    code, results, calls, _ = _run(tmp_path, GROUPS | {
        "Users": [[_user("example-direct"), _user("example-grouped")], [_user("example-inline")]],
        "UserDetailList": [
            [{"UserName": "example-direct", "GroupList": [], "AttachedManagedPolicies": [ADMIN]},
             # IAM leaves UserPolicyList and PermissionsBoundary out for a user that has none.
             {"UserName": "example-grouped", "GroupList": ["example-admins"], "AttachedManagedPolicies": []}],
            [{"UserName": "example-inline", "GroupList": [], "AttachedManagedPolicies": [],
              "UserPolicyList": [{"PolicyName": "read", "PolicyDocument": DOCUMENT}],
              "PermissionsBoundary": {"PermissionsBoundaryType": "Policy", "PermissionsBoundaryArn": BOUNDARY_ARN}}],
        ],
    })
    assert code == 0
    users = {u["UserName"]: u for u in results["users"]}
    # The new keys are appended, so patterns that read the existing order still match.
    assert all(list(u) == OLD_KEYS + NEW_KEYS for u in users.values())
    assert _new(users["example-direct"]) == [[["AdministratorAccess", ADMIN["PolicyArn"]]], [], False, None]
    assert _new(users["example-grouped"]) == [[], [], False, None]
    assert _new(users["example-inline"]) == [
        [], [{"PolicyName": "read", "PolicyDocument": DOCUMENT}], True, {"PolicyArn": BOUNDARY_ARN}]
    assert users["example-grouped"]["Groups"] == ["example-admins"]
    admins, readers = results["groups"]
    assert list(admins) == list(readers) == ["GroupName", "CreateDate", "Policies", "InlinePolicies"]
    assert (admins["Policies"], admins["InlinePolicies"]) == ([["AdministratorAccess", ADMIN["PolicyArn"]]], [])
    assert (readers["Policies"], readers["InlinePolicies"]) == (
        [], [{"PolicyName": "read", "PolicyDocument": DOCUMENT}])
    # Four calls for the account and three for each user, as before.
    assert calls == 4 + 3 * 3


def test_denied_details_read_as_null_and_fail_the_run(tmp_path):
    code, results, _, reported = _run(tmp_path, GROUPS | {
        "denied": ["get_account_authorization_details"],
        "Users": [[_user("example-direct")]],
        "UserDetailList": [[]],
    })
    assert code == 1
    assert reported["code"] == "not_authorized"
    assert "get-account-authorization-details (users, groups) failed" in reported["error"]
    (user,) = results["users"]
    assert _new(user) == [None, None, None, None]
    # The evidence from the other calls is still written, as before.
    assert user["AccessKeys"] == [["AKIAEXAMPLE", "Active", "2026-01-01T00:00:00+00:00"]]
    assert user["Groups"] is None
    assert [(g["Policies"], g["InlinePolicies"]) for g in results["groups"]] == [(None, None), (None, None)]


def test_user_or_group_absent_from_the_details_reads_as_null(tmp_path):
    # Created between the two calls: its policies were never read.
    code, results, _, _ = _run(tmp_path, GROUPS | {
        "GroupDetailList": GROUPS["GroupDetailList"][:1],
        "Users": [[_user("example-known"), _user("example-new")]],
        "UserDetailList": [[{"UserName": "example-known", "GroupList": [], "AttachedManagedPolicies": []}]],
    })
    assert code == 0
    assert [_new(u) for u in results["users"]] == [[[], [], False, None], [None, None, None, None]]
    assert [g["InlinePolicies"] for g in results["groups"]] == [[], None]


def test_the_external_id_in_an_inline_policy_is_masked(tmp_path):
    document = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "*",
         "Condition": {"StringEquals": {"sts:ExternalId": "00000000-0000-4000-8000-00000000abcd"}}}]}
    inline = [{"PolicyName": "assume", "PolicyDocument": document}]
    code, results, _, _ = _run(tmp_path, {
        "Users": [[_user("example-user")]],
        "UserDetailList": [[{"UserName": "example-user", "UserPolicyList": inline}]],
        "Groups": [[{"GroupName": "example-group"}]],
        "GroupDetailList": [[{"GroupName": "example-group", "GroupPolicyList": inline}]],
    })
    assert code == 0
    for record in (*results["users"], *results["groups"]):
        (statement,) = record["InlinePolicies"][0]["PolicyDocument"]["Statement"]
        assert statement["Condition"] == {"StringEquals": {"sts:ExternalId": "#" * 32 + "abcd"}}


@pytest.mark.parametrize("denied, refused, read", [("list_groups", "groups", "users"), ("list_users", "users", "groups")])
def test_a_refused_list_is_null_and_the_other_list_still_masks_external_ids(tmp_path, denied, refused, read):
    external_id = "00000000-0000-4000-8000-00000000abcd"
    inline = [{"PolicyName": "assume", "PolicyDocument": {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "*",
         "Condition": {"StringEquals": {"sts:ExternalId": external_id}}}]}}]
    state = {"Users": [[_user("example-user")]], "UserDetailList": [[{"UserName": "example-user", "UserPolicyList": inline}]],
             "Groups": [[{"GroupName": "example-group"}]],
             "GroupDetailList": [[{"GroupName": "example-group", "GroupPolicyList": inline}]]}
    code, results, _, _ = _run(tmp_path, state | {"denied": [denied]})
    assert code == 1
    assert results[refused] is None
    (statement,) = results[read][0]["InlinePolicies"][0]["PolicyDocument"]["Statement"]
    assert statement["Condition"] == {"StringEquals": {"sts:ExternalId": "#" * 32 + "abcd"}}
