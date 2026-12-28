"""aws_organizations_scp: a read that failed must never look like "no SCPs".

From a plain member account, describe-organization succeeds (any member may
call it) while list-roots / list-policies are AccessDenied. 0.2.0 still wrote
`"Roots": [], "ServiceControlPolicies": []`, which a reader takes for an
organization with no SCPs. These tests run the real fetcher against a fake
AWS and assert what the evidence SAYS in each case: a full read, a
denied read, an organization with zero SCPs (which must be distinguishable from
the denied one), and the per-account effective-SCP walk.
"""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("boto3")

from tests import aws_parity  # noqa: E402
from tests.aws_fake import on  # noqa: E402

# The parameter that carries the id, for the calls made per policy, account or level.
ID_PARAMETER = {"describe_policy": "PolicyId", "list_targets_for_policy": "PolicyId", "list_parents": "ChildId",
                "list_accounts_for_parent": "ParentId", "list_organizational_units_for_parent": "ParentId",
                "list_policies_for_target": "TargetId"}
MGMT = "111111111111"
IDENTITY = {"UserId": "x", "Account": "222222222222", "Arn": "arn:aws:sts::222222222222:assumed-role/reader/x"}
ORG = {"Organization": {"Id": "o-abc", "Arn": "arn:aws:organizations::111111111111:organization/o-abc", "MasterAccountId": MGMT}}
ROOTS = {"Roots": [{"Id": "r-root", "Name": "Root",
                    "PolicyTypes": [{"Type": "SERVICE_CONTROL_POLICY", "Status": "ENABLED"}]}]}
DENIED = {"error": "AccessDeniedException", "message": "You don't have permissions to access this resource."}


def _policy(pid: str, name: str) -> dict:
    return {"Policy": {"PolicySummary": {"Id": pid, "Arn": f"arn:aws:organizations::{MGMT}:policy/o-abc/service_control_policy/{pid}",
                              "Name": name, "Type": "SERVICE_CONTROL_POLICY", "AwsManaged": pid == "p-FullAWSAccess"},
            "Content": json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})}}


def _full_org() -> dict:
    """An org: root -> ou-a -> ou-b -> 333333333333, and 444444444444 under ou-a."""
    def parent(ident: str, kind: str = "ORGANIZATIONAL_UNIT") -> dict:
        return {"Parents": [{"Id": ident, "Type": kind}]}

    def accounts(*ids: str) -> dict:
        return {"Accounts": [{"Id": ident} for ident in ids]}

    def units(*ids: str) -> dict:
        return {"OrganizationalUnits": [{"Id": ident} for ident in ids]}

    return {
        "describe_organization": ORG,
        "list_roots": ROOTS,
        "list_policies": {"Policies": [{"Id": "p-FullAWSAccess", "Arn": "arn:p1", "Name": "FullAWSAccess", "AwsManaged": True},
                                       {"Id": "p-deny", "Arn": "arn:p2", "Name": "DenyLeaveOrg", "AwsManaged": False}]},
        "describe_policy p-FullAWSAccess": _policy("p-FullAWSAccess", "FullAWSAccess"),
        "describe_policy p-deny": _policy("p-deny", "DenyLeaveOrg"),
        "list_targets_for_policy p-FullAWSAccess": {"Targets": [{"TargetId": "r-root", "Type": "ROOT", "Name": "Root"}]},
        "list_targets_for_policy p-deny": {"Targets": [
            {"TargetId": "ou-a", "Type": "ORGANIZATIONAL_UNIT", "Name": "Workloads"},
            {"TargetId": "333333333333", "Type": "ACCOUNT", "Name": "prod"}]},
        "list_parents 333333333333": parent("ou-b"),
        "list_parents 444444444444": parent("ou-a"),
        "list_parents ou-b": parent("ou-a"),
        "list_parents ou-a": parent("r-root", "ROOT"),
        "list_parents 111111111111": parent("r-root", "ROOT"),
        "list_accounts": accounts("111111111111", "333333333333", "444444444444"),
        # The same tree, top down, for `all`.
        "list_accounts_for_parent r-root": accounts("111111111111"),
        "list_accounts_for_parent ou-a": accounts("444444444444"),
        "list_accounts_for_parent ou-b": accounts("333333333333"),
        "list_organizational_units_for_parent r-root": units("ou-a"),
        "list_organizational_units_for_parent ou-a": units("ou-b"),
        "list_organizational_units_for_parent ou-b": units(),
    }


def _rule(key: str, answer: dict) -> dict:
    """`key` is an operation, plus the id it is asked about when there is one."""
    operation, _, ident = key.partition(" ")
    when = {ID_PARAMETER[operation]: ident} if ident else None
    if "error" in answer:
        return on("organizations", operation, when=when, **answer)
    return on("organizations", operation, answer, when=when)


def _run(tmp_path: Path, responses: dict, **env: str) -> tuple[SimpleNamespace, dict, list[str]]:
    """The run, its one record, and each request as "operation id"."""
    rules = [on("sts", "get_caller_identity", IDENTITY), *(_rule(key, answer) for key, answer in responses.items())]
    run = aws_parity.run_python("organizations_scp", aws_parity.case(*rules, env=env, region="us-east-1"), tmp_path)
    (evidence,) = run["files"].values()
    (record,) = evidence["results"]
    calls = [" ".join([operation, *(params[p] for p in [ID_PARAMETER.get(operation)] if p in params)])
             for _, operation, _, params in run["requests"]]
    # No request is sent twice, so a count of `calls` is a count of what was sent.
    assert run["calls"] == len(calls)
    return SimpleNamespace(code=run["exit"], stderr=run["stderr"]), record, calls


def _status(tmp_path: Path) -> dict:
    return json.loads((tmp_path / "status.json").read_text())


def test_full_read_is_ok_and_keeps_the_existing_keys_first(tmp_path):
    r, rec, _ = _run(tmp_path, _full_org())
    assert r.code == 0, r.stderr
    # Existing keys keep their place; what was learned about the read follows.
    assert list(rec) == ["Organization", "Roots", "ServiceControlPolicies",
                         "OrganizationsInUse", "ScpsEnabled", "PolicyRead"]
    assert rec["PolicyRead"] == {"Status": "ok", "Reason": None}
    assert rec["ScpsEnabled"] is True
    assert rec["OrganizationsInUse"] is True
    assert [p["Name"] for p in rec["ServiceControlPolicies"]] == ["FullAWSAccess", "DenyLeaveOrg"]
    assert rec["ServiceControlPolicies"][0]["Content"]["Statement"][0]["Action"] == "*"
    assert "EffectiveScps" not in rec, "the effective walk is off unless asked for"


def test_member_account_denied_is_null_not_empty(tmp_path):
    """The bug: describe-organization works from any member, the SCP reads don't."""
    r, rec, _ = _run(tmp_path, {
        "describe_organization": ORG,
        "list_roots": DENIED,
        "list_policies": DENIED,
    })
    assert r.code == 1
    assert _status(tmp_path)["code"] == "not_authorized"
    assert rec["Roots"] is None
    assert rec["ServiceControlPolicies"] is None
    assert rec["ScpsEnabled"] is None
    assert rec["PolicyRead"]["Status"] == "denied"
    assert rec["PolicyRead"]["Reason"].startswith("list-roots: An error occurred (AccessDeniedException)")
    assert rec["Organization"] == ORG["Organization"]


def test_zero_scps_is_distinguishable_from_denied(tmp_path):
    r, rec, _ = _run(tmp_path, {
        "describe_organization": ORG,
        "list_roots": {"Roots": [{"Id": "r-root", "PolicyTypes": []}]},
        "list_policies": {"Policies": []},
    })
    assert r.code == 0, r.stderr
    assert rec["ServiceControlPolicies"] == []
    assert rec["PolicyRead"] == {"Status": "ok", "Reason": None}
    assert rec["ScpsEnabled"] is False


def test_one_unreadable_policy_marks_the_read_incomplete(tmp_path):
    responses = _full_org()
    responses["list_targets_for_policy p-deny"] = DENIED
    r, rec, _ = _run(tmp_path, responses)
    assert r.code == 1
    by_name = {p["Name"]: p for p in rec["ServiceControlPolicies"]}
    assert by_name["DenyLeaveOrg"]["Targets"] is None, "an unread target list is null, not []"
    assert by_name["FullAWSAccess"]["Targets"] == [{"TargetId": "r-root", "Type": "ROOT", "Name": "Root"}]
    assert rec["PolicyRead"]["Status"] == "denied"
    assert "list-targets-for-policy (p-deny)" in rec["PolicyRead"]["Reason"]


def test_expired_credentials_are_error_not_denied(tmp_path):
    expired = {"error": "ExpiredTokenException", "message": "The security token included in the request is expired"}
    r, rec, _ = _run(tmp_path, {
        "describe_organization": ORG,
        "list_roots": expired,
        "list_policies": expired,
    })
    assert r.code == 1
    assert rec["PolicyRead"]["Status"] == "error"
    assert rec["ServiceControlPolicies"] is None


def test_standalone_account_is_not_enabled_and_exits_zero(tmp_path):
    r, rec, _ = _run(tmp_path, {
        "describe_organization": {
            "error": "AWSOrganizationsNotInUseException",
            "message": "Your account is not a member of an organization."},
    }, SCP_EFFECTIVE_ACCOUNTS="all")
    assert r.code == 0, r.stderr
    assert rec["OrganizationsInUse"] is False
    assert rec["ServiceControlPolicies"] == []
    assert rec["PolicyRead"]["Status"] == "not_enabled"
    assert rec["EffectiveScpsRead"]["Status"] == "not_enabled"
    assert rec["EffectiveScps"] == []


def test_effective_scps_walk_to_the_root_from_collected_targets(tmp_path):
    r, rec, calls = _run(tmp_path, _full_org(), SCP_EFFECTIVE_ACCOUNTS=" 333333333333, 444444444444,333333333333")
    assert r.code == 0, r.stderr
    assert rec["EffectiveScpsRead"] == {"Status": "ok", "Reason": None}
    prod, other = rec["EffectiveScps"]  # duplicates dropped, order kept
    assert prod["AccountId"] == "333333333333"
    assert prod["IsManagementAccount"] is False
    assert prod["Status"] == "ok"
    assert prod["Path"] == [
        {"Type": "ACCOUNT", "Id": "333333333333"},
        {"Type": "ORGANIZATIONAL_UNIT", "Id": "ou-b"},
        {"Type": "ORGANIZATIONAL_UNIT", "Id": "ou-a"},
        {"Type": "ROOT", "Id": "r-root"},
    ]
    assert prod["Policies"] == [
        {"Id": "p-deny", "Name": "DenyLeaveOrg", "AttachedToType": "ACCOUNT", "AttachedToId": "333333333333"},
        {"Id": "p-deny", "Name": "DenyLeaveOrg", "AttachedToType": "ORGANIZATIONAL_UNIT", "AttachedToId": "ou-a"},
        {"Id": "p-FullAWSAccess", "Name": "FullAWSAccess", "AttachedToType": "ROOT", "AttachedToId": "r-root"},
    ]
    assert [p["AttachedToId"] for p in other["Policies"]] == ["ou-a", "r-root"]
    # The full read already says what is attached where: no per-level calls, no
    # second describe-policy, and the parent of ou-a is asked once, not twice.
    assert not any("list_policies_for_target" in c for c in calls)
    assert sum("describe_policy" in c for c in calls) == 2
    assert calls.count("list_parents ou-a") == 1


def test_effective_all_enumerates_accounts_and_flags_the_management_account(tmp_path):
    r, rec, _ = _run(tmp_path, _full_org(), SCP_EFFECTIVE_ACCOUNTS="All")
    assert r.code == 0, r.stderr
    ids = [a["AccountId"] for a in rec["EffectiveScps"]]
    assert ids == ["111111111111", "333333333333", "444444444444"]
    mgmt = rec["EffectiveScps"][0]
    assert mgmt["IsManagementAccount"] is True  # SCPs do not apply to it


def test_effective_all_walks_the_tree_top_down_not_one_call_per_account(tmp_path):
    r, rec, calls = _run(tmp_path, _full_org(), SCP_EFFECTIVE_ACCOUNTS="all")
    assert r.code == 0, r.stderr
    by_id = {a["AccountId"]: a for a in rec["EffectiveScps"]}
    assert [lvl["Id"] for lvl in by_id["333333333333"]["Path"]] == ["333333333333", "ou-b", "ou-a", "r-root"]
    assert [lvl["Id"] for lvl in by_id["444444444444"]["Path"]] == ["444444444444", "ou-a", "r-root"]
    assert [lvl["Id"] for lvl in by_id["111111111111"]["Path"]] == ["111111111111", "r-root"]
    # Two calls per root or OU (three of them), and no list-parents at all.
    assert not any("list_parents" in c for c in calls)
    assert sum("list_accounts_for_parent" in c for c in calls) == 3
    assert sum("list_organizational_units_for_parent" in c for c in calls) == 3


def test_effective_all_falls_back_to_list_parents_under_a_failed_branch(tmp_path):
    responses = _full_org()
    responses["list_accounts_for_parent ou-a"] = {"error": "ThrottlingException", "message": "Rate exceeded"}
    r, rec, calls = _run(tmp_path, responses, SCP_EFFECTIVE_ACCOUNTS="all")
    assert r.code == 1  # the failed call is still a failed call
    by_id = {a["AccountId"]: a for a in rec["EffectiveScps"]}
    assert all(a["Status"] == "ok" for a in by_id.values())
    assert [lvl["Id"] for lvl in by_id["444444444444"]["Path"]] == ["444444444444", "ou-a", "r-root"]
    # Only the account the walk missed is asked for its parent.
    assert [c for c in calls if "list_parents" in c] == ["list_parents 444444444444"]


def test_effective_uses_collected_targets_even_if_one_describe_policy_failed(tmp_path):
    responses = _full_org()
    responses["describe_policy p-deny"] = {"error": "ServiceException", "message": "try again"}
    r, rec, calls = _run(tmp_path, responses, SCP_EFFECTIVE_ACCOUNTS="444444444444")
    assert r.code == 1
    assert rec["PolicyRead"]["Status"] == "error"
    (acct,) = rec["EffectiveScps"]
    assert [(p["Id"], p["AttachedToId"]) for p in acct["Policies"]] == [("p-deny", "ou-a"), ("p-FullAWSAccess", "r-root")]
    assert not any("list_policies_for_target" in c for c in calls)


def test_effective_falls_back_to_per_level_calls_when_targets_were_not_read(tmp_path):
    responses = _full_org()
    responses["list_targets_for_policy p-deny"] = DENIED
    responses |= {
        "list_policies_for_target 444444444444": {"Policies": []},
        "list_policies_for_target ou-a": {"Policies": [{"Id": "p-deny", "Name": "DenyLeaveOrg"}]},
        "list_policies_for_target r-root": {"Policies": [{"Id": "p-FullAWSAccess", "Name": "FullAWSAccess"}]},
    }
    r, rec, calls = _run(tmp_path, responses, SCP_EFFECTIVE_ACCOUNTS="444444444444")
    assert r.code == 1  # the targets read failed; the walk itself did not
    (acct,) = rec["EffectiveScps"]
    assert acct["Status"] == "ok"
    assert [(p["Id"], p["AttachedToId"]) for p in acct["Policies"]] == [("p-deny", "ou-a"), ("p-FullAWSAccess", "r-root")]
    assert sum("list_policies_for_target" in c for c in calls) == 3


def test_one_unreadable_account_does_not_cost_the_others(tmp_path):
    responses = _full_org()
    responses["list_parents 444444444444"] = DENIED
    r, rec, _ = _run(tmp_path, responses, SCP_EFFECTIVE_ACCOUNTS="333333333333,444444444444,nope")
    assert r.code == 1
    assert _status(tmp_path)["code"] == "not_authorized"
    good, denied, bad = rec["EffectiveScps"]
    assert good["Status"] == "ok" and len(good["Policies"]) == 3
    assert denied == {"AccountId": "444444444444", "IsManagementAccount": False, "Status": "denied",
                      "Reason": denied["Reason"], "Path": None, "Policies": None}
    assert denied["Reason"].startswith("list-parents (444444444444): An error occurred (AccessDeniedException)")
    assert bad["Status"] == "error" and bad["Policies"] is None
    assert rec["EffectiveScpsRead"]["Status"] == "denied"
    assert rec["EffectiveScpsRead"]["Reason"].startswith("444444444444: list-parents")


def test_effective_list_accounts_denied_is_null(tmp_path):
    responses = _full_org()
    responses["list_accounts"] = DENIED
    r, rec, _ = _run(tmp_path, responses, SCP_EFFECTIVE_ACCOUNTS="all")
    assert r.code == 1
    assert rec["EffectiveScps"] is None
    assert rec["EffectiveScpsRead"]["Status"] == "denied"


def test_a_malformed_account_id_is_bad_config(tmp_path):
    r, rec, _ = _run(tmp_path, _full_org(), SCP_EFFECTIVE_ACCOUNTS="12345")
    assert r.code == 1
    assert _status(tmp_path)["code"] == "bad_config"
    assert rec["EffectiveScps"][0]["Status"] == "error"
