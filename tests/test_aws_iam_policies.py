"""aws_iam_policies keeps the use of a policy as a boundary apart from its attachments."""
from __future__ import annotations

from tests import aws_parity
from tests.aws_fake import on


def _entity(key: str, name: str, attached: list[str] | None, boundary: str | None = None) -> dict:
    entity: dict = {key: name}
    if attached is not None:
        entity["AttachedManagedPolicies"] = [{"PolicyArn": arn} for arn in attached]
    if boundary:
        entity["PermissionsBoundary"] = {"PermissionsBoundaryArn": boundary}
    return entity


def test_iam_policies_lists_boundary_use_apart_from_attachments(tmp_path):
    # Before 0.3.0 an entity that only used the policy as its permissions
    # boundary was listed under AttachedUsers / AttachedRoles.
    arn = "arn:aws:iam::111122223333:policy/guardrail"
    other = "arn:aws:iam::111122223333:policy/other"
    policy = {
        "PolicyName": "guardrail", "PolicyId": "ANPA0", "Arn": arn,
        "CreateDate": "2024-01-01T00:00:00Z", "UpdateDate": "2024-01-01T00:00:00Z",
        "PolicyVersionList": [{"IsDefaultVersion": True, "Document": {"Version": "2012-10-17", "Statement": []}}],
    }
    run = aws_parity.run_python("iam_policies", aws_parity.case(
        on("iam", "list_policies", {"Policies": [{"Arn": arn}]}),
        on("iam", "get_account_authorization_details", {
            "Policies": [policy],
            "UserDetailList": [
                _entity("UserName", "attaches", [arn]),
                _entity("UserName", "bounded", [other], arn),
                _entity("UserName", "both", [arn], arn),
                _entity("UserName", "neither", None, other),
            ],
            "GroupDetailList": [_entity("GroupName", "ops", [arn])],
            "RoleDetailList": [_entity("RoleName", "app", [], arn), _entity("RoleName", "admin", [arn])],
        })), tmp_path)
    assert run["exit"] == 0, run["stderr"]
    (payload,) = run["files"].values()
    (result,) = payload["results"]
    assert result["AttachedGroups"] == ["ops"]
    assert result["AttachedUsers"] == ["attaches", "both"]
    assert result["AttachedRoles"] == ["admin"]
    assert result["BoundaryUsers"] == ["bounded", "both"]
    assert result["BoundaryRoles"] == ["app"]
    # The new keys are appended, so patterns that read the existing order still match.
    assert list(result)[-5:] == ["AttachedGroups", "AttachedUsers", "AttachedRoles", "BoundaryUsers", "BoundaryRoles"]


def test_the_external_id_in_a_policy_is_masked(tmp_path):
    arn, external_id = "arn:aws:iam::111122223333:policy/assume", "00000000-0000-4000-8000-00000000abcd"
    document = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "*",
                                                        "Condition": {"StringEquals": {"sts:ExternalId": external_id}}}]}
    run = aws_parity.run_python("iam_policies", aws_parity.case(
        on("iam", "list_policies", {"Policies": [{"Arn": arn}]}),
        on("iam", "get_account_authorization_details", {"Policies": [
            {"PolicyName": "assume", "Arn": arn, "PolicyVersionList": [{"IsDefaultVersion": True, "Document": document}]}],
        })), tmp_path)
    assert run["exit"] == 0, run["stderr"]
    (payload,) = run["files"].values()
    (statement,) = payload["results"][0]["PolicyDocument"]["Statement"]
    assert statement["Condition"] == {"StringEquals": {"sts:ExternalId": "#" * 32 + "abcd"}}
    assert statement["Resource"] == "*"
