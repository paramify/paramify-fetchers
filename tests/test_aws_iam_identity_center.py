"""aws_iam_identity_center reads an Identity Center instance without failing.

Before 0.2.0 the fetcher ran `sso-admin list-identity-providers` for each
instance. AWS has no such operation, so on every account with Identity Center
the call failed and the run was a partial failure. boto3 refuses an operation it
does not know, and the fake below answers each read of one resource only for that
resource's exact ARN: the fetcher used to pass the permission set ARN with its
JSON quotes, so AWS rejected every `describe-permission-set`.
"""
from __future__ import annotations

import pytest

from tests import aws_parity
from tests.aws_fake import on

INSTANCE = "arn:aws:sso:::instance/ssoins-1111111111111111"
PERMISSION_SET = "arn:aws:sso:::permissionSet/ssoins-1111111111111111/ps-2222222222222222"
SAML_PROVIDER = "arn:aws:iam::111122223333:saml-provider/Okta"
OIDC_PROVIDER = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"

SAML_DETAILS = {"SAMLMetadataDocument": "<EntityDescriptor/>", "ValidUntil": "2027-01-01T00:00:00+00:00"}
OIDC_DETAILS = {"Url": "token.actions.githubusercontent.com", "ClientIDList": ["sts.amazonaws.com"]}
# The ARN each read must be given, exactly: any other finds no rule and fails.
RULES = [
    on("iam", "list_saml_providers", {"SAMLProviderList": [{"Arn": SAML_PROVIDER}]}),
    on("iam", "get_saml_provider", SAML_DETAILS, when={"SAMLProviderArn": SAML_PROVIDER}),
    on("iam", "list_open_id_connect_providers", {"OpenIDConnectProviderList": [{"Arn": OIDC_PROVIDER}]}),
    on("iam", "get_open_id_connect_provider", OIDC_DETAILS,
       when={"OpenIDConnectProviderArn": OIDC_PROVIDER}),
    on("sso-admin", "list_instances", {"Instances": [{
        "InstanceArn": INSTANCE,
        "IdentityStoreId": "d-1111111111", "OwnerAccountId": "111122223333", "Status": "ACTIVE",
    }]}),
    on("sso-admin", "list_permission_sets", {"PermissionSets": [PERMISSION_SET]}, when={"InstanceArn": INSTANCE}),
    on("sso-admin", "describe_permission_set", {"PermissionSet": {
        "Name": "ReadOnly", "PermissionSetArn": PERMISSION_SET, "SessionDuration": "PT1H",
    }}, when={"InstanceArn": INSTANCE, "PermissionSetArn": PERMISSION_SET}),
]


def _run(tmp_path, rules):
    return aws_parity.run_python("iam_identity_center", aws_parity.case(*rules, region="us-east-1"), tmp_path)


def test_providers_instance_and_permission_sets_are_read_without_failure(tmp_path):
    run = _run(tmp_path, RULES)
    assert run["exit"] == 0, run["stderr"]

    (evidence,) = run["files"].values()
    results = evidence["results"]
    assert results["iam_providers"] == {
        "saml": [{"Arn": SAML_PROVIDER, "Details": SAML_DETAILS}],
        "oidc": [{"Arn": OIDC_PROVIDER, "Details": OIDC_DETAILS}],
    }
    identity_center = results["identity_center"]
    assert [i["Status"] for i in identity_center["instances"]] == ["ACTIVE"]
    assert [p["Name"] for p in identity_center["permission_sets"]] == ["ReadOnly"]
    assert set(identity_center) == {"instances", "permission_sets"}
    # Every operation the fetcher calls exists, and the test reaches every one of them.
    assert run["unexpected"] == []
    assert {(service, operation) for service, operation, *_ in run["requests"]} == {
        ("sts", "get_caller_identity"), *((rule["service"], rule["operation"]) for rule in RULES)}


def _with_owner(owner):
    """RULES with an instance that `owner` owns; the run is in account 111122223333."""
    instance = {"InstanceArn": INSTANCE, "Status": "ACTIVE", **({"OwnerAccountId": owner} if owner else {})}
    return [on("sso-admin", "list_instances", {"Instances": [instance]}), *RULES]


def _center(run):
    (evidence,) = run["files"].values()
    return evidence["results"]["identity_center"]


@pytest.mark.parametrize("operation, reason, permission_sets", [
    ("list_permission_sets", f"aws sso-admin list-permission-sets ({INSTANCE}) failed", None),
    ("describe_permission_set", f"aws sso-admin describe-permission-set ({PERMISSION_SET}) failed",
     [{"PermissionSetArn": PERMISSION_SET, "Name": None}])])
def test_unread_permission_sets_fail_the_run_and_keep_the_instance(tmp_path, operation, reason, permission_sets):
    run = _run(tmp_path, [on("sso-admin", operation, error="AccessDenied"), *RULES])
    assert run["exit"] == 1
    assert run["failure"] == {"code": "not_authorized", "error": f"1 AWS API failure(s); first: {reason}"}
    center = _center(run)
    assert (len(center["instances"]), center["permission_sets"]) == (1, permission_sets)


def test_a_member_account_refused_the_organizations_sets_says_that_it_could_not_read_them(tmp_path):
    run = _run(tmp_path, [on("sso-admin", "list_permission_sets", error="AccessDeniedException"), *_with_owner("999988887777")])
    assert run["exit"] == 0, run["stderr"]
    center = _center(run)
    assert center["permission_sets"] is None
    (instance,) = center["instances"]
    assert (instance["InstanceArn"], instance["OwnerAccountId"]) == (INSTANCE, "999988887777")
    assert "Not readable from account 111122223333" in instance["PermissionSetsError"]
    assert "AccessDeniedException" in instance["PermissionSetsError"]


def test_a_delegated_administrator_reads_the_organizations_sets(tmp_path):
    run = _run(tmp_path, _with_owner("999988887777"))
    assert run["exit"] == 0, run["stderr"]
    center = _center(run)
    assert [p["Name"] for p in center["permission_sets"]] == ["ReadOnly"]
    assert center["instances"][0]["PermissionSetsError"] is None


@pytest.mark.parametrize("owner, error, code", [
    ("999988887777", "ThrottlingException", "rate_limited"),  # not a refusal
    (None, "AccessDeniedException", "not_authorized"),  # AWS did not name the owner
])
def test_any_other_unread_permission_sets_fail_the_run(tmp_path, owner, error, code):
    run = _run(tmp_path, [on("sso-admin", "list_permission_sets", error=error), *_with_owner(owner)])
    assert (run["exit"], run["failure"]["code"]) == (1, code)
    assert _center(run)["permission_sets"] is None


@pytest.mark.parametrize("answer", [
    {"error": "ValidationException", "message": "This operation is not supported for account instances of IAM Identity Center."},
    {"error": "AccessDeniedException"}])
def test_an_accepted_answer_does_not_name_the_cause_of_another_failure(tmp_path, answer):
    run = _run(tmp_path, [
        on("iam", "get_saml_provider", error="ServiceFailure"),
        on("sso-admin", "list_permission_sets", **answer), *_with_owner("999988887777")])
    assert (run["exit"], run["failure"]["code"]) == (1, "partial_failure")
