"""aws_eks_least_privilege records which IAM roles the workloads of each EKS cluster get.

Two ways give a pod an IAM role: IAM roles for service accounts (IRSA), where a role trusts the cluster's OIDC
provider, and EKS Pod Identity, where an association names the role. The tests hold the fetcher to what a validator
needs from that: each IRSA role with the service accounts its trust policy allows (wildcards kept as written), the
role of each pod-identity association, and null, never an empty list, when a call could not be read. The fields the
fetcher wrote before stay as they were.
"""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import quote

import pytest

pytest.importorskip("boto3")

from tests import aws_parity  # noqa: E402
from tests.aws_fake import on  # noqa: E402

ACCOUNT = "111122223333"
ISSUER_HOST = "oidc.eks.us-gov-west-1.amazonaws.com/id/EXAMPLE0000000000000000000000001"
ISSUER = f"https://{ISSUER_HOST}"
PROVIDER_ARN = f"arn:aws-us-gov:iam::{ACCOUNT}:oidc-provider/{ISSUER_HOST}"
OTHER_HOST = "oidc.eks.us-gov-west-1.amazonaws.com/id/EXAMPLE0000000000000000000000002"
LOGGING = {"clusterLogging": [{"types": ["api", "audit"], "enabled": True}]}


def _trust(host=ISSUER_HOST, sub="system:serviceaccount:payments:api", *, aud=True, operator="StringEquals"):
    condition = {}
    if sub is not None:
        condition.setdefault(operator, {})[f"{host}:sub"] = sub
    if aud:
        condition.setdefault("StringEquals", {})[f"{host}:aud"] = "sts.amazonaws.com"
    statement = {
        "Effect": "Allow",
        "Principal": {"Federated": f"arn:aws-us-gov:iam::{ACCOUNT}:oidc-provider/{host}"},
        "Action": "sts:AssumeRoleWithWebIdentity",
    }
    if condition:
        statement["Condition"] = condition
    return {"Version": "2012-10-17", "Statement": [statement]}


def _role(name, trust):
    return {"RoleName": name, "Arn": f"arn:aws-us-gov:iam::{ACCOUNT}:role/{name}",
            "AssumeRolePolicyDocument": trust}


EC2_ROLE = _role("example-node-role", {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]})


def _run(tmp_path: Path, rules: list[dict]) -> SimpleNamespace:
    run = aws_parity.run_python("eks_least_privilege", aws_parity.case(*rules), tmp_path)
    (evidence,) = run["files"].values()
    return SimpleNamespace(code=run["exit"], stderr=run["stderr"], evidence=evidence, summary=evidence["summary"],
                           failure=run["failure"], requests=run["requests"])


def _roles_read(run: SimpleNamespace) -> set[str]:
    """The roles whose policies the run asked for."""
    return {params["RoleName"] for _, _, _, params in run.requests if "RoleName" in params}


def _rules(*, clusters=("example-cluster",), roles=None, role_pages=None, providers=None, associations=None,
           logging=None, errors=()):
    """Fake responses for one healthy account; `errors` rules come first, so they win."""
    roles = [_role("example-irsa-api", _trust()), EC2_ROLE] if roles is None else roles
    providers = [PROVIDER_ARN] if providers is None else providers
    associations = [] if associations is None else associations
    rules = [*errors, on("eks", "list_clusters", {"clusters": list(clusters)})]
    for name in clusters:
        rules += [
            on("eks", "describe_cluster", {"cluster": {"name": name, "logging": logging or LOGGING,
                                                       "identity": {"oidc": {"issuer": ISSUER}}}}, when={"name": name}),
            on("eks", "list_pod_identity_associations", {
                "associations": [{k: v for k, v in a.items() if k not in ("roleArn", "targetRoleArn")} | {"clusterName": name}
                                 for a in associations]}, when={"clusterName": name}),
            on("eks", "list_addons", {"addons": ["vpc-cni"]}, when={"clusterName": name}),
        ]
        for a in associations:
            rules.append(on("eks", "describe_pod_identity_association", {"association": a | {"clusterName": name}},
                            when={"associationId": a["associationId"]}))
    return rules + [
        on("iam", "list_open_id_connect_providers", {"OpenIDConnectProviderList": [{"Arn": arn} for arn in providers]}),
        on("iam", "list_roles", *({"Roles": page} for page in role_pages or [roles])),
        on("iam", "list_attached_role_policies", {"AttachedPolicies": [
            {"PolicyName": "example-read", "PolicyArn": f"arn:aws-us-gov:iam::{ACCOUNT}:policy/example-read"}]}),
        on("iam", "list_role_policies", {"PolicyNames": ["example-inline"]}),
    ]


def _denied(service, operation):
    return on(service, operation, error="AccessDenied")


def test_an_irsa_role_is_recorded_with_its_service_accounts_and_policies(tmp_path):
    run = _run(tmp_path, _rules())
    assert run.code == 0, run.stderr
    (cluster,) = run.evidence["results"]
    assert cluster["oidcIssuer"] == ISSUER
    assert cluster["oidcProviderExists"] is True
    assert cluster["irsaRoles"] == [{
        "roleName": "example-irsa-api",
        "roleArn": f"arn:aws-us-gov:iam::{ACCOUNT}:role/example-irsa-api",
        "serviceAccounts": ["system:serviceaccount:payments:api"],
        "serviceAccountWildcard": False,
        "subCondition": True,
        "audienceCondition": True,
        "attachedPolicyArns": [f"arn:aws-us-gov:iam::{ACCOUNT}:policy/example-read"],
        "inlinePolicyNames": ["example-inline"],
    }]
    assert cluster["podIdentityRoles"] == []
    assert run.summary["irsa_roles"] == 1
    assert run.summary["clusters_without_oidc_provider"] == 0
    # Policies are read only for the matched role, never for the node role.
    assert "example-node-role" not in _roles_read(run)


def test_the_fields_written_before_are_unchanged(tmp_path):
    run = _run(tmp_path, _rules())
    (cluster,) = run.evidence["results"]
    assert list(cluster)[:4] == ["clusterName", "loggingConfig", "podIdentities", "addons"]
    assert cluster["loggingConfig"] == LOGGING
    assert cluster["podIdentities"] == {"associations": []}
    assert cluster["addons"] == {"addons": ["vpc-cni"]}
    assert run.summary["clusters"] == {"total": 1, "logging_enabled": 1, "pod_identities": 0}


def test_a_wildcard_and_a_missing_sub_condition_are_flagged(tmp_path):
    roles = [
        _role("example-wildcard", _trust(sub="system:serviceaccount:payments:*", operator="StringLike")),
        _role("example-any-account", _trust(sub=None, aud=False)),
    ]
    run = _run(tmp_path, _rules(roles=roles))
    assert run.code == 0, run.stderr
    by_name = {r["roleName"]: r for r in run.evidence["results"][0]["irsaRoles"]}
    assert by_name["example-wildcard"]["serviceAccounts"] == ["system:serviceaccount:payments:*"]
    assert by_name["example-wildcard"]["serviceAccountWildcard"] is True
    assert by_name["example-any-account"]["serviceAccounts"] == []
    assert by_name["example-any-account"]["subCondition"] is False
    assert by_name["example-any-account"]["audienceCondition"] is False
    assert run.summary["irsa_roles_with_wildcard_service_account"] == 1
    assert run.summary["irsa_roles_without_sub_condition"] == 1


def test_a_url_encoded_trust_policy_is_decoded(tmp_path):
    encoded = quote(json.dumps(_trust()), safe="")
    run = _run(tmp_path, _rules(roles=[_role("example-encoded", encoded)]))
    assert run.code == 0, run.stderr
    assert [r["roleName"] for r in run.evidence["results"][0]["irsaRoles"]] == ["example-encoded"]


def test_a_role_that_trusts_another_clusters_provider_is_not_matched(tmp_path):
    run = _run(tmp_path, _rules(roles=[_role("example-other", _trust(host=OTHER_HOST))]))
    assert run.evidence["results"][0]["irsaRoles"] == []
    assert run.summary["irsa_roles"] == 0


def test_every_page_of_roles_is_read(tmp_path):
    pages = [[EC2_ROLE], [_role("example-page-two", _trust())], [_role("example-page-three", _trust())]]
    run = _run(tmp_path, _rules(role_pages=pages))
    assert run.code == 0, run.stderr
    names = sorted(r["roleName"] for r in run.evidence["results"][0]["irsaRoles"])
    assert names == ["example-page-three", "example-page-two"]


def test_a_failed_page_leaves_the_roles_unread_not_short(tmp_path):
    run = _run(tmp_path, _rules(errors=[
        on("iam", "list_roles", {"Roles": [_role("example-page-one", _trust())]}, error="AccessDenied", on_page=1)]))
    assert run.code == 1
    assert run.evidence["results"][0]["irsaRoles"] is None
    assert run.summary["irsa_roles"] is None
    assert run.failure["code"] == "not_authorized"


def test_pod_identity_associations_get_their_roles(tmp_path):
    associations = [{"associationId": "a-example0000000001", "namespace": "payments", "serviceAccount": "api",
                     "associationArn": f"arn:aws-us-gov:eks:us-gov-west-1:{ACCOUNT}:podidentityassociation/x",
                     "roleArn": f"arn:aws-us-gov:iam::{ACCOUNT}:role/example-pod-role"}]
    run = _run(tmp_path, _rules(associations=associations))
    assert run.code == 0, run.stderr
    assert run.evidence["results"][0]["podIdentityRoles"] == [{
        "associationId": "a-example0000000001", "namespace": "payments", "serviceAccount": "api",
        "roleArn": f"arn:aws-us-gov:iam::{ACCOUNT}:role/example-pod-role", "targetRoleArn": None,
        "attachedPolicyArns": [f"arn:aws-us-gov:iam::{ACCOUNT}:policy/example-read"],
        "inlinePolicyNames": ["example-inline"]}]
    assert run.summary["pod_identity_roles"] == 1
    assert run.summary["pod_identity_target_roles"] == 0
    # The policies of the pod-identity role are read by its name, once.
    assert "example-pod-role" in _roles_read(run)
    assert run.summary["clusters"]["pod_identities"] == 1


def test_no_oidc_provider_and_no_roles_is_not_a_failure(tmp_path):
    run = _run(tmp_path, _rules(roles=[EC2_ROLE], providers=[]))
    assert run.code == 0, run.stderr
    cluster = run.evidence["results"][0]
    assert cluster["oidcProviderExists"] is False
    assert cluster["irsaRoles"] == []
    assert run.summary["clusters_without_oidc_provider"] == 1


def test_no_clusters_makes_no_iam_call(tmp_path):
    run = _run(tmp_path, _rules(clusters=()))
    assert run.code == 0, run.stderr
    assert run.evidence["results"] == []
    assert all(service != "iam" for service, *_ in run.requests)
    assert run.summary["irsa_roles"] == 0 and run.summary["pod_identity_roles"] == 0


@pytest.mark.parametrize(("operation", "field", "summary_field"), [
    ("list_open_id_connect_providers", "oidcProviderExists", "clusters_without_oidc_provider"),
    ("list_roles", "irsaRoles", "irsa_roles"),
])
def test_a_denied_iam_list_is_null_and_fails_the_run(tmp_path, operation, field, summary_field):
    run = _run(tmp_path, _rules(errors=[_denied("iam", operation)]))
    assert run.code == 1
    cluster = run.evidence["results"][0]
    assert cluster[field] is None
    assert run.summary[summary_field] is None
    assert cluster["loggingConfig"] == LOGGING  # the old evidence is still written
    assert run.failure["code"] == "not_authorized"


@pytest.mark.parametrize(("operation", "field"), [
    ("list_attached_role_policies", "attachedPolicyArns"),
    ("list_role_policies", "inlinePolicyNames"),
])
def test_a_denied_policy_list_is_null_for_that_role(tmp_path, operation, field):
    run = _run(tmp_path, _rules(errors=[_denied("iam", operation)]))
    assert run.code == 1
    (role,) = run.evidence["results"][0]["irsaRoles"]
    assert role[field] is None
    assert role["roleName"] == "example-irsa-api"


def test_a_denied_association_read_leaves_its_role_null(tmp_path):
    associations = [{"associationId": "a-example0000000001", "namespace": "payments", "serviceAccount": "api",
                     "roleArn": f"arn:aws-us-gov:iam::{ACCOUNT}:role/example-pod-role"}]
    run = _run(tmp_path, _rules(associations=associations, errors=[_denied("eks", "describe_pod_identity_association")]))
    assert run.code == 1
    (row,) = run.evidence["results"][0]["podIdentityRoles"]
    assert row == {"associationId": "a-example0000000001", "namespace": "payments", "serviceAccount": "api",
                   "roleArn": None, "targetRoleArn": None, "attachedPolicyArns": None, "inlinePolicyNames": None}
    assert run.summary["pod_identity_roles"] is None
    assert run.summary["pod_identity_target_roles"] is None


def test_an_unread_association_list_is_null_not_empty(tmp_path):
    run = _run(tmp_path, _rules(errors=[_denied("eks", "list_pod_identity_associations")]))
    assert run.code == 1
    assert run.evidence["results"][0]["podIdentityRoles"] is None
    assert run.summary["pod_identity_roles"] is None
    # The old count no longer reads 0 when the associations could not be read.
    assert run.summary["clusters"]["pod_identities"] is None


def test_an_unread_cluster_leaves_its_issuer_and_roles_null(tmp_path):
    run = _run(tmp_path, _rules(errors=[_denied("eks", "describe_cluster")]))
    assert run.code == 1
    cluster = run.evidence["results"][0]
    assert cluster["loggingConfig"] == {}
    assert cluster["oidcIssuer"] is None
    assert cluster["oidcProviderExists"] is None
    assert cluster["irsaRoles"] is None


def test_an_unread_cluster_list_leaves_the_new_counts_null(tmp_path):
    run = _run(tmp_path, _rules(errors=[_denied("eks", "list_clusters")]))
    assert run.code == 1
    assert run.summary["irsa_roles"] is None
    assert run.summary["clusters_without_oidc_provider"] is None


def test_the_summary_matches_the_instructions(tmp_path, assert_summary_documented):
    run = _run(tmp_path, _rules())
    assert_summary_documented("aws/eks_least_privilege", run.summary)


def _statement(host=ISSUER_HOST, condition=None):
    statement = {"Effect": "Allow",
                 "Principal": {"Federated": f"arn:aws-us-gov:iam::{ACCOUNT}:oidc-provider/{host}"},
                 "Action": "sts:AssumeRoleWithWebIdentity"}
    if condition is not None:
        statement["Condition"] = condition
    return statement


def _policy(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


def test_a_negated_sub_condition_is_not_a_restriction(tmp_path):
    """StringNotLike on sub trusts every service account outside the list, so it is no sub condition."""
    roles = [
        _role("example-not-kube-system", _policy(_statement(condition={
            "StringNotLike": {f"{ISSUER_HOST}:sub": "system:serviceaccount:kube-system:*"},
            "StringEquals": {f"{ISSUER_HOST}:aud": "sts.amazonaws.com"}}))),
        _role("example-null-sub", _policy(_statement(condition={"Null": {f"{ISSUER_HOST}:sub": "false"}}))),
    ]
    run = _run(tmp_path, _rules(roles=roles))
    assert run.code == 0, run.stderr
    by_name = {r["roleName"]: r for r in run.evidence["results"][0]["irsaRoles"]}
    for name in ("example-not-kube-system", "example-null-sub"):
        assert by_name[name]["serviceAccounts"] == []
        assert by_name[name]["subCondition"] is False
        assert by_name[name]["serviceAccountWildcard"] is False
    assert by_name["example-not-kube-system"]["audienceCondition"] is True
    assert run.summary["irsa_roles_without_sub_condition"] == 2


@pytest.mark.parametrize(("operator", "wildcard"), [
    ("StringEquals", False),  # * is a literal character under StringEquals
    ("ForAnyValue:StringEquals", False),
    ("StringLikeIfExists", True),
    ("ForAllValues:StringLike", True),
])
def test_positive_operators_with_qualifiers_restrict_and_only_stringlike_has_wildcards(tmp_path, operator, wildcard):
    roles = [_role("example-qualified", _trust(sub="system:serviceaccount:payments:*", operator=operator))]
    run = _run(tmp_path, _rules(roles=roles))
    assert run.code == 0, run.stderr
    (role,) = run.evidence["results"][0]["irsaRoles"]
    assert role["serviceAccounts"] == ["system:serviceaccount:payments:*"]
    assert role["subCondition"] is True
    assert role["serviceAccountWildcard"] is wildcard


def test_a_non_string_condition_value_does_not_stop_the_matching(tmp_path):
    """A boolean under Null once stopped the matching and dropped every role after it, with exit 0."""
    roles = [
        _role("example-bool", _policy(_statement(condition={"Null": {f"{ISSUER_HOST}:sub": False}}))),
        _role("example-irsa-api", _trust()),
    ]
    run = _run(tmp_path, _rules(roles=roles))
    assert run.code == 0, run.stderr
    names = sorted(r["roleName"] for r in run.evidence["results"][0]["irsaRoles"])
    assert names == ["example-bool", "example-irsa-api"]


def test_a_trust_policy_that_does_not_decode_leaves_the_roles_unread(tmp_path):
    roles = [_role("example-irsa-api", _trust()), _role("example-garbled", "%7B%22Version%22%3A")]
    run = _run(tmp_path, _rules(roles=roles))
    assert run.code == 1
    assert run.evidence["results"][0]["irsaRoles"] is None
    assert run.summary["irsa_roles"] is None
    assert run.evidence["results"][0]["loggingConfig"] == LOGGING  # the old evidence is still written


def test_a_cross_account_association_records_its_target_role(tmp_path):
    target = "arn:aws-us-gov:iam::444455556666:role/example-target-admin"
    associations = [{"associationId": "a-example0000000002", "namespace": "payments", "serviceAccount": "api",
                     "roleArn": f"arn:aws-us-gov:iam::{ACCOUNT}:role/example-source-role",
                     "targetRoleArn": target}]
    run = _run(tmp_path, _rules(associations=associations))
    assert run.code == 0, run.stderr
    (row,) = run.evidence["results"][0]["podIdentityRoles"]
    assert row["targetRoleArn"] == target
    assert row["roleArn"].endswith(":role/example-source-role")
    assert run.summary["pod_identity_roles"] == 1
    assert run.summary["pod_identity_target_roles"] == 1
    # The target role is in another account, so its policies are not read from here.
    assert "example-target-admin" not in _roles_read(run)


def test_a_pod_identity_role_in_another_account_has_no_policy_names(tmp_path):
    associations = [{"associationId": "a-example0000000003", "namespace": "payments", "serviceAccount": "api",
                     "roleArn": "arn:aws-us-gov:iam::444455556666:role/example-remote-role"}]
    run = _run(tmp_path, _rules(associations=associations))
    assert run.code == 0, run.stderr
    (row,) = run.evidence["results"][0]["podIdentityRoles"]
    assert row["attachedPolicyArns"] is None and row["inlinePolicyNames"] is None
    assert "example-remote-role" not in _roles_read(run)


def test_logging_counts_a_cluster_whose_enabled_entry_is_not_first(tmp_path):
    logging = {"clusterLogging": [{"types": ["scheduler"], "enabled": False},
                                  {"types": ["api", "audit"], "enabled": True}]}
    run = _run(tmp_path, _rules(logging=logging))
    assert run.code == 0, run.stderr
    assert run.summary["clusters"]["logging_enabled"] == 1
