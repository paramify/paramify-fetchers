"""aws_eks_least_privilege records which IAM roles the workloads of each EKS cluster get.

Two ways give a pod an IAM role: IAM roles for service accounts (IRSA), where a role trusts the cluster's OIDC
provider, and EKS Pod Identity, where an association names the role. The tests hold the fetcher to what a validator
needs from that: each IRSA role with the service accounts its trust policy allows (wildcards kept as written), the
role of each pod-identity association, and null, never an empty list, when a call could not be read. The fields the
fetcher wrote before stay as they were.
"""
from __future__ import annotations

import json
import shutil
from urllib.parse import quote

import pytest

from tests.aws_cli_fake import IDENTITY_RULE, run_fetcher

pytestmark = pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("jq")), reason="requires bash and jq"
)

FETCHER = "eks_least_privilege"
ACCOUNT = "111122223333"
ISSUER_HOST = "oidc.eks.us-gov-west-1.amazonaws.com/id/EXAMPLE0000000000000000000000001"
ISSUER = f"https://{ISSUER_HOST}"
PROVIDER_ARN = f"arn:aws-us-gov:iam::{ACCOUNT}:oidc-provider/{ISSUER_HOST}"
OTHER_HOST = "oidc.eks.us-gov-west-1.amazonaws.com/id/EXAMPLE0000000000000000000000002"
DENIED = ("An error occurred (AccessDenied) when calling the {op} operation: User is not authorized "
          "to perform: {action}")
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


def _rules(*, clusters=("example-cluster",), roles=None, role_pages=None, providers=None, associations=None,
           errors=()):
    """Fake responses for one healthy account; `errors` rules come first, so they win."""
    roles = [_role("example-irsa-api", _trust()), EC2_ROLE] if roles is None else roles
    providers = [PROVIDER_ARN] if providers is None else providers
    associations = [] if associations is None else associations
    rules = [IDENTITY_RULE, *errors,
             {"match": ["eks list-clusters"], "body": list(clusters)}]
    for name in clusters:
        rules += [
            {"match": ["eks describe-cluster", f"--name {name}"],
             "body": {"cluster": {"name": name, "logging": LOGGING,
                                  "identity": {"oidc": {"issuer": ISSUER}}}}},
            {"match": ["eks list-pod-identity-associations", f"--cluster-name {name}"],
             "body": {"associations": [{k: v for k, v in a.items() if k != "roleArn"} | {"clusterName": name}
                                       for a in associations]}},
            {"match": ["eks list-addons", f"--cluster-name {name}"], "body": {"addons": ["vpc-cni"]}},
        ]
        for a in associations:
            rules.append({"match": ["eks describe-pod-identity-association", f"--association-id {a['associationId']}"],
                          "body": {"association": a | {"clusterName": name}}})
    rules.append({"match": ["iam list-open-id-connect-providers"],
                  "body": {"OpenIDConnectProviderList": [{"Arn": arn} for arn in providers]}})
    if role_pages:
        first, *rest = role_pages
        for i, page in enumerate(rest):
            body = {"Roles": page} | ({"NextToken": f"tok{i + 1}"} if i + 1 < len(rest) else {})
            rules.append({"match": ["iam list-roles", f"--starting-token tok{i}"], "body": body})
        rules.append({"match": ["iam list-roles"], "body": {"Roles": first, "NextToken": "tok0"}})
    else:
        rules.append({"match": ["iam list-roles"], "body": {"Roles": roles}})
    rules += [
        {"match": ["iam list-attached-role-policies"],
         "body": {"AttachedPolicies": [{"PolicyName": "example-read",
                                        "PolicyArn": f"arn:aws-us-gov:iam::{ACCOUNT}:policy/example-read"}]}},
        {"match": ["iam list-role-policies"], "body": {"PolicyNames": ["example-inline"]}},
    ]
    return rules


def _denied(match, op, action):
    return {"match": [match], "error": DENIED.format(op=op, action=action)}


def test_an_irsa_role_is_recorded_with_its_service_accounts_and_policies(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules())
    assert run.proc.returncode == 0, run.proc.stderr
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
    assert not run.called("--role-name example-node-role")


def test_the_fields_written_before_are_unchanged(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules())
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
    run = run_fetcher(FETCHER, tmp_path, _rules(roles=roles))
    assert run.proc.returncode == 0, run.proc.stderr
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
    run = run_fetcher(FETCHER, tmp_path, _rules(roles=[_role("example-encoded", encoded)]))
    assert run.proc.returncode == 0, run.proc.stderr
    assert [r["roleName"] for r in run.evidence["results"][0]["irsaRoles"]] == ["example-encoded"]


def test_a_role_that_trusts_another_clusters_provider_is_not_matched(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules(roles=[_role("example-other", _trust(host=OTHER_HOST))]))
    assert run.evidence["results"][0]["irsaRoles"] == []
    assert run.summary["irsa_roles"] == 0


def test_every_page_of_roles_is_read(tmp_path):
    pages = [[EC2_ROLE], [_role("example-page-two", _trust())], [_role("example-page-three", _trust())]]
    run = run_fetcher(FETCHER, tmp_path, _rules(role_pages=pages))
    assert run.proc.returncode == 0, run.proc.stderr
    names = sorted(r["roleName"] for r in run.evidence["results"][0]["irsaRoles"])
    assert names == ["example-page-three", "example-page-two"]
    assert run.called("--starting-token tok0") and run.called("--starting-token tok1")


def test_a_failed_page_leaves_the_roles_unread_not_short(tmp_path):
    pages = [[_role("example-page-one", _trust())], [_role("example-page-two", _trust())]]
    run = run_fetcher(FETCHER, tmp_path, _rules(
        role_pages=pages, errors=[_denied("--starting-token tok0", "ListRoles", "iam:ListRoles")]))
    assert run.proc.returncode == 1
    assert run.evidence["results"][0]["irsaRoles"] is None
    assert run.summary["irsa_roles"] is None
    assert run.status["code"] == "not_authorized"


def test_pod_identity_associations_get_their_roles(tmp_path):
    associations = [{"associationId": "a-example0000000001", "namespace": "payments", "serviceAccount": "api",
                     "associationArn": f"arn:aws-us-gov:eks:us-gov-west-1:{ACCOUNT}:podidentityassociation/x",
                     "roleArn": f"arn:aws-us-gov:iam::{ACCOUNT}:role/example-pod-role"}]
    run = run_fetcher(FETCHER, tmp_path, _rules(associations=associations))
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.evidence["results"][0]["podIdentityRoles"] == [{
        "associationId": "a-example0000000001", "namespace": "payments", "serviceAccount": "api",
        "roleArn": f"arn:aws-us-gov:iam::{ACCOUNT}:role/example-pod-role"}]
    assert run.summary["pod_identity_roles"] == 1
    assert run.summary["clusters"]["pod_identities"] == 1


def test_no_oidc_provider_and_no_roles_is_not_a_failure(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules(roles=[EC2_ROLE], providers=[]))
    assert run.proc.returncode == 0, run.proc.stderr
    cluster = run.evidence["results"][0]
    assert cluster["oidcProviderExists"] is False
    assert cluster["irsaRoles"] == []
    assert run.summary["clusters_without_oidc_provider"] == 1


def test_no_clusters_makes_no_iam_call(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules(clusters=()))
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.evidence["results"] == []
    assert not run.called("iam ")
    assert run.summary["irsa_roles"] == 0 and run.summary["pod_identity_roles"] == 0


@pytest.mark.parametrize(("match", "op", "action", "field", "summary_field"), [
    ("iam list-open-id-connect-providers", "ListOpenIDConnectProviders", "iam:ListOpenIDConnectProviders",
     "oidcProviderExists", "clusters_without_oidc_provider"),
    ("iam list-roles", "ListRoles", "iam:ListRoles", "irsaRoles", "irsa_roles"),
])
def test_a_denied_iam_list_is_null_and_fails_the_run(tmp_path, match, op, action, field, summary_field):
    run = run_fetcher(FETCHER, tmp_path, _rules(errors=[_denied(match, op, action)]))
    assert run.proc.returncode == 1
    cluster = run.evidence["results"][0]
    assert cluster[field] is None
    assert run.summary[summary_field] is None
    assert cluster["loggingConfig"] == LOGGING  # the old evidence is still written
    assert run.status["code"] == "not_authorized"


@pytest.mark.parametrize(("match", "op", "field"), [
    ("iam list-attached-role-policies", "ListAttachedRolePolicies", "attachedPolicyArns"),
    ("iam list-role-policies", "ListRolePolicies", "inlinePolicyNames"),
])
def test_a_denied_policy_list_is_null_for_that_role(tmp_path, match, op, field):
    run = run_fetcher(FETCHER, tmp_path, _rules(errors=[_denied(match, op, f"iam:{op}")]))
    assert run.proc.returncode == 1
    (role,) = run.evidence["results"][0]["irsaRoles"]
    assert role[field] is None
    assert role["roleName"] == "example-irsa-api"


def test_a_denied_association_read_leaves_its_role_null(tmp_path):
    associations = [{"associationId": "a-example0000000001", "namespace": "payments", "serviceAccount": "api",
                     "roleArn": f"arn:aws-us-gov:iam::{ACCOUNT}:role/example-pod-role"}]
    run = run_fetcher(FETCHER, tmp_path, _rules(associations=associations, errors=[
        _denied("eks describe-pod-identity-association", "DescribePodIdentityAssociation",
                "eks:DescribePodIdentityAssociation")]))
    assert run.proc.returncode == 1
    (row,) = run.evidence["results"][0]["podIdentityRoles"]
    assert row == {"associationId": "a-example0000000001", "namespace": "payments", "serviceAccount": "api",
                   "roleArn": None}
    assert run.summary["pod_identity_roles"] is None


def test_an_unread_association_list_is_null_not_empty(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules(errors=[
        _denied("eks list-pod-identity-associations", "ListPodIdentityAssociations",
                "eks:ListPodIdentityAssociations")]))
    assert run.proc.returncode == 1
    assert run.evidence["results"][0]["podIdentityRoles"] is None
    assert run.summary["pod_identity_roles"] is None


def test_an_unread_cluster_leaves_its_issuer_and_roles_null(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules(errors=[
        _denied("eks describe-cluster", "DescribeCluster", "eks:DescribeCluster")]))
    assert run.proc.returncode == 1
    cluster = run.evidence["results"][0]
    assert cluster["loggingConfig"] == {}
    assert cluster["oidcIssuer"] is None
    assert cluster["oidcProviderExists"] is None
    assert cluster["irsaRoles"] is None


def test_an_unread_cluster_list_leaves_the_new_counts_null(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules(errors=[
        _denied("eks list-clusters", "ListClusters", "eks:ListClusters")]))
    assert run.proc.returncode == 1
    assert run.summary["irsa_roles"] is None
    assert run.summary["clusters_without_oidc_provider"] is None


def test_the_summary_matches_the_instructions(tmp_path, assert_summary_documented):
    run = run_fetcher(FETCHER, tmp_path, _rules())
    assert_summary_documented("aws/eks_least_privilege", run.summary)
