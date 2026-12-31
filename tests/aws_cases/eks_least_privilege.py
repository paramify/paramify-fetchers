import json
from urllib.parse import quote

from tests.aws_fake import IDENTITY
from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty"

ACCOUNT = IDENTITY["Account"]
CLUSTERS, CLUSTER, PODS, POD, ADDONS = (("eks", op) for op in (
    "list_clusters", "describe_cluster", "list_pod_identity_associations", "describe_pod_identity_association", "list_addons"))
PROVIDERS, ROLES, ATTACHED, INLINE = (("iam", op) for op in (
    "list_open_id_connect_providers", "list_roles", "list_attached_role_policies", "list_role_policies"))
HOST, HOST_2 = "oidc.eks.us-gov-west-1.amazonaws.com/id/ONE", "oidc.eks.us-gov-west-1.amazonaws.com/id/TWO"
LOGGING = {"clusterLogging": [{"types": ["scheduler"], "enabled": False}, {"types": ["api", "audit"], "enabled": True}]}


def provider(host: str) -> str:
    return f"arn:aws-us-gov:iam::{ACCOUNT}:oidc-provider/{host}"


def cluster(name: str, host: str = "", logging: dict | None = LOGGING, **extra) -> dict:
    body = {"name": name, **extra}
    if logging is not None:
        body["logging"] = logging
    if host:
        body["identity"] = {"oidc": {"issuer": f"https://{host}"}}
    return on(*CLUSTER, {"cluster": body}, when={"name": name})


def pods(name: str, *pages: list) -> dict:
    return on(*PODS, *({"associations": page} for page in pages or [[]]), when={"clusterName": name})


def association(ident: str, **extra) -> dict:
    return {"clusterName": "x", "namespace": "payments", "serviceAccount": ident, "associationId": ident,
            "associationArn": f"arn:{ident}", **extra}


def pod(ident: str, **extra) -> dict:
    return on(*POD, {"association": association(ident, **extra)}, when={"associationId": ident})


def addons(name: str, *pages: list) -> dict:
    return on(*ADDONS, *({"addons": page} for page in pages or [[]]), when={"clusterName": name})


def statement(condition: dict | None = None, principal: object = None, effect: str = "Allow") -> dict:
    out = {"Effect": effect, "Principal": {"Federated": provider(HOST)} if principal is None else principal,
           "Action": "sts:AssumeRoleWithWebIdentity"}
    return out if condition is None else {**out, "Condition": condition}


def role(name: str, *statements: dict, trust: object = None) -> dict:
    document = {"Version": "2012-10-17", "Statement": list(statements)} if trust is None else trust
    return {"Path": "/", "RoleName": name, "RoleId": name, "Arn": f"arn:aws-us-gov:iam::{ACCOUNT}:role/path/{name}",
            "CreateDate": "2026-01-01T00:00:00+00:00", "AssumeRolePolicyDocument": document}


SUB, AUD = f"{HOST}:sub", f"{HOST}:aud"
ACCOUNTS = "system:serviceaccount:payments"
AUDIENCE = {"StringEquals": {AUD: "sts.amazonaws.com"}}
ONE_SUB = statement({"StringEquals": {SUB: f"{ACCOUNTS}:api", AUD: "sts.amazonaws.com"}})
NODE = role("node", {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"})
TRUSTS = [
    role("one-sub", ONE_SUB),
    role("many-subs", statement({"StringLike": {SUB.upper(): [f"{ACCOUNTS}:z*", f"{ACCOUNTS}:a", f"{ACCOUNTS}:a"]},
                                 "StringEqualsIgnoreCase": {SUB: f"{ACCOUNTS}:b?"}})),
    role("equals-star", statement({"ForAnyValue:StringEquals": {SUB: f"{ACCOUNTS}:*"}})),
    role("like-plain", statement({"StringLikeIfExists": {SUB: f"{ACCOUNTS}:api"}, **AUDIENCE})),
    role("all-values", statement({"ForAllValues:StringLikeIfExists": {SUB: f"{ACCOUNTS}:?"}})),
    role("no-condition", statement()),
    role("empty-condition", statement({})),
    role("negated", statement({"StringNotLike": {SUB: "system:serviceaccount:kube-system:*"}, "Null": {SUB: "false"},
                               "Bool": {SUB: False}, **AUDIENCE})),
    role("not-a-string", statement({"StringEquals": {SUB: [False, 1]}})),
    role("other-key", statement({"StringEquals": {f"{HOST_2}:sub": "x", f"{HOST}:amr": "y"}})),
    role("second-statement-open", ONE_SUB, statement(AUDIENCE)),
    role("one-of-two-allows", ONE_SUB, statement(effect="Deny"), statement(principal="*"), statement(principal={"AWS": "*"})),
    role("denied-only", statement(effect="Deny")),
    role("single-statement", trust={"Statement": ONE_SUB}),
    role("no-statement", trust={"Version": "2012-10-17"}),
    role("principal-list", statement(principal={"Federated": ["cognito-identity.amazonaws.com", provider(HOST)]})),
    role("two-clusters", ONE_SUB, statement({"StringEquals": {f"{HOST_2}:sub": f"{ACCOUNTS}:two"}},
                                            principal={"Federated": provider(HOST_2)})),
    role("other-provider", statement(principal={"Federated": provider(HOST + "-more")})),
    role("quoted", trust=json.dumps({"Statement": [ONE_SUB]})),
    role("url-encoded", trust=quote(json.dumps({"Statement": [ONE_SUB]}), safe="")),
    NODE,
]
NO_TRUST = {k: v for k, v in NODE.items() if k != "AssumeRolePolicyDocument"} | {"RoleName": "no-trust"}
POLICIES = [
    on(*ATTACHED, {"AttachedPolicies": [{"PolicyName": "a", "PolicyArn": "arn:a"}]},
       {"AttachedPolicies": [{"PolicyName": "b", "PolicyArn": "arn:b"}]}, when={"RoleName": "one-sub"}),
    on(*INLINE, {"PolicyNames": ["inline-1"]}, {"PolicyNames": ["inline-2"]}, when={"RoleName": "one-sub"}),
    on(*ATTACHED, {"AttachedPolicies": []}), on(*INLINE, {"PolicyNames": []})]
ALL_PROVIDERS = on(*PROVIDERS, {"OpenIDConnectProviderList": [{"Arn": provider("other")}, {"Arn": provider(HOST)}]})
ONE = [on(*CLUSTERS, {"clusters": ["one"]}), cluster("one", HOST)]
ONE_IDLE = [*ONE, pods("one"), addons("one")]
OWN_ROLE = f"arn:aws-us-gov:iam::{ACCOUNT}:role/service/pod-role"
OTHER_ROLE = "arn:aws-us-gov:iam::444455556666:role/remote"
CASES = {
    "empty": case(on(*CLUSTERS, {"clusters": []})),
    "populated": case(
        on(*CLUSTERS, {"clusters": ["one", "two"]}, {"clusters": ["no-oidc", "bare"]}),
        cluster("one", HOST), cluster("two", HOST_2, {"clusterLogging": [{"types": ["api"], "enabled": False}]}),
        cluster("no-oidc", logging={}, identity={}), cluster("bare", logging=None),
        pods("one", [association("a-1"), association("a-2")], [association("a-3")]), pods("two"),
        pods("no-oidc", [association("a-4")]), pods("bare"),
        pod("a-1", roleArn=OWN_ROLE), pod("a-2", roleArn=OTHER_ROLE, targetRoleArn=OWN_ROLE),
        pod("a-3", roleArn=OWN_ROLE, targetRoleArn=OTHER_ROLE), pod("a-4", roleArn=TRUSTS[0]["Arn"]),
        addons("one", ["vpc-cni"], ["coredns", "adot"]), addons("two"), addons("no-oidc"), addons("bare"),
        ALL_PROVIDERS, on(*ROLES, {"Roles": TRUSTS[:9]}, {"Roles": TRUSTS[9:]}), *POLICIES),
    "nothing_in_iam": case(*ONE_IDLE, on(*PROVIDERS, {"OpenIDConnectProviderList": []}), on(*ROLES, {"Roles": []})),
    "provider_name_only_begins_the_same": case(
        *ONE_IDLE, on(*PROVIDERS, {"OpenIDConnectProviderList": [{"Arn": provider(HOST + "-more")}]}), on(*ROLES, {"Roles": [NODE]})),
    "list_denied": case(on(*CLUSTERS, error="AccessDenied")),
    "list_second_page_fails": case(on(*CLUSTERS, {"clusters": ["one"]}, error="ThrottlingException", on_page=1)),
    "cluster_denied": case(
        on(*CLUSTERS, {"clusters": ["denied", "one"]}), on(*CLUSTER, error="AccessDenied", when={"name": "denied"}),
        cluster("one", HOST), pods("denied", [association("a-1")]), pod("a-1", roleArn=OWN_ROLE), pods("one"),
        addons("denied", ["vpc-cni"]), addons("one"), ALL_PROVIDERS, on(*ROLES, {"Roles": TRUSTS[:1]}), *POLICIES),
    "pods_and_addons_denied": case(
        on(*CLUSTERS, {"clusters": ["one", "two"]}), cluster("one", HOST), cluster("two", HOST_2),
        on(*PODS, error="AccessDenied", when={"clusterName": "one"}), pods("two", [association("a-1")]),
        pod("a-1", roleArn=OWN_ROLE), on(*ADDONS, error="AccessDenied", when={"clusterName": "one"}), addons("two"),
        ALL_PROVIDERS, on(*ROLES, {"Roles": []}), *POLICIES),
    "one_association_denied": case(
        *ONE, pods("one", [association("a-1"), association("a-2")]), on(*POD, error="AccessDenied", when={"associationId": "a-1"}),
        pod("a-2", roleArn=OWN_ROLE), addons("one"), ALL_PROVIDERS, on(*ROLES, {"Roles": []}), *POLICIES),
    # An association AWS answers without its role: its role is not known.
    "association_without_role": case(*ONE, pods("one", [association("a-1")]), pod("a-1"), addons("one"), ALL_PROVIDERS,
                                     on(*ROLES, {"Roles": []})),
    "providers_denied": case(*ONE_IDLE, on(*PROVIDERS, error="AccessDenied"), on(*ROLES, {"Roles": TRUSTS[:1]}), *POLICIES),
    "roles_denied": case(*ONE, pods("one", [association("a-1")]), pod("a-1", roleArn=OWN_ROLE), addons("one"), ALL_PROVIDERS,
                         on(*ROLES, error="AccessDenied"), *POLICIES),
    "roles_second_page_fails": case(*ONE_IDLE, ALL_PROVIDERS,
                                    on(*ROLES, {"Roles": TRUSTS[:1]}, error="ThrottlingException", on_page=1)),
    "trust_policies_do_not_decode": case(*ONE_IDLE, ALL_PROVIDERS, on(*ROLES, {"Roles": [
        TRUSTS[0], NO_TRUST, *(role(f"bad-{n}", trust=text) for n, text in enumerate(("%7B%22", "[]", "text", "%5B1%5D", "7")))]})),
    "role_policies_denied": case(
        *ONE_IDLE, ALL_PROVIDERS, on(*ROLES, {"Roles": TRUSTS[:4]}),
        on(*ATTACHED, error="AccessDenied", when={"RoleName": "one-sub"}), on(*INLINE, error="AccessDenied", when={"RoleName": "many-subs"}),
        *POLICIES),
    # The account is unknown, so no pod-identity role is known to be in it.
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), *ONE, pods("one", [association("a-1")]),
                        pod("a-1", roleArn=OWN_ROLE), addons("one"), ALL_PROVIDERS, on(*ROLES, {"Roles": TRUSTS[:1]}), *POLICIES),
    "no_region": case(region=""),
}
