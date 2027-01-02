from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty"

CLUSTERS, CLUSTER = ("eks", "list_clusters"), ("eks", "describe_cluster")
ADDONS, ADDON, VERSIONS = ("eks", "list_addons"), ("eks", "describe_addon"), ("eks", "describe_addon_versions")


def cluster(name: str, version: str, *pages: list[str]) -> list[dict]:
    body = {"name": name, **({"version": version} if version else {})}
    return [on(*CLUSTER, {"cluster": body}, when={"name": name}),
            on(*ADDONS, *({"addons": page} for page in pages), when={"clusterName": name})]


def addon(cluster_name: str, name: str, version: str = "", **extra) -> dict:
    body = {"addonName": name, **({"addonVersion": version} if version else {}), **extra}
    return on(*ADDON, {"addon": body}, when={"clusterName": cluster_name, "addonName": name})


def offered(k8s: str, name: str, *pages: list[tuple[str, list[bool]]]) -> dict:
    """The versions AWS offers: each is its name and the defaultVersion flag of each of its compatibilities."""
    return on(*VERSIONS, *({"addons": [{"addonName": name, "addonVersions": [
        {"addonVersion": v, "compatibilities": [{"clusterVersion": k8s, "defaultVersion": d} for d in defaults]}
        for v, defaults in page]}]} for page in pages), when={"kubernetesVersion": k8s, "addonName": name})


STATE = {"status": "ACTIVE", "modifiedAt": "2026-06-01T00:00:00+00:00"}
RULES = [
    on(*CLUSTERS, {"clusters": ["prod", "old"]}, {"clusters": ["bare"]}),
    *cluster("prod", "1.32", ["vpc-cni", "coredns", "kube-proxy"], ["agent", "no-default", "unlisted", "no-offers", "undescribed"]),
    *cluster("old", "1.30", ["coredns", "kube-proxy", "plain"]), *cluster("bare", "", ["coredns"]),
    # The newest by number; as text .4 sorts after .35.
    addon("prod", "vpc-cni", "v1.14.7-eksbuild.35", **STATE),
    offered("1.32", "vpc-cni", [("v1.14.7-eksbuild.4", [False]), ("v1.14.7-eksbuild.35", [True])]),
    # Below the default.
    addon("prod", "coredns", "v1.9.3-eksbuild.9", status="DEGRADED"),
    offered("1.32", "coredns", [("v1.11.4-eksbuild.2", [False, True])], [("v1.11.1-eksbuild.4", []), ("v1.9.3-eksbuild.9", [])]),
    # Between the default and the newest; two defaults, the newer one counts.
    addon("prod", "kube-proxy", "v1.32.0-eksbuild.2"),
    offered("1.32", "kube-proxy", [("v1.32.0-eksbuild.9", [False]), ("v1.32.0-eksbuild.1", [True]), ("v1.31.0-eksbuild.5", [True])]),
    # Versions with no eksbuild number, with a part that is not a number, and newer than all.
    addon("prod", "agent", "v2.0.0"),
    offered("1.32", "agent", [("1.9.0", [True]), ("v1.10.0-rc", [False]), ("v1.10.0-eksbuild.beta", [False]), ("v1.10", [False])]),
    addon("prod", "no-default", "v1.0.0-eksbuild.1"), offered("1.32", "no-default", [("v1.0.0-eksbuild.1", [False])]),
    addon("prod", "unlisted", "v1.0.0-eksbuild.1"),
    on(*VERSIONS, {"addons": []}, when={"kubernetesVersion": "1.32", "addonName": "unlisted"}),
    addon("prod", "no-offers", "v1.0.0-eksbuild.1"),
    on(*VERSIONS, {"addons": [{"addonName": "no-offers"}]}, when={"kubernetesVersion": "1.32", "addonName": "no-offers"}),
    addon("prod", "undescribed"), offered("1.32", "undescribed", [("v1.0.0-eksbuild.1", [True])]),
    addon("old", "coredns", "v1.11.1-eksbuild.4", **STATE), offered("1.30", "coredns", [("v1.11.1-eksbuild.4", [True])]),
    addon("old", "kube-proxy", "v1.30.0-eksbuild.3"), offered("1.30", "kube-proxy", [("v1.30.0-eksbuild.3", [True])]),
    # No eksbuild number is the same as build 0, so build 1 is newer.
    addon("old", "plain", "v1.9.0-eksbuild.1"), offered("1.30", "plain", [("v1.9.0", [True])]),
    addon("bare", "coredns", "v1.11.1-eksbuild.4"),
]


def denied(operation: tuple[str, str], error: str = "AccessDenied", **when) -> dict:
    return on(*operation, when=when, error=error)


CASES = {
    "empty": case(on(*CLUSTERS, {"clusters": []})),
    "cluster_with_no_addons": case(on(*CLUSTERS, {"clusters": ["prod"]}), *cluster("prod", "1.32", [])),
    "populated": case(*RULES),
    "latest_policy": case(*RULES, env={"EKS_ADDON_POLICY": "latest"}),
    "empty_policy_is_the_default": case(*RULES, env={"EKS_ADDON_POLICY": ""}),
    "bad_policy": case(env={"EKS_ADDON_POLICY": "newest"}),
    "excluded": case(*RULES, env={"EKS_EXCLUDE_ADDONS": " coredns , agent,,nothing"}),
    # Two clusters on one version share the lookup.
    "shared_lookup": case(on(*CLUSTERS, {"clusters": ["b", "a"]}), *cluster("a", "1.32", ["vpc-cni"]), *cluster("b", "1.32", ["vpc-cni"]),
                          addon("a", "vpc-cni", "v1.14.7-eksbuild.4"), addon("b", "vpc-cni", "v1.14.7-eksbuild.35"), RULES[8]),
    "clusters_denied": case(denied(CLUSTERS)),
    "cluster_and_addons_denied": case(denied(CLUSTER, name="prod"), denied(ADDONS, "Throttling", clusterName="old"), *RULES),
    "addon_denied": case(denied(ADDON, clusterName="prod", addonName="coredns"), *RULES),
    # The failures are in the order of the lookups: by add-on, then Kubernetes version.
    "versions_denied": case(denied(VERSIONS), *RULES),
    "no_region": case(region=""),
}
