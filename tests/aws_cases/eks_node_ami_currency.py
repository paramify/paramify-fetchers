import json

from tests.aws_parity import case, on

SINCE_BASH = "a build hash of digits is not a date; what was not read is null, not empty"

CLUSTERS, GROUPS = ("eks", "list_clusters"), ("eks", "list_nodegroups")
GROUP, PARAMETER = ("eks", "describe_nodegroup"), ("ssm", "get_parameter")
BOTTLEROCKET = "/aws/service/bottlerocket/aws-k8s-{}/latest/image_version"
AL2023 = "/aws/service/eks/optimized-ami/{}/amazon-linux-2023/x86_64/standard/recommended/release_version"


def cluster(name: str, *pages: list[str]) -> dict:
    return on(*GROUPS, *({"nodegroups": page} for page in pages), when={"clusterName": name})


def group(cluster_name: str, name: str, ami: str = "", version: str = "", release: str = "", **extra) -> dict:
    body = {"amiType": ami, "version": version, "releaseVersion": release}
    return on(*GROUP, {"nodegroup": {"nodegroupName": name, **{k: v for k, v in body.items() if v}, **extra}},
              when={"clusterName": cluster_name, "nodegroupName": name})


def parameter(name: str, value: str = "", published: str = "", **failure) -> dict:
    body = {"Name": name, **({"Value": value} if value else {}),
            **({"LastModifiedDate": f"{published}+00:00"} if published else {})}
    return on(*PARAMETER, {"Parameter": body}, when={"Name": name}, **failure)


def case_with(*rules: dict, paths: object = None, **env: str) -> dict:
    """The setting is always given: with none, the bash stopped with bad_config under
    bash 3.2, where ${VAR:-{\\}} keeps its backslash. tests/test_aws_eks_node_ami_currency.py
    covers the default."""
    return case(*rules, env={"EKS_AMI_PARAMETER_PATHS": json.dumps(paths or {}), **env})


STATE = {"status": "ACTIVE", "modifiedAt": "2026-06-01T00:00:00+00:00"}
RULES = [
    on(*CLUSTERS, {"clusters": ["prod", "dev"]}, {"clusters": ["bare"]}),
    cluster("prod", ["z-same-hash", "br-old", "br-newer"], ["al-old", "al-same", "al-ahead", "al-edge", "al-late"]),
    cluster("dev", ["custom", "custom-2", "no-ami", "no-version", "no-release", "no-value", "no-date", "odd", "shared", "arm", "arm-2023"]),
    cluster("bare", []),
    # Two builds of one release are the same release: the suffix is a hash, also when one is all digits.
    group("prod", "z-same-hash", "BOTTLEROCKET_x86_64_FIPS", "1.32", "1.37.0-6a2d0e4e", **STATE),
    group("prod", "br-old", "BOTTLEROCKET_x86_64_FIPS", "1.32", "1.9.0-aaaaaaaa"),
    group("prod", "br-newer", "BOTTLEROCKET_x86_64_FIPS", "1.32", "1.38-12345678"),
    parameter(BOTTLEROCKET.format("1.32-fips/x86_64"), "1.37.0-70000000", "2026-10-17T12:00:01"),
    # A date stamp is the release.
    group("prod", "al-old", "AL2023_x86_64_STANDARD", "1.32", "1.32.0-20250101"),
    group("prod", "al-same", "AL2023_x86_64_STANDARD", "1.32", "1.32.0-20250301"),
    group("prod", "al-ahead", "AL2023_x86_64_STANDARD", "1.32", "1.32.0-20250401"),
    parameter(AL2023.format("1.32"), "1.32.0-20250301", "2026-11-20T00:00:00.123000"),
    # 30 days is still within the allowance, 31 is not.
    group("prod", "al-edge", "AL2023_x86_64_STANDARD", "1.31", "1.31.0-20250101"),
    parameter(AL2023.format("1.31"), "1.31.0-20250301", "2026-11-01T12:00:00"),
    group("prod", "al-late", "AL2023_x86_64_STANDARD", "1.30", "1.30.0-20250101"),
    parameter(AL2023.format("1.30"), "1.30.0-20250301", "2026-10-31T12:00:00"),
    group("dev", "custom", "CUSTOM", "1.32", "anything"), group("dev", "custom-2", "CUSTOM", "1.32"),
    group("dev", "no-ami", "", "1.32", "1"), group("dev", "no-version", "AL2_x86_64", "", "1"),
    group("dev", "no-release", "AL2023_x86_64_STANDARD", "1.32"),
    group("dev", "no-value", "AL2023_x86_64_STANDARD", "1.29", "1.29.0-20250101"),
    parameter(AL2023.format("1.29"), "", "2026-11-01T12:00:00"),
    group("dev", "no-date", "AL2023_x86_64_STANDARD", "1.28", "1.28.0-20250101"), parameter(AL2023.format("1.28"), "1.28.0-20250301"),
    # A part that is not a number is newer than one that is.
    group("dev", "odd", "AL2023_x86_64_STANDARD", "1.32", "1.x.0"),
    group("dev", "shared", "AL2023_x86_64_STANDARD", "1.32", "1.32.0-20250101-2"),
    group("dev", "arm", "AL2_ARM_64", "1.32", "1.32.0-20250101"),
    parameter("/aws/service/eks/optimized-ami/1.32/amazon-linux-2-arm64/recommended/release_version", "1.32.0-20250301",
              "2026-11-01T12:00:00"),
    group("dev", "arm-2023", "AL2023_ARM_64_STANDARD", "1.32", "1.32.0-20250301"),
    parameter(AL2023.format("1.32").replace("x86_64", "arm64"), "1.32.0-20250301", "2026-11-01T12:00:00"),
]
BUILT_IN = ["BOTTLEROCKET_x86_64", "BOTTLEROCKET_ARM_64", "BOTTLEROCKET_x86_64_FIPS", "BOTTLEROCKET_ARM_64_FIPS",
            "BOTTLEROCKET_x86_64_NVIDIA", "BOTTLEROCKET_ARM_64_NVIDIA", "AL2023_x86_64_STANDARD", "AL2023_ARM_64_STANDARD",
            "AL2023_x86_64_NVIDIA", "AL2023_x86_64_NEURON", "AL2_x86_64", "AL2_ARM_64", "AL2_x86_64_GPU"]
CASES = {
    "empty": case_with(on(*CLUSTERS, {"clusters": []})),
    "populated": case_with(*RULES),
    "every_built_in_path": case_with(on(*CLUSTERS, {"clusters": ["c"]}), cluster("c", BUILT_IN),
                                     *(group("c", ami, ami, "1.32", "1.0.0-20250101") for ami in BUILT_IN),
                                     on(*PARAMETER, {"Parameter": {"Value": "1.0.0-20250101"}})),
    "narrow_allowance": case_with(*RULES, EKS_AMI_MAX_DAYS_BEHIND="010"),
    "allowance_of_zero": case_with(*RULES, EKS_AMI_MAX_DAYS_BEHIND="0"),
    "empty_allowance_is_the_default": case_with(*RULES, EKS_AMI_MAX_DAYS_BEHIND=""),
    "bad_allowance": case_with(EKS_AMI_MAX_DAYS_BEHIND="-3"),
    # Added, replaced, switched off (null and false), empty, and with the version twice: only the first is filled in.
    "configured_paths": case_with(
        *RULES, parameter("/custom/1.32/{kubernetes_version}", "zzz", "2026-11-01T12:00:00"), parameter("/none", "1.2", "2026-11-01T12:00:00"),
        paths={"CUSTOM": "/custom/{kubernetes_version}/{kubernetes_version}", "BOTTLEROCKET_x86_64_FIPS": "/none",
               "AL2_ARM_64": "", "AL2023_x86_64_STANDARD": None, "AL2023_ARM_64_STANDARD": False}),
    "bad_paths": case(env={"EKS_AMI_PARAMETER_PATHS": "BOTTLEROCKET=/some/path"}),
    "paths_are_a_list": case(env={"EKS_AMI_PARAMETER_PATHS": "[]"}),
    "clusters_denied": case_with(on(*CLUSTERS, error="AccessDenied")),
    "groups_denied": case_with(on(*GROUPS, when={"clusterName": "dev"}, error="AccessDenied"),
                               on(*GROUP, when={"clusterName": "prod", "nodegroupName": "br-old"}, error="Throttling"), *RULES),
    "parameters_missing_and_denied": case_with(parameter(AL2023.format("1.32"), error="ParameterNotFound"),
                                               parameter(BOTTLEROCKET.format("1.32-fips/x86_64"), error="AccessDenied"), *RULES),
    "no_region": case(region="", env={"EKS_AMI_PARAMETER_PATHS": "{}"}),
}
