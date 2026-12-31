from tests.aws_parity import case, on

SINCE_BASH = "ClusterName is the cluster, and a cluster with no managed node group has a record; what was not read is null, not empty"

LIST, GROUPS = ("eks", "list_clusters"), ("eks", "list_nodegroups")


def cluster(name: str, subnets: list | None = None, **extra) -> dict:
    """The rule of describe-cluster; subnets=None leaves the VPC block out."""
    vpc = {} if subnets is None else {"resourcesVpcConfig": {"subnetIds": subnets, "endpointPrivateAccess": False}}
    return on("eks", "describe_cluster", {"cluster": {"name": name, "createdAt": "2026-01-01T00:00:00.123000+00:00",
                                                      "status": "ACTIVE", **vpc, **extra}}, when={"name": name})


def nodegroups(name: str, *pages: list) -> dict:
    return on(*GROUPS, *({"nodegroups": page} for page in pages), when={"clusterName": name})


def nodegroup(name: str, **extra) -> dict:
    return on("eks", "describe_nodegroup", {"nodegroup": {"nodegroupName": name, "scalingConfig": {
        "minSize": 0, "maxSize": 3, "desiredSize": 2}, **extra}}, when={"nodegroupName": name})


def subnets(*idents: str, **kwargs) -> dict:
    rows = [{"SubnetId": i, "AvailabilityZone": f"us-gov-west-1{i[-1]}", "SubnetArn": f"arn:{i}", "VpcId": "vpc-1"}
            for i in idents]
    return on("ec2", "describe_subnets", {"Subnets": rows}, when={"SubnetIds": sorted(idents)}, **kwargs)


ONE = (on(*LIST, {"clusters": ["prod"]}), cluster("prod", ["s-a", "s-b"]))
CASES = {
    "empty": case(on(*LIST, {"clusters": []})),
    "list_left_out": case(on(*LIST, {})),
    # AWS answers the subnets in its own order. One record for each node group.
    "populated": case(
        on(*LIST, {"clusters": ["prod", "bare"]}, {"clusters": ["dev-é"]}),
        cluster("prod", ["s-a", "s-b"], tags={}), cluster("bare", []), cluster("dev-é", ["s-c"]),
        subnets("s-b", "s-a"), subnets("s-c"), nodegroups("prod", ["z", "a"], ["m"]), nodegroups("dev-é", ["d"]),
        nodegroup("z", labels={}), nodegroup("a", capacityType="SPOT"), nodegroup("m"), nodegroup("d")),
    # Fargate only, for example.
    "no_nodegroups": case(*ONE, subnets("s-a", "s-b"), nodegroups("prod", [])),
    "nodegroup_list_left_out": case(*ONE, subnets("s-a", "s-b"), on(*GROUPS, {})),
    "no_vpc_block": case(on(*LIST, {"clusters": ["prod"]}), cluster("prod")),
    "subnet_fields_left_out": case(
        *ONE, on("ec2", "describe_subnets", {"Subnets": [{"SubnetId": "s-a"}, {"AvailabilityZone": "us-gov-west-1b"}]}),
        nodegroups("prod", ["a"]), nodegroup("a")),
    "subnets_left_out": case(*ONE, on("ec2", "describe_subnets", {}), nodegroups("prod", ["a"]), nodegroup("a")),
    "details_left_out": case(on(*LIST, {"clusters": ["prod", "dev"]}), on("eks", "describe_cluster", {}, when={"name": "prod"}),
                             cluster("dev", ["s-a"]), subnets("s-a"), nodegroups("dev", ["a"]), on("eks", "describe_nodegroup", {})),
    "list_denied": case(on(*LIST, error="AccessDeniedException")),
    "cluster_denied": case(on(*LIST, {"clusters": ["prod", "bare"]}),
                           on("eks", "describe_cluster", when={"name": "prod"}, error="AccessDeniedException"), cluster("bare", [])),
    "subnets_denied": case(*ONE, on("ec2", "describe_subnets", error="UnauthorizedOperation"), nodegroups("prod", ["a"]),
                           nodegroup("a")),
    "nodegroups_denied": case(*ONE, subnets("s-a", "s-b"), on(*GROUPS, error="AccessDeniedException")),
    "nodegroup_denied": case(*ONE, subnets("s-a", "s-b"), nodegroups("prod", ["a", "b"]),
                             on("eks", "describe_nodegroup", when={"nodegroupName": "a"}, error="AccessDeniedException"),
                             nodegroup("b")),
    "every_detail_denied": case(*ONE, on("ec2", "describe_subnets", error="UnauthorizedOperation"),
                                nodegroups("prod", ["a", "b", "c"]), on("eks", "describe_nodegroup", error="Throttling")),
    "second_page_fails": case(on(*LIST, {"clusters": ["prod"]}, error="Throttling", on_page=1)),
    "second_page_of_nodegroups_fails": case(*ONE, subnets("s-a", "s-b"), on(*GROUPS, {"nodegroups": ["a"]},
                                                                             error="Throttling", on_page=1)),
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*LIST, error="ExpiredToken")),
    "no_region": case(region=""),
}
