"""aws_vpc_network_segmentation shows the path that traffic takes: routes and gateways.

A subnet with no explicit association uses the main route table of its VPC, and
AWS does not say so anywhere in its answer. The fetcher makes that join, so these
tests check it, along with the routes to a firewall endpoint and the difference
between "none" and "could not read". The tests run the real fetcher against a
fake `aws` on PATH. The fake ignores --query, so the four older calls are answered
in the shape that their --query asks for.
"""
from __future__ import annotations

import shutil

import pytest

from tests.aws_cli_fake import IDENTITY_RULE, run_fetcher

pytestmark = [pytest.mark.shell_only, pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("jq")), reason="requires bash and jq"
)]

DENIED = "An error occurred (UnauthorizedOperation) when calling the operation: You are not authorized"
NEW = ["RouteTables", "InternetGateways", "NatGateways", "SubnetRouteTables"]

FIREWALL_ENDPOINT = {"VpcEndpointId": "vpce-firewall", "VpcId": "vpc-1", "VpcEndpointType": "GatewayLoadBalancer"}
S3_ENDPOINT = {"VpcEndpointId": "vpce-s3", "VpcId": "vpc-1", "VpcEndpointType": "Gateway"}
LOCAL = {"DestinationCidrBlock": "10.0.0.0/16", "GatewayId": "local", "Origin": "CreateRouteTable", "State": "active"}


def _route(destination: str, state: str = "active", **target: str) -> dict:
    key = ("DestinationPrefixListId" if destination.startswith("pl-")
           else "DestinationIpv6CidrBlock" if ":" in destination else "DestinationCidrBlock")
    return {key: destination, "Origin": "CreateRoute", "State": state, **target}


def _table(name: str, routes: list[dict], subnets: tuple = (), gateway: str | None = None, main: bool = False,
           vpc: str = "vpc-1") -> dict:
    def association(**kw) -> dict:
        return {"RouteTableAssociationId": f"rtbassoc-{name}", "RouteTableId": f"rtb-{name}", "Main": False,
                "AssociationState": {"State": "associated"}, **kw}
    return {"RouteTableId": f"rtb-{name}", "VpcId": vpc, "OwnerId": "111111111111", "Tags": [],
            "PropagatingVgws": [], "Routes": [LOCAL, *routes],
            "Associations": ([association(Main=True)] if main else [])
            + [association(SubnetId=s) for s in subnets] + ([association(GatewayId=gateway)] if gateway else [])}


TABLES = [
    _table("main", [], main=True),
    _table("edge", [_route("10.0.1.0/24", GatewayId="vpce-firewall")], gateway="igw-1"),
    _table("workload", [_route("0.0.0.0/0", GatewayId="vpce-firewall"), _route("pl-1", GatewayId="vpce-s3")],
           subnets=("subnet-workload",)),
    _table("firewall", [_route("0.0.0.0/0", GatewayId="igw-1")], subnets=("subnet-firewall",)),
]
SUBNETS = [{"SubnetId": f"subnet-{n}", "VpcId": "vpc-1"} for n in ("workload", "firewall", "unassociated")]
NAT = {"NatGatewayId": "nat-1", "VpcId": "vpc-1", "SubnetId": "subnet-workload", "State": "available",
       "ConnectivityType": "public", "NatGatewayAddresses": [{"PublicIp": "203.0.113.1"}]}


def _rules(**answers) -> list[dict]:
    """One answer for each call; an answer that is a string is an error."""
    bodies = {
        "describe-vpcs": [{"VpcId": "vpc-1", "CidrBlock": "10.0.0.0/16"}],
        "describe-subnets": SUBNETS,
        "describe-vpc-peering-connections": [],
        "describe-vpc-endpoints": [FIREWALL_ENDPOINT, S3_ENDPOINT],
        "describe-route-tables": {"RouteTables": TABLES},
        "describe-internet-gateways": {"InternetGateways": [
            {"InternetGatewayId": "igw-1", "OwnerId": "111111111111", "Attachments": [{"VpcId": "vpc-1", "State": "available"}]},
            {"InternetGatewayId": "igw-2", "OwnerId": "111111111111", "Attachments": []}]},
        "describe-nat-gateways": {"NatGateways": [NAT]},
    } | {k.replace("_", "-"): v for k, v in answers.items()}
    return [IDENTITY_RULE] + [{"match": [f"ec2 {call}"], **({"error": b} if isinstance(b, str) else {"body": b})}
                              for call, b in bodies.items()]


def _items(run) -> dict:
    return {r["ResourceType"]: r["Items"] for r in run.evidence["results"]}


def _run(tmp_path, **answers):
    return run_fetcher("vpc_network_segmentation", tmp_path, _rules(**answers))


def test_routes_and_associations_are_kept(tmp_path):
    run = _run(tmp_path)
    assert run.proc.returncode == 0, run.proc.stderr
    tables = {t["RouteTableId"]: t for t in _items(run)["RouteTables"]}

    assert tables["rtb-edge"]["Routes"][1] == {
        "Destination": "10.0.1.0/24", "TargetType": "vpc-endpoint", "TargetId": "vpce-firewall",
        "TargetEndpointType": "GatewayLoadBalancer", "TargetField": None, "State": "active", "Origin": "CreateRoute"}
    assert tables["rtb-edge"]["Associations"] == [{
        "RouteTableAssociationId": "rtbassoc-edge", "Main": False, "SubnetId": None, "GatewayId": "igw-1",
        "State": "associated"}]
    assert tables["rtb-main"]["Associations"][0]["Main"] is True
    # Both targets are "vpce-" ids; only one of them is a firewall.
    assert [(r["TargetId"], r["TargetEndpointType"]) for r in tables["rtb-workload"]["Routes"]] == [
        ("local", None), ("vpce-firewall", "GatewayLoadBalancer"), ("vpce-s3", "Gateway")]


def test_gateways_show_their_vpc_and_edge_route_table(tmp_path):
    items = _items(_run(tmp_path))
    assert [(g["InternetGatewayId"], g["Attachments"], g["EdgeRouteTableIds"]) for g in items["InternetGateways"]] == [
        ("igw-1", [{"VpcId": "vpc-1", "State": "available"}], ["rtb-edge"]), ("igw-2", [], [])]
    assert [(n["NatGatewayId"], n["SubnetId"]) for n in items["NatGateways"]] == [("nat-1", "subnet-workload")]


def test_each_subnet_names_the_route_table_it_uses(tmp_path):
    subnets = {s["SubnetId"]: s for s in _items(_run(tmp_path))["SubnetRouteTables"]}
    assert {i: (s["RouteTableId"], s["RouteTableSource"], s["DirectInternetGatewayRoute"]) for i, s in subnets.items()} == {
        "subnet-workload": ("rtb-workload", "explicit", False),
        "subnet-firewall": ("rtb-firewall", "explicit", True),
        "subnet-unassociated": ("rtb-main", "main", False)}
    assert [r["TargetId"] for r in subnets["subnet-workload"]["DefaultRoutes"]] == ["vpce-firewall"]
    assert [r["TargetId"] for r in subnets["subnet-firewall"]["InternetGatewayRoutes"]] == ["igw-1"]
    assert subnets["subnet-unassociated"]["DefaultRoutes"] == []


def test_a_subnet_on_a_public_main_table_is_direct_to_the_internet(tmp_path):
    """The case a reader misses: the subnet has no association, and the main table is public."""
    tables = [_table("main", [_route("0.0.0.0/0", GatewayId="igw-1")], main=True),
              _table("other-vpc", [], main=True, vpc="vpc-2")]
    subnet = _items(_run(tmp_path, describe_route_tables={"RouteTables": tables}))["SubnetRouteTables"][2]
    assert (subnet["RouteTableSource"], subnet["DirectInternetGatewayRoute"]) == ("main", True)


def test_a_dead_route_is_listed_but_is_not_a_direct_route(tmp_path):
    tables = [_table("main", [_route("0.0.0.0/0", "blackhole", GatewayId="igw-gone")], main=True)]
    subnet = _items(_run(tmp_path, describe_route_tables={"RouteTables": tables}))["SubnetRouteTables"][0]
    assert subnet["DirectInternetGatewayRoute"] is False
    assert [r["State"] for r in subnet["InternetGatewayRoutes"]] == ["blackhole"]


def test_a_subnet_whose_table_aws_did_not_return_reads_unknown(tmp_path):
    items = _items(_run(tmp_path, describe_route_tables={"RouteTables": [_table("a", [], subnets=("subnet-workload",))]}))
    assert items["SubnetRouteTables"][1] == {
        "SubnetId": "subnet-firewall", "VpcId": "vpc-1", "RouteTableId": None, "RouteTableSource": None,
        "DirectInternetGatewayRoute": None, "InternetGatewayRoutes": None, "DefaultRoutes": None}


@pytest.mark.parametrize("target, expected", [
    ({"GatewayId": "vgw-1"}, ("virtual-private-gateway", "vgw-1")),
    ({"GatewayId": "VpcLattice"}, ("other-gateway", "VpcLattice")),
    ({"NatGatewayId": "nat-1"}, ("nat-gateway", "nat-1")),
    ({"EgressOnlyInternetGatewayId": "eigw-1"}, ("egress-only-internet-gateway", "eigw-1")),
    ({"TransitGatewayId": "tgw-1"}, ("transit-gateway", "tgw-1")),
    ({"VpcPeeringConnectionId": "pcx-1"}, ("vpc-peering-connection", "pcx-1")),
    ({"InstanceId": "i-1", "NetworkInterfaceId": "eni-1"}, ("instance", "i-1")),
    ({"NetworkInterfaceId": "eni-1"}, ("network-interface", "eni-1")),
    ({"SomeFutureTargetId": "x-1"}, ("other", "x-1")),
    ({"SomeFutureTargetArn": "arn:aws:example:us-east-1:111111111111:target/x"},
     ("other", "arn:aws:example:us-east-1:111111111111:target/x")),
    ({}, (None, None)),
])
def test_every_kind_of_target_is_named(tmp_path, target, expected):
    tables = [_table("main", [_route("::/0", **target)], main=True)]
    route = _items(_run(tmp_path, describe_route_tables={"RouteTables": tables}))["RouteTables"][0]["Routes"][1]
    assert (route["TargetType"], route["TargetId"]) == expected
    assert route["Destination"] == "::/0"
    # A target field the fetcher does not know keeps its AWS name, so the route
    # does not look like a route to nothing.
    assert route["TargetField"] == (next(iter(target)) if expected[0] == "other" else None)


def test_a_disassociated_edge_association_names_no_edge_table(tmp_path):
    old_edge = _table("old-edge", [], gateway="igw-1")
    old_edge["Associations"][0]["AssociationState"] = {"State": "disassociated"}
    items = _items(_run(tmp_path, describe_route_tables={"RouteTables": [*TABLES, old_edge]}))
    assert [g["EdgeRouteTableIds"] for g in items["InternetGateways"]] == [["rtb-edge"], []]


def test_evidence_that_cannot_be_built_fails_the_run(tmp_path):
    """add_results exits 1 when jq cannot build an entry. Called at the end of a
    pipe it ran in a subshell, so the run went on and exited 0 without the entry."""
    tables = [_table("main", [_route("0.0.0.0/0", GatewayId=5)], main=True)]
    run = _run(tmp_path, describe_route_tables={"RouteTables": tables})
    assert run.proc.returncode == 1, run.proc.stderr


def test_an_account_with_none_reads_empty_and_passes(tmp_path):
    run = _run(tmp_path, describe_subnets=[], describe_route_tables={"RouteTables": []},
               describe_internet_gateways={"InternetGateways": []}, describe_nat_gateways={"NatGateways": []})
    assert run.proc.returncode == 0, run.proc.stderr
    assert {k: _items(run)[k] for k in NEW} == {k: [] for k in NEW}


def test_denied_calls_read_null_and_keep_the_other_evidence(tmp_path):
    run = _run(tmp_path, describe_route_tables=DENIED, describe_nat_gateways=DENIED)
    assert run.proc.returncode == 1
    assert run.status["code"] == "not_authorized"
    items = _items(run)
    assert items["RouteTables"] is None and items["NatGateways"] is None and items["SubnetRouteTables"] is None
    assert items["Subnets"] == SUBNETS and len(items["VpcEndpoints"]) == 2
    # The gateways are known; whether they have an edge route table is not.
    assert [g["EdgeRouteTableIds"] for g in items["InternetGateways"]] == [None, None]


def test_unread_subnets_and_endpoints_do_not_lose_the_routes(tmp_path):
    run = _run(tmp_path, describe_subnets=DENIED, describe_vpc_endpoints=DENIED)
    assert run.proc.returncode == 1
    items = _items(run)
    assert items["SubnetRouteTables"] is None
    route = items["RouteTables"][1]["Routes"][1]
    assert (route["TargetType"], route["TargetId"], route["TargetEndpointType"]) == ("vpc-endpoint", "vpce-firewall", None)


def test_a_large_network_is_read_whole_with_the_same_calls(tmp_path):
    """The CLI reads every page unless it is told not to, and the answer is larger
    than one argument may be, so it must not go through argv."""
    tables = [_table("main", [], main=True)] + [
        _table(f"{i}", [_route(f"10.{i // 256}.{i % 256}.{r}/32", TransitGatewayId="tgw-1") for r in range(20)],
               subnets=(f"subnet-{i}",)) for i in range(400)]
    run = _run(tmp_path, describe_route_tables={"RouteTables": tables},
               describe_subnets=[{"SubnetId": f"subnet-{i}", "VpcId": "vpc-1"} for i in range(400)])
    assert run.proc.returncode == 0, run.proc.stderr
    items = _items(run)
    assert len(items["RouteTables"]) == 401
    assert {s["RouteTableSource"] for s in items["SubnetRouteTables"]} == {"explicit"}
    assert len(run.calls) == 8
    assert not any(flag in call for call in run.calls for flag in ("--no-paginate", "--max-items", "--max-results"))
