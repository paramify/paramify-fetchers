from tests.aws_parity import case, on

VPCS, SUBNETS = ("ec2", "describe_vpcs"), ("ec2", "describe_subnets")
PEERINGS, ENDPOINTS = ("ec2", "describe_vpc_peering_connections"), ("ec2", "describe_vpc_endpoints")
TABLES, IGWS, NATS = ("ec2", "describe_route_tables"), ("ec2", "describe_internet_gateways"), ("ec2", "describe_nat_gateways")
TAGS = [{"Key": "Name", "Value": "é"}]


def subnet(ident: str, vpc: str = "vpc-1") -> dict:
    return {"SubnetId": ident, "VpcId": vpc, "CidrBlock": "10.0.1.0/24", "AvailabilityZone": "a", "DefaultForAz": False,
            "MapPublicIpOnLaunch": True, "State": "available", "OwnerId": "111122223333", "Tags": TAGS}


def association(state: str | None = "associated", main: bool = False, **target) -> dict:
    """state=None leaves the state out."""
    return {"RouteTableAssociationId": "rtbassoc", "RouteTableId": "rtb", "Main": main, **target,
            **({"AssociationState": {"State": state}} if state else {})}


def table(ident: str, associations: list, routes: list, vpc: str = "vpc-1") -> dict:
    return {"RouteTableId": ident, "VpcId": vpc, "OwnerId": "111122223333", "Associations": associations, "Routes": routes,
            "PropagatingVgws": [], "Tags": TAGS}


def route(destination: str, state: str = "active", **target) -> dict:
    return {"DestinationCidrBlock": destination, "Origin": "CreateRoute", "State": state, **target}


LOCAL = route("10.0.0.0/16", GatewayId="local")
# One route for each kind of target.
EVERY_TARGET = [route(f"10.{i}.0.0/16", **target) for i, target in enumerate([
    {"GatewayId": "igw-1"}, {"GatewayId": "vgw-1"}, {"GatewayId": "vpce-s3"}, {"GatewayId": "vpce-unknown"}, {"GatewayId": "VpcLattice"},
    {"NatGatewayId": "nat-1"}, {"EgressOnlyInternetGatewayId": "eigw-1"}, {"TransitGatewayId": "tgw-1"},
    {"VpcPeeringConnectionId": "pcx-1"}, {"InstanceId": "i-1", "InstanceOwnerId": "1", "NetworkInterfaceId": "eni-1"},
    {"NetworkInterfaceId": "eni-1"}, {"LocalGatewayId": "lgw-1"}, {"CarrierGatewayId": "cagw-1"}, {"CoreNetworkArn": "arn:core"},
    {"OdbNetworkArn": "arn:odb"}, {"InstanceOwnerId": "1"}, {}])]
DESTINATIONS = [{"DestinationIpv6CidrBlock": "::/0", "GatewayId": "igw-1", "State": "active"},
                {"DestinationPrefixListId": "pl-1", "GatewayId": "vpce-s3", "State": "active"},
                {"DestinationPrefixListId": "pl-2", "State": "active"}]
FULL = {
    "vpcs": on(*VPCS, {"Vpcs": [{"VpcId": "vpc-1", "CidrBlock": "10.0.0.0/16", "IsDefault": False, "State": "available", "Tags": TAGS, "OwnerId": "1"}]},
               {"Vpcs": [{"VpcId": "vpc-2", "IsDefault": True}]}),
    "subnets": on(*SUBNETS, {"Subnets": [subnet("s-explicit"), subnet("s-main"), subnet("s-associating")]},
                  {"Subnets": [subnet("s-left"), subnet("s-no-state"), subnet("s-twice"), subnet("s-lost", "vpc-9"), subnet("s-2", "vpc-2")]}),
    "peerings": on(*PEERINGS, {"VpcPeeringConnections": [
        {"VpcPeeringConnectionId": "pcx-1", "Status": {"Code": "active", "Message": "m"}, "RequesterVpcInfo": {"VpcId": "vpc-1", "CidrBlock": "10.0.0.0/16"},
         "AccepterVpcInfo": {"VpcId": "vpc-2", "CidrBlock": "10.2.0.0/16", "OwnerId": "2"}, "Tags": []}]}, {"VpcPeeringConnections": [{"VpcPeeringConnectionId": "pcx-2"}]}),
    "endpoints": on(*ENDPOINTS, {"VpcEndpoints": [{"VpcEndpointId": "vpce-s3", "VpcId": "vpc-1", "ServiceName": "s3", "VpcEndpointType": "Gateway",
                                                   "State": "available", "SubnetIds": [], "OwnerId": "1", "Tags": TAGS, "PolicyDocument": "{}"}]},
                    {"VpcEndpoints": [{"VpcEndpointId": "vpce-fw", "VpcEndpointType": "GatewayLoadBalancer", "SubnetIds": ["s-main"]}, {"VpcEndpointId": "vpce-typeless"}]}),
    "tables": on(*TABLES, {"RouteTables": [
        table("rtb-main", [association(main=True)], [LOCAL, route("0.0.0.0/0", GatewayId="igw-1"), route("10.9.0.0/16", "blackhole", GatewayId="igw-gone")]),
        table("rtb-explicit", [association(SubnetId="s-explicit"), association("associating", SubnetId="s-associating"), association(None, SubnetId="s-no-state"),
                               association("disassociated", SubnetId="s-left"), association(SubnetId="s-twice")], [LOCAL, route("0.0.0.0/0", GatewayId="vpce-fw"), *DESTINATIONS])]},
        {"RouteTables": [table("rtb-edge", [association(GatewayId="igw-1"), association("disassociated", GatewayId="igw-2")], EVERY_TARGET),
                         table("rtb-edge-2", [association(None, GatewayId="igw-1"), association("associating", GatewayId="igw-1")], []),
                         table("rtb-twice", [association(SubnetId="s-twice")], [route("0.0.0.0/0", "blackhole", GatewayId="igw-gone")]),
                         table("rtb-main-2", [association("disassociated", main=True)], [route("10.0.0.0/8", GatewayId="vpce-typeless")], "vpc-2")]}),
    "igws": on(*IGWS, {"InternetGateways": [{"InternetGatewayId": "igw-2", "OwnerId": "1", "Attachments": [], "Tags": []}]},
               {"InternetGateways": [{"InternetGatewayId": "igw-1", "OwnerId": "1", "Attachments": [{"VpcId": "vpc-1", "State": "available"}, {}], "Tags": TAGS}]}),
    "nats": on(*NATS, {"NatGateways": [{"NatGatewayId": "nat-1", "VpcId": "vpc-1", "SubnetId": "s-main", "ConnectivityType": "public", "State": "available",
                                        "AvailabilityMode": "zonal", "NatGatewayAddresses": [], "Tags": TAGS}]}, {"NatGateways": [{"NatGatewayId": "nat-2", "RouteTableId": "rtb"}]}),
}
LISTS = {VPCS: "Vpcs", SUBNETS: "Subnets", PEERINGS: "VpcPeeringConnections", ENDPOINTS: "VpcEndpoints", TABLES: "RouteTables", IGWS: "InternetGateways", NATS: "NatGateways"}


def full(**changed) -> dict:
    """The populated account, with some of its answers changed."""
    return case(*(FULL | changed).values())


DENIED = {"error": "UnauthorizedOperation"}
CASES = {
    "empty": case(*(on(*op, {key: []}) for op, key in LISTS.items())),
    "populated": full(),
    "missing_fields": case(on(*VPCS, {"Vpcs": [{}]}), on(*SUBNETS, {"Subnets": [{"SubnetId": "s-1", "VpcId": "vpc-1"}]}), on(*PEERINGS, {"VpcPeeringConnections": [{}]}),
                           on(*ENDPOINTS, {"VpcEndpoints": []}), on(*TABLES, {"RouteTables": [{"RouteTableId": "rtb-1", "VpcId": "vpc-1"}]}),
                           on(*IGWS, {"InternetGateways": [{"InternetGatewayId": "igw-1"}]}), on(*NATS, {"NatGateways": [{}]})),
    "vpcs_denied": full(vpcs=on(*VPCS, **DENIED)),
    "subnets_denied": full(subnets=on(*SUBNETS, **DENIED)),
    "peerings_denied": full(peerings=on(*PEERINGS, **DENIED)),
    "endpoints_denied": full(endpoints=on(*ENDPOINTS, **DENIED)),
    "tables_denied": full(tables=on(*TABLES, **DENIED)),
    "igws_denied": full(igws=on(*IGWS, **DENIED)),
    "nats_denied": full(nats=on(*NATS, **DENIED)),
    "later_page_fails": full(tables=on(*TABLES, {"RouteTables": []}, error="RequestLimitExceeded", on_page=1)),
    "all_denied": case(*(on(*op, **DENIED) for op in LISTS)),
}
