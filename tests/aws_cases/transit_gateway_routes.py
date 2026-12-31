from tests.aws_parity import case, on

SINCE_BASH = "a list of routes that AWS cut off without a page token is reported, and fails the run; what was not read is null, not empty"

GATEWAYS, TABLES = ("ec2", "describe_transit_gateways"), ("ec2", "describe_transit_gateway_route_tables")
ATTACHMENTS, ROUTES = ("ec2", "describe_transit_gateway_attachments"), ("ec2", "search_transit_gateway_routes")
ASSOCIATIONS = ("ec2", "get_transit_gateway_route_table_associations")


def named(name: str) -> list:
    return [{"Key": "Env", "Value": "x"}, {"Key": "Name", "Value": name}]


def of(gateway: str) -> dict:
    return {"Filters": [{"Name": "transit-gateway-id", "Values": [gateway]}]}


def table(ident: str, **extra) -> dict:
    return {"TransitGatewayRouteTableId": ident, "TransitGatewayId": "tgw", "State": "available", "Tags": named(f"n-{ident}"),
            "DefaultAssociationRouteTable": False, "DefaultPropagationRouteTable": True, **extra}


def attachment(ident: str, state: str = "available", route_table: str = "") -> dict:
    association = {"Association": {"TransitGatewayRouteTableId": route_table, "State": "associated"}} if route_table else {}
    return {"TransitGatewayAttachmentId": ident, "TransitGatewayId": "tgw", "ResourceOwnerId": "444455556666", "ResourceType": "vpc",
            "ResourceId": f"vpc-{ident}", "State": state, "Tags": named(ident), **association}


def route(cidr: str, kind: str, state: str = "active") -> dict:
    return {"DestinationCidrBlock": cidr, "Type": kind, "State": state,
            "TransitGatewayAttachments": [{"TransitGatewayAttachmentId": "a", "ResourceType": "vpc"}]}


def association(ident: str) -> dict:
    return {"TransitGatewayAttachmentId": ident, "ResourceType": "vpc", "ResourceId": f"vpc-{ident}", "State": "associated"}


def per_table(ident: str, routes: list, associations: list) -> list:
    when = {"TransitGatewayRouteTableId": ident}
    return [on(*ROUTES, {"Routes": routes, "AdditionalRoutesAvailable": False}, when=when),
            on(*ASSOCIATIONS, {"Associations": associations}, when=when)]


TGW_1 = {"TransitGatewayId": "tgw-1", "TransitGatewayArn": "arn:tgw-1", "Description": "hub é", "State": "available",
         "OwnerId": "111122223333", "Tags": named("hub"), "Options": {"AmazonSideAsn": 64512}}
FULL = {
    "gateways": on(*GATEWAYS, {"TransitGateways": [TGW_1]}, {"TransitGateways": [{"TransitGatewayId": "tgw-0", "Description": ""}]}),
    "tables": on(*TABLES, {"TransitGatewayRouteTables": [table("rtb-b")]}, {"TransitGatewayRouteTables": [table("rtb-a", Tags=[])]}, when=of("tgw-1")),
    "attachments": on(*ATTACHMENTS, {"TransitGatewayAttachments": [attachment("att-1", route_table="rtb-b"), attachment("att-2")]},
                      {"TransitGatewayAttachments": [attachment("att-3", "deleted"), attachment("att-4", route_table="rtb-a")]}, when=of("tgw-1")),
    "tables_0": on(*TABLES, {"TransitGatewayRouteTables": [table("rtb-c")]}, when=of("tgw-0")),
    "attachments_0": on(*ATTACHMENTS, {"TransitGatewayAttachments": []}, when=of("tgw-0")),
    "routes_b": on(*ROUTES, {"Routes": [route("0.0.0.0/0", "static"), route("10.0.0.0/8", "static", "blackhole")]},
                   {"Routes": [route("10.1.0.0/16", "propagated"), {"State": "blackhole"}]}, when={"TransitGatewayRouteTableId": "rtb-b"}),
    "associations_b": on(*ASSOCIATIONS, {"Associations": [association("att-1")]}, {"Associations": [association("att-9"), {}]},
                         when={"TransitGatewayRouteTableId": "rtb-b"}),
    "a": per_table("rtb-a", [route("10.4.0.0/16", "propagated")], [association("att-4")]),
    "c": per_table("rtb-c", [], []),
}


def full(**changed) -> dict:
    """The populated account, with some of its answers changed."""
    rules = []
    for answer in (FULL | changed).values():
        rules += answer if isinstance(answer, list) else [answer]
    return case(*rules)


DENIED = {"error": "UnauthorizedOperation"}
B = {"TransitGatewayRouteTableId": "rtb-b"}
CASES = {
    "empty": case(on(*GATEWAYS, {"TransitGateways": []})),
    "populated": full(),
    # Lists that AWS leaves out of its answer. When it leaves out one of the attachments, routes or associations, the
    # bash lost the gateway: tests/test_aws_transit_gateway_routes.py has those.
    "no_gateways_in_answer": case(on(*GATEWAYS, {})),
    "no_tables_in_answer": case(on(*GATEWAYS, {"TransitGateways": [TGW_1]}), on(*TABLES, {}), on(*ATTACHMENTS, {"TransitGatewayAttachments": [attachment("a")]})),
    # The CLI, and boto3's paginator, drop AdditionalRoutesAvailable from an answer that they page.
    "more_routes_without_a_token": full(routes_b=on(*ROUTES, {"Routes": [route("0.0.0.0/0", "static")], "AdditionalRoutesAvailable": True}, when=B)),
    "gateways_denied": case(on(*GATEWAYS, **DENIED)),
    "tables_denied": full(tables=on(*TABLES, when=of("tgw-1"), **DENIED)),
    "attachments_denied": full(attachments=on(*ATTACHMENTS, when=of("tgw-1"), **DENIED)),
    "routes_denied": full(routes_b=on(*ROUTES, when=B, **DENIED)),
    "associations_denied": full(associations_b=on(*ASSOCIATIONS, when=B, **DENIED)),
    "later_page_fails": full(routes_b=on(*ROUTES, {"Routes": [route("0.0.0.0/0", "static")]}, when=B, error="RequestLimitExceeded", on_page=1)),
    "all_denied_below": case(on(*GATEWAYS, {"TransitGateways": [TGW_1]}), on(*TABLES, {"TransitGatewayRouteTables": [table("rtb-b")]}),
                             *(on(*op, **DENIED) for op in (ATTACHMENTS, ROUTES, ASSOCIATIONS))),
}
