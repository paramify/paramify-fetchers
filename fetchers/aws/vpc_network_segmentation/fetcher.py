#!/usr/bin/env python3
"""AWS VPC network segmentation.

The VPCs, subnets, peering connections, endpoints, route tables, internet
gateways and NAT gateways of the account and region, and the route table each
subnet uses: the network's boundaries and the path that traffic takes.

`results` has one entry for each resource type. When a call fails, the entry of
RouteTables, InternetGateways, NatGateways or SubnetRouteTables has Items null,
so "could not read" never looks like "none"; the other types have no entry.

Output: $EVIDENCE_DIR/aws_vpc_network_segmentation_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

Items = List[Dict[str, Any]]

GATEWAY_TYPES = {"igw": "internet-gateway", "vgw": "virtual-private-gateway", "vpce": "vpc-endpoint"}
# The other fields that name a route's target, in the order they are looked at: an
# instance route also names its network interface.
TARGET_TYPES = {
    "NatGatewayId": "nat-gateway",
    "EgressOnlyInternetGatewayId": "egress-only-internet-gateway",
    "TransitGatewayId": "transit-gateway",
    "VpcPeeringConnectionId": "vpc-peering-connection",
    "InstanceId": "instance",
    "NetworkInterfaceId": "network-interface",
    "LocalGatewayId": "local-gateway",
    "CarrierGatewayId": "carrier-gateway",
    "CoreNetworkArn": "core-network",
    "OdbNetworkArn": "odb-network",
}
# Ids in a route that are not its target.
NOT_TARGETS = ("DestinationPrefixListId", "InstanceOwnerId")


def pick(item: Dict[str, Any], *keys: str) -> Dict[str, Any]:
    return {key: item.get(key) for key in keys}


def items(run: aws.Run, operation: str, key: str) -> Optional[Items]:
    """Every item of one describe call; None when it failed."""
    answer = run.call("ec2", operation)
    return None if answer is None else answer.get(key) or []


def peering_record(peering: Dict[str, Any]) -> Dict[str, Any]:
    requester, accepter = peering.get("RequesterVpcInfo") or {}, peering.get("AccepterVpcInfo") or {}
    return {
        "VpcPeeringConnectionId": peering.get("VpcPeeringConnectionId"),
        "Status": (peering.get("Status") or {}).get("Code"),
        "RequesterVpc": requester.get("VpcId"),
        "RequesterCidr": requester.get("CidrBlock"),
        "AccepterVpc": accepter.get("VpcId"),
        "AccepterCidr": accepter.get("CidrBlock"),
        "Tags": peering.get("Tags"),
    }


def route_target(route: Dict[str, Any]) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """The type and ID of a route's target. The third value is the AWS name of a
    target field this fetcher does not know: the type is then "other"."""
    gateway = route.get("GatewayId")
    if gateway == "local":
        return "local", gateway, None
    if gateway is not None:
        return GATEWAY_TYPES.get(gateway.split("-")[0], "other-gateway"), gateway, None
    for field, kind in TARGET_TYPES.items():
        if route.get(field) is not None:
            return kind, route[field], None
    for field, value in route.items():
        if value is not None and re.search("(Id|Arn)$", field) and field not in NOT_TARGETS:
            return "other", value, field
    return None, None, None


def route_record(route: Dict[str, Any], endpoint_types: Dict[str, Any]) -> Dict[str, Any]:
    kind, target, field = route_target(route)
    destinations = (route.get(f"Destination{form}") for form in ("CidrBlock", "Ipv6CidrBlock", "PrefixListId"))
    return {
        "Destination": next((d for d in destinations if d is not None), None),
        "TargetType": kind,
        "TargetId": target,
        # A firewall endpoint and an S3 gateway endpoint are both "vpce-" targets: this
        # tells them apart. Null when the endpoint is not in the VpcEndpoints entry.
        "TargetEndpointType": endpoint_types.get(target or "") if kind == "vpc-endpoint" else None,
        "TargetField": field,
        **pick(route, "State", "Origin"),
    }


def route_table_record(table: Dict[str, Any], endpoint_types: Dict[str, Any]) -> Dict[str, Any]:
    return {
        **pick(table, "RouteTableId", "VpcId", "OwnerId"),
        "Associations": [{
            **pick(a, "RouteTableAssociationId", "Main", "SubnetId", "GatewayId"),
            "State": (a.get("AssociationState") or {}).get("State"),
        } for a in table.get("Associations") or []],
        "Routes": [route_record(route, endpoint_types) for route in table.get("Routes") or []],
        "Tags": table.get("Tags"),
    }


def in_effect(association: Dict[str, Any]) -> bool:
    return association["State"] in (None, "associated", "associating")


def internet_gateway_record(gateway: Dict[str, Any], tables: Optional[Items]) -> Dict[str, Any]:
    """EdgeRouteTableIds is the route table that steers traffic arriving from the
    internet, for example to a firewall endpoint."""
    ident = gateway.get("InternetGatewayId")
    return {
        **pick(gateway, "InternetGatewayId", "OwnerId"),
        "Attachments": [pick(a, "VpcId", "State") for a in gateway.get("Attachments") or []],
        "EdgeRouteTableIds": None if tables is None else [
            table["RouteTableId"] for table in tables
            if any(a["GatewayId"] == ident and in_effect(a) for a in table["Associations"])],
        "Tags": gateway.get("Tags"),
    }


def subnet_route_tables(subnets: Items, tables: Items) -> Items:
    """The route table each subnet uses. AWS returns an association only when it is
    explicit; a subnet without one uses the main route table of its VPC."""
    explicit = {a["SubnetId"]: table for table in tables for a in table["Associations"]
                if a["SubnetId"] is not None and in_effect(a)}
    main = {table["VpcId"]: table for table in tables if any(a["Main"] is True for a in table["Associations"])}
    rows = []
    for subnet in subnets:
        own = explicit.get(subnet["SubnetId"])
        table = own or main.get(subnet["VpcId"])
        routes = table["Routes"] if table else []
        to_internet = [r for r in routes if r["TargetType"] == "internet-gateway"]
        rows.append({
            **pick(subnet, "SubnetId", "VpcId"),
            "RouteTableId": table["RouteTableId"] if table else None,
            # Null, like the fields below, when AWS returned neither table.
            "RouteTableSource": "explicit" if own else "main" if table else None,
            "DirectInternetGatewayRoute": any(r["State"] == "active" for r in to_internet) if table else None,
            "InternetGatewayRoutes": to_internet if table else None,
            "DefaultRoutes": [r for r in routes if r["Destination"] in ("0.0.0.0/0", "::/0")] if table else None,
        })
    return rows


def collect(run: aws.Run) -> None:
    def add(kind: str, entries: Optional[Items]) -> None:
        run.results.append({"ResourceType": kind, "Items": entries})

    vpcs = items(run, "describe_vpcs", "Vpcs")
    if vpcs is not None:
        add("Vpcs", [pick(v, "VpcId", "CidrBlock", "IsDefault", "State", "Tags") for v in vpcs])

    subnets = items(run, "describe_subnets", "Subnets")
    if subnets is not None:
        subnets = [pick(s, "SubnetId", "VpcId", "CidrBlock", "AvailabilityZone", "DefaultForAz",
                        "MapPublicIpOnLaunch", "Tags") for s in subnets]
        add("Subnets", subnets)

    peerings = items(run, "describe_vpc_peering_connections", "VpcPeeringConnections")
    if peerings is not None:
        add("VpcPeeringConnections", [peering_record(p) for p in peerings])

    endpoints = items(run, "describe_vpc_endpoints", "VpcEndpoints")
    if endpoints is not None:
        add("VpcEndpoints", [pick(e, "VpcEndpointId", "VpcId", "ServiceName", "VpcEndpointType", "State",
                                  "SubnetIds", "OwnerId", "Tags") for e in endpoints])

    tables = items(run, "describe_route_tables", "RouteTables")
    if tables is not None:
        endpoint_types = {e["VpcEndpointId"]: e.get("VpcEndpointType") for e in endpoints or []}
        tables = [route_table_record(table, endpoint_types) for table in tables]
    add("RouteTables", tables)

    gateways = items(run, "describe_internet_gateways", "InternetGateways")
    add("InternetGateways", None if gateways is None else [internet_gateway_record(g, tables) for g in gateways])

    # A private subnet often reaches the internet through a NAT gateway, so its path
    # continues at the subnet that holds the NAT gateway.
    nats = items(run, "describe_nat_gateways", "NatGateways")
    add("NatGateways", None if nats is None else [
        pick(n, "NatGatewayId", "VpcId", "SubnetId", "ConnectivityType", "AvailabilityMode", "RouteTableId",
             "State", "Tags") for n in nats])

    add("SubnetRouteTables", None if subnets is None or tables is None else subnet_route_tables(subnets, tables))


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_vpc_network_segmentation", collect, results=[]))
