#!/usr/bin/env python3
"""AWS transit gateway routes.

Each transit gateway in the account and region with its attachments, and its
route tables with the associations and the active and blackhole routes of each,
as evidence of network segmentation.

A list of attachments or associations whose call failed reads null, and so does
its count.

Output: $EVIDENCE_DIR/aws_transit_gateway_routes_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def name_tag(resource: Dict[str, Any]) -> Optional[str]:
    return next((tag.get("Value") for tag in resource.get("Tags") or [] if tag.get("Key") == "Name"), None)


def attachment_record(attachment: Dict[str, Any]) -> Dict[str, Any]:
    association = attachment.get("Association") or {}
    return {
        "TransitGatewayAttachmentId": attachment.get("TransitGatewayAttachmentId"),
        "Name": name_tag(attachment),
        # The attached resource can be in another account.
        "ResourceOwnerId": attachment.get("ResourceOwnerId"),
        "ResourceType": attachment.get("ResourceType"),
        "ResourceId": attachment.get("ResourceId"),
        "State": attachment.get("State"),
        "AssociatedRouteTableId": association.get("TransitGatewayRouteTableId"),
        "AssociationState": association.get("State"),
    }


def read_attachments(run: aws.Run, gateway_id: str) -> Optional[List[Dict[str, Any]]]:
    answer = run.call("ec2", "describe_transit_gateway_attachments",
                      Filters=[{"Name": "transit-gateway-id", "Values": [gateway_id]}],
                      label=f"aws ec2 describe-transit-gateway-attachments ({gateway_id}) failed")
    return None if answer is None else [attachment_record(a) for a in answer.get("TransitGatewayAttachments") or []]


def read_routes(run: aws.Run, ident: str) -> Tuple[List[Dict[str, Any]], bool]:
    """The routes, and whether AWS has more of them that it gives no token for. The pages are
    followed here because boto3's paginator drops AdditionalRoutesAvailable."""
    routes: List[Dict[str, Any]] = []
    token: Dict[str, str] = {}
    while True:
        # The search takes no request without a filter.
        page = run.call("ec2", "search_transit_gateway_routes", paginate=False, TransitGatewayRouteTableId=ident,
                        Filters=[{"Name": "state", "Values": ["active", "blackhole"]}],
                        label=f"aws ec2 search-transit-gateway-routes ({ident}) failed", **token)
        if page is None:
            return [], False
        routes += page.get("Routes") or []
        following = page.get("NextToken")
        if not following or following == token.get("NextToken"):
            return routes, bool(following or page.get("AdditionalRoutesAvailable"))
        token = {"NextToken": following}


def route_table_record(run: aws.Run, table: Dict[str, Any]) -> Dict[str, Any]:
    ident = table["TransitGatewayRouteTableId"]
    routes, truncated = read_routes(run, ident)
    answer = run.call("ec2", "get_transit_gateway_route_table_associations", TransitGatewayRouteTableId=ident,
                      label=f"aws ec2 get-transit-gateway-route-table-associations ({ident}) failed")
    if truncated:
        run.fail(f"search-transit-gateway-routes ({ident}) truncated at {len(routes)} routes; AdditionalRoutesAvailable=true")
    associations = None if answer is None else [
        {key: a.get(key) for key in ("TransitGatewayAttachmentId", "ResourceType", "ResourceId", "State")}
        for a in answer.get("Associations") or []]
    return {
        "TransitGatewayRouteTableId": ident,
        "Name": name_tag(table),
        "State": table.get("State"),
        "DefaultAssociationRouteTable": table.get("DefaultAssociationRouteTable"),
        "DefaultPropagationRouteTable": table.get("DefaultPropagationRouteTable"),
        "associations": associations,
        "routes_truncated": truncated,
        "routes": routes,
        "summary": {
            "total_associations": None if associations is None else len(associations),
            "total_routes": len(routes),
            "static_routes": sum(r.get("Type") == "static" for r in routes),
            "propagated_routes": sum(r.get("Type") == "propagated" for r in routes),
            "blackhole_routes": sum(r.get("State") == "blackhole" for r in routes),
        },
    }


def summarize(gateways: List[Dict[str, Any]]) -> Dict[str, Any]:
    lists = [g["attachments"] for g in gateways]
    attachments = None if None in lists else [a for attached in lists for a in attached]
    counts = [table["summary"] for g in gateways for table in g["route_tables"]]
    associations = [c["total_associations"] for c in counts]
    return {
        "total_gateways": len(gateways),
        "total_attachments": None if attachments is None else len(attachments),
        "unassociated_attachments": None if attachments is None else sum(
            a["State"] == "available" and a["AssociatedRouteTableId"] is None for a in attachments),
        "total_route_tables": len(counts),
        "total_associations": None if None in associations else sum(associations),
        **{key: sum(c[key] for c in counts)
           for key in ("total_routes", "static_routes", "propagated_routes", "blackhole_routes")},
    }


def collect(run: aws.Run) -> None:
    answer = run.call("ec2", "describe_transit_gateways") or {}
    gateways = []
    for gateway in answer.get("TransitGateways") or []:
        ident = gateway["TransitGatewayId"]
        listed = run.call("ec2", "describe_transit_gateway_route_tables",
                          Filters=[{"Name": "transit-gateway-id", "Values": [ident]}],
                          label=f"aws ec2 describe-transit-gateway-route-tables ({ident}) failed") or {}
        gateways.append({
            "TransitGatewayId": ident,
            "TransitGatewayArn": gateway.get("TransitGatewayArn"),
            "Description": gateway.get("Description"),
            "State": gateway.get("State"),
            "OwnerId": gateway.get("OwnerId"),
            "attachments": read_attachments(run, ident),
            "route_tables": [route_table_record(run, t) for t in listed.get("TransitGatewayRouteTables") or []],
        })
    run.results = {"transit_gateways": gateways, "summary": summarize(gateways)}


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_transit_gateway_routes", collect, results={"transit_gateways": [], "summary": {}}))
