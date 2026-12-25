"""aws_transit_gateway_routes reports each gateway's attachments and each route table's associations and routes.

The fetcher runs against a fake AWS that answers with raw EC2 responses and
refuses a field that the EC2 model does not have.
"""
from __future__ import annotations

from pathlib import Path

import pytest

pytest.importorskip("boto3")

import botocore.client  # noqa: E402

from tests import aws_parity  # noqa: E402
from tests.aws_fake import on  # noqa: E402

SPOKE_RTB = "tgw-rtb-spoke"
INSPECTION_RTB = "tgw-rtb-inspection"


def _attachment(att_id, name, owner, rtype, resource, rtb, state="available"):
    att = {
        "TransitGatewayAttachmentId": att_id,
        "TransitGatewayId": "tgw-1",
        "TransitGatewayOwnerId": "111122223333",
        "ResourceOwnerId": owner,
        "ResourceType": rtype,
        "ResourceId": resource,
        "State": state,
        "Tags": [{"Key": "Name", "Value": name}],
    }
    if rtb is not None:
        att["Association"] = {"TransitGatewayRouteTableId": rtb, "State": "associated"}
    return att


def _rtb(rtb_id, name, default):
    return {
        "TransitGatewayRouteTableId": rtb_id,
        "TransitGatewayId": "tgw-1",
        "State": "available",
        "DefaultAssociationRouteTable": default,
        "DefaultPropagationRouteTable": default,
        "Tags": [{"Key": "Env", "Value": "prod"}, {"Key": "Name", "Value": name}],
    }


def _assoc(att_id, rtype, resource):
    return {"TransitGatewayAttachmentId": att_id, "ResourceType": rtype,
            "ResourceId": resource, "State": "associated"}


# Keyed by service, operation and the gateway or route table the call is for.
RESPONSES = {
    "ec2 describe-transit-gateways": {"TransitGateways": [{
        "TransitGatewayId": "tgw-1", "TransitGatewayArn": "arn:aws:ec2:us-east-1:111122223333:transit-gateway/tgw-1",
        "Description": "hub", "State": "available", "OwnerId": "111122223333",
    }]},
    "ec2 describe-transit-gateway-attachments tgw-1": {"TransitGatewayAttachments": [
        _attachment("tgw-attach-a", "spoke-a", "222222222222", "vpc", "vpc-a", SPOKE_RTB),
        _attachment("tgw-attach-b", "spoke-b", "333333333333", "vpc", "vpc-b", SPOKE_RTB),
        _attachment("tgw-attach-insp", "inspection", "444444444444", "vpc", "vpc-insp", INSPECTION_RTB),
        _attachment("tgw-attach-vpn", "vpn", "111122223333", "vpn", "vpn-1", None),
        _attachment("tgw-attach-old", "old", "222222222222", "vpc", "vpc-old", None, state="deleted"),
    ]},
    "ec2 describe-transit-gateway-route-tables tgw-1": {"TransitGatewayRouteTables": [
        _rtb(SPOKE_RTB, "spoke-rt", True),
        _rtb(INSPECTION_RTB, "inspection-rt", False),
    ]},
    f"ec2 get-transit-gateway-route-table-associations {SPOKE_RTB}": {"Associations": [
        _assoc("tgw-attach-a", "vpc", "vpc-a"),
        _assoc("tgw-attach-b", "vpc", "vpc-b"),
    ]},
    f"ec2 get-transit-gateway-route-table-associations {INSPECTION_RTB}": {"Associations": [
        _assoc("tgw-attach-insp", "vpc", "vpc-insp"),
    ]},
    f"ec2 search-transit-gateway-routes {SPOKE_RTB}": {"Routes": [
        {"DestinationCidrBlock": "0.0.0.0/0", "Type": "static", "State": "active",
         "TransitGatewayAttachments": [{"TransitGatewayAttachmentId": "tgw-attach-insp"}]},
    ], "AdditionalRoutesAvailable": False},
    f"ec2 search-transit-gateway-routes {INSPECTION_RTB}": {"Routes": [
        {"DestinationCidrBlock": "10.1.0.0/16", "Type": "propagated", "State": "active"},
        {"DestinationCidrBlock": "10.2.0.0/16", "Type": "propagated", "State": "active"},
        {"DestinationCidrBlock": "10.9.0.0/16", "Type": "static", "State": "blackhole"},
    ], "AdditionalRoutesAvailable": False},
}


def _run(tmp_path: Path, responses: dict) -> tuple[dict, dict]:
    """A call with no answer in `responses` is denied."""
    rules = []
    for call, answer in responses.items():
        service, command, *of = call.split()
        when = {}
        if of and of[0].startswith("tgw-rtb-"):
            when = {"TransitGatewayRouteTableId": of[0]}
        elif of:
            when = {"Filters": [{"Name": "transit-gateway-id", "Values": of}]}
        rules.append(on(service, command.replace("-", "_"), answer, when=when))
    run = aws_parity.run_python("transit_gateway_routes", aws_parity.case(*rules, region="us-east-1"), tmp_path)
    ((name, evidence),) = run["files"].items()
    assert name == "aws_transit_gateway_routes_ambient_us-east-1.json"
    return run, evidence


def test_attachments_show_which_route_table_each_vpc_is_on(tmp_path):
    r, doc = _run(tmp_path, RESPONSES)
    assert r["exit"] == 0, r["stderr"]
    (tgw,) = doc["results"]["transit_gateways"]
    by_id = {a["TransitGatewayAttachmentId"]: a for a in tgw["attachments"]}
    assert by_id["tgw-attach-a"] == {
        "TransitGatewayAttachmentId": "tgw-attach-a", "Name": "spoke-a",
        "ResourceOwnerId": "222222222222", "ResourceType": "vpc", "ResourceId": "vpc-a",
        "State": "available", "AssociatedRouteTableId": SPOKE_RTB, "AssociationState": "associated",
    }
    assert by_id["tgw-attach-insp"]["AssociatedRouteTableId"] == INSPECTION_RTB
    assert by_id["tgw-attach-vpn"]["AssociatedRouteTableId"] is None
    assert by_id["tgw-attach-vpn"]["AssociationState"] is None


def test_route_tables_carry_their_name_and_associations(tmp_path):
    r, doc = _run(tmp_path, RESPONSES)
    assert r["exit"] == 0, r["stderr"]
    (tgw,) = doc["results"]["transit_gateways"]
    rts = {rt["TransitGatewayRouteTableId"]: rt for rt in tgw["route_tables"]}
    assert rts[SPOKE_RTB]["Name"] == "spoke-rt"
    assert rts[INSPECTION_RTB]["Name"] == "inspection-rt"
    assert [a["ResourceId"] for a in rts[SPOKE_RTB]["associations"]] == ["vpc-a", "vpc-b"]
    assert rts[INSPECTION_RTB]["associations"] == [_assoc("tgw-attach-insp", "vpc", "vpc-insp")]
    assert rts[SPOKE_RTB]["summary"] == {
        "total_associations": 2, "total_routes": 1, "static_routes": 1,
        "propagated_routes": 0, "blackhole_routes": 0,
    }
    assert rts[INSPECTION_RTB]["summary"]["blackhole_routes"] == 1


def test_summary_counts_attachments_and_associations(tmp_path):
    r, doc = _run(tmp_path, RESPONSES)
    assert r["exit"] == 0, r["stderr"]
    assert doc["results"]["summary"] == {
        "total_gateways": 1,
        "total_attachments": 5,
        "unassociated_attachments": 1,  # the VPN; the deleted attachment does not count
        "total_route_tables": 2,
        "total_associations": 3,
        "total_routes": 4,
        "static_routes": 2,
        "propagated_routes": 2,
        "blackhole_routes": 1,
    }


def test_a_failed_association_read_is_null_and_fails_the_run(tmp_path):
    responses = {k: v for k, v in RESPONSES.items()
                 if k != f"ec2 get-transit-gateway-route-table-associations {INSPECTION_RTB}"}
    r, doc = _run(tmp_path, responses)
    assert r["exit"] == 1
    (tgw,) = doc["results"]["transit_gateways"]
    rts = {rt["TransitGatewayRouteTableId"]: rt for rt in tgw["route_tables"]}
    assert rts[INSPECTION_RTB]["associations"] is None
    assert rts[INSPECTION_RTB]["summary"]["total_associations"] is None
    assert len(rts[SPOKE_RTB]["associations"]) == 2
    assert doc["results"]["summary"]["total_associations"] is None
    status = r["failure"]
    assert status["code"] == "not_authorized" and INSPECTION_RTB in status["error"]


def test_a_failed_attachment_read_is_null_and_fails_the_run(tmp_path):
    responses = {k: v for k, v in RESPONSES.items() if k != "ec2 describe-transit-gateway-attachments tgw-1"}
    r, doc = _run(tmp_path, responses)
    assert r["exit"] == 1
    (tgw,) = doc["results"]["transit_gateways"]
    assert tgw["attachments"] is None
    assert doc["results"]["summary"]["total_attachments"] is None
    assert doc["results"]["summary"]["unassociated_attachments"] is None
    assert doc["results"]["summary"]["total_associations"] == 3


def test_a_gateway_whose_answers_have_no_lists_is_kept(tmp_path):
    """The bash version lost the gateway here, and passed."""
    r, doc = _run(tmp_path, RESPONSES | {"ec2 describe-transit-gateway-attachments tgw-1": {},
                                         f"ec2 search-transit-gateway-routes {SPOKE_RTB}": {},
                                         f"ec2 get-transit-gateway-route-table-associations {SPOKE_RTB}": {}})
    assert r["exit"] == 0, r["stderr"]
    (tgw,) = doc["results"]["transit_gateways"]
    assert tgw["attachments"] == [] and [
        (len(t["associations"]), len(t["routes"])) for t in tgw["route_tables"]] == [(0, 0), (1, 3)]
    assert doc["results"]["summary"]["total_attachments"] == 0
    assert doc["results"]["summary"]["total_associations"] == 1


def test_a_search_that_boto3_cannot_page_is_reported_as_truncated(tmp_path, monkeypatch):
    """An older boto3 has no paginator for the search: it answers the first 1000 routes and a flag."""
    can_paginate = botocore.client.BaseClient.can_paginate
    monkeypatch.setattr(botocore.client.BaseClient, "can_paginate", lambda client, operation: (
        operation != "search_transit_gateway_routes" and can_paginate(client, operation)))
    search = f"ec2 search-transit-gateway-routes {SPOKE_RTB}"
    r, doc = _run(tmp_path, RESPONSES | {search: RESPONSES[search] | {"AdditionalRoutesAvailable": True}})
    assert r["exit"] == 1
    assert r["failure"] == {"code": "partial_failure", "error": (
        f"1 AWS API failure(s); first: search-transit-gateway-routes ({SPOKE_RTB}) truncated at 1000 routes; "
        "AdditionalRoutesAvailable=true")}
    (tgw,) = doc["results"]["transit_gateways"]
    assert [t["routes_truncated"] for t in tgw["route_tables"]] == [True, False]
