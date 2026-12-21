"""aws_transit_gateway_routes reports each gateway's attachments and each route table's associations and routes.

The fetcher runs against a fake `aws` on PATH that answers with raw EC2
responses and applies the fetcher's own `--query` with jmespath, so a query
naming a field the response lacks reads null here as it would against AWS.
"""
from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
FETCHER = REPO_ROOT / "fetchers" / "aws" / "transit_gateway_routes" / "fetcher.sh"

pytestmark = [pytest.mark.shell_only, pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("jq") and importlib.util.find_spec("jmespath")),
    reason="requires bash, jq and jmespath",
)]

# Keyed by service, operation and the gateway or route table the call is for.
FAKE_AWS = r"""#!@PYTHON@
import json, os, sys
import jmespath

args = sys.argv[1:]
key = " ".join(args[:2])
if "--transit-gateway-route-table-id" in args:
    key += " " + args[args.index("--transit-gateway-route-table-id") + 1]
elif "--filters" in args and "transit-gateway-id" in args[args.index("--filters") + 1]:
    key += " " + args[args.index("--filters") + 1].split("Values=")[1]

responses = json.load(open(os.environ["FAKE_AWS_RESPONSES"]))
if key not in responses:
    sys.stderr.write("An error occurred (UnauthorizedOperation): not authorized to perform " + key + "\n")
    sys.exit(254)

result = responses[key]
if "--query" in args:
    result = jmespath.search(args[args.index("--query") + 1], result)
print(json.dumps(result))
"""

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


RESPONSES = {
    "sts get-caller-identity": {"Account": "111122223333", "Arn": "arn:aws:iam::111122223333:role/test"},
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


def _run(tmp_path: Path, responses: dict) -> tuple[subprocess.CompletedProcess, dict]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    exe = bin_dir / "aws"
    exe.write_text(FAKE_AWS.replace("@PYTHON@", sys.executable))
    exe.chmod(0o755)
    resp_file = tmp_path / "responses.json"
    resp_file.write_text(json.dumps(responses))
    evidence = tmp_path / "evidence"
    env = {k: v for k, v in os.environ.items() if not k.startswith("AWS_")} | {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "FAKE_AWS_RESPONSES": str(resp_file),
        "EVIDENCE_DIR": str(evidence),
        "FETCHER_STATUS_FILE": str(tmp_path / "status.json"),
        "AWS_DEFAULT_REGION": "us-east-1",
    }
    r = subprocess.run(["bash", str(FETCHER)], cwd=tmp_path, env=env, capture_output=True, text=True)
    (out,) = evidence.glob("*.json")
    assert out.name == "aws_transit_gateway_routes_ambient_us-east-1.json"
    return r, json.loads(out.read_text())


def test_attachments_show_which_route_table_each_vpc_is_on(tmp_path):
    r, doc = _run(tmp_path, RESPONSES)
    assert r.returncode == 0, r.stderr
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
    assert r.returncode == 0, r.stderr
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
    assert r.returncode == 0, r.stderr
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
    assert r.returncode == 1
    (tgw,) = doc["results"]["transit_gateways"]
    rts = {rt["TransitGatewayRouteTableId"]: rt for rt in tgw["route_tables"]}
    assert rts[INSPECTION_RTB]["associations"] is None
    assert rts[INSPECTION_RTB]["summary"]["total_associations"] is None
    assert len(rts[SPOKE_RTB]["associations"]) == 2
    assert doc["results"]["summary"]["total_associations"] is None
    status = json.loads((tmp_path / "status.json").read_text())
    assert status["code"] == "not_authorized" and INSPECTION_RTB in status["error"]


def test_a_failed_attachment_read_is_null_and_fails_the_run(tmp_path):
    responses = {k: v for k, v in RESPONSES.items() if k != "ec2 describe-transit-gateway-attachments tgw-1"}
    r, doc = _run(tmp_path, responses)
    assert r.returncode == 1
    (tgw,) = doc["results"]["transit_gateways"]
    assert tgw["attachments"] is None
    assert doc["results"]["summary"]["total_attachments"] is None
    assert doc["results"]["summary"]["unassociated_attachments"] is None
    assert doc["results"]["summary"]["total_associations"] == 3
