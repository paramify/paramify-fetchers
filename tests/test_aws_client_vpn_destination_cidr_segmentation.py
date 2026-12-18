"""aws_client_vpn_destination_cidr_segmentation reports each Client VPN endpoint's authorization rules and routes.

The fetcher runs against a fake `aws` on PATH that applies the fetcher's own
`--query` with jmespath, so a query naming a field the raw EC2 response lacks
reads null here as it would against AWS.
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
FETCHER = REPO_ROOT / "fetchers" / "aws" / "client_vpn_destination_cidr_segmentation" / "fetcher.sh"

pytestmark = pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("jq") and importlib.util.find_spec("jmespath")),
    reason="requires bash, jq and jmespath (jmespath ships with boto3)",
)

FAKE_AWS = r"""#!@PYTHON@
import json, os, sys
import jmespath

args = sys.argv[1:]
key = " ".join(args[:2])
if "--client-vpn-endpoint-id" in args:
    key += " " + args[args.index("--client-vpn-endpoint-id") + 1]

responses = json.load(open(os.environ["FAKE_AWS_RESPONSES"]))
if key not in responses:
    sys.stderr.write("An error occurred (AccessDeniedException): not authorized to perform " + key + "\n")
    sys.exit(254)

result = responses[key]
if "--query" in args:
    result = jmespath.search(args[args.index("--query") + 1], result)
print(json.dumps(result))
"""


def _endpoint(eid, name, split):
    ep = {
        "ClientVpnEndpointId": eid,
        "Status": {"Code": "available"},
        "ClientCidrBlock": "10.1.0.0/22",
        "SplitTunnel": split,
        "VpcId": "vpc-1",
        "SecurityGroupIds": ["sg-1"],
    }
    if name is not None:
        ep["Tags"] = [{"Key": "Name", "Value": name}]
    return ep


RESPONSES = {
    "sts get-caller-identity": {"Account": "111122223333", "Arn": "arn:aws:iam::111122223333:role/test"},
    "ec2 describe-client-vpn-endpoints": {"ClientVpnEndpoints": [
        _endpoint("cvpn-endpoint-seg", "segmented", True),
        _endpoint("cvpn-endpoint-open", None, False),
        _endpoint("cvpn-endpoint-empty", "empty", True),
    ]},
    "ec2 describe-client-vpn-authorization-rules cvpn-endpoint-seg": {"AuthorizationRules": [
        {"DestinationCidr": "10.0.1.0/24", "AccessAll": False, "GroupId": "group-eng",
         "Description": "engineering", "Status": {"Code": "active"}},
        {"DestinationCidr": "10.0.2.0/24", "AccessAll": False, "GroupId": "group-ops",
         "Status": {"Code": "active"}},
    ]},
    "ec2 describe-client-vpn-authorization-rules cvpn-endpoint-open": {"AuthorizationRules": [
        {"DestinationCidr": "0.0.0.0/0", "AccessAll": True, "Status": {"Code": "active"}},
    ]},
    "ec2 describe-client-vpn-authorization-rules cvpn-endpoint-empty": {"AuthorizationRules": []},
    "ec2 describe-client-vpn-routes cvpn-endpoint-seg": {"Routes": [
        {"DestinationCidr": "10.0.0.0/16", "TargetSubnet": "subnet-a", "Origin": "associate",
         "Type": "Nat", "Status": {"Code": "active"}},
    ]},
    "ec2 describe-client-vpn-routes cvpn-endpoint-open": {"Routes": [
        {"DestinationCidr": "0.0.0.0/0", "TargetSubnet": "subnet-b", "Origin": "add-route",
         "Type": "Nat", "Status": {"Code": "active"}},
    ]},
    "ec2 describe-client-vpn-routes cvpn-endpoint-empty": {"Routes": []},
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
    assert out.name == "aws_client_vpn_destination_cidr_segmentation_ambient_us-east-1.json"
    return r, json.loads(out.read_text())


def test_each_endpoint_reports_its_rules_and_routes(tmp_path):
    r, doc = _run(tmp_path, RESPONSES)
    assert r.returncode == 0, r.stderr
    by_id = {e["Id"]: e for e in doc["results"]["client_vpn_endpoints"]}

    seg = by_id["cvpn-endpoint-seg"]
    assert seg["Name"] == "segmented" and seg["SplitTunnel"] is True
    assert seg["ClientCidrBlock"] == "10.1.0.0/22" and seg["VpcId"] == "vpc-1"
    assert seg["AuthorizationRules"][0] == {
        "DestinationCidr": "10.0.1.0/24", "AuthorizeAllGroups": False, "AccessGroupId": "group-eng",
        "Description": "engineering", "Status": "active",
    }
    assert seg["Routes"] == [{
        "DestinationCidr": "10.0.0.0/16", "TargetSubnet": "subnet-a", "Origin": "associate",
        "Type": "Nat", "Description": None, "Status": "active",
    }]

    open_ep = by_id["cvpn-endpoint-open"]
    assert open_ep["Name"] == ""
    assert open_ep["AuthorizationRules"][0]["AccessGroupId"] is None

    assert doc["results"]["summary"] == {
        "total_endpoints": 3,
        "split_tunnel_endpoints": 2,
        "total_authorization_rules": 3,
        "rules_to_any_destination": 1,
        "rules_authorizing_all_groups": 1,
        "endpoints_without_authorization_rules": 1,
        "total_routes": 2,
        "routes_to_any_destination": 1,
        "endpoints_with_unread_lists": 0,
    }


def test_no_endpoints_is_a_successful_empty_result(tmp_path):
    responses = {
        "sts get-caller-identity": RESPONSES["sts get-caller-identity"],
        "ec2 describe-client-vpn-endpoints": {"ClientVpnEndpoints": []},
    }
    r, doc = _run(tmp_path, responses)
    assert r.returncode == 0, r.stderr
    assert doc["results"]["client_vpn_endpoints"] == []
    assert doc["results"]["summary"]["total_endpoints"] == 0
    assert doc["results"]["summary"]["rules_to_any_destination"] == 0


def test_a_failed_per_endpoint_call_reads_null_not_empty(tmp_path):
    responses = {k: v for k, v in RESPONSES.items()
                 if k != "ec2 describe-client-vpn-authorization-rules cvpn-endpoint-open"}
    r, doc = _run(tmp_path, responses)
    assert r.returncode == 1
    assert "describe-client-vpn-authorization-rules (cvpn-endpoint-open) failed" in r.stderr
    by_id = {e["Id"]: e for e in doc["results"]["client_vpn_endpoints"]}
    assert by_id["cvpn-endpoint-open"]["AuthorizationRules"] is None
    assert by_id["cvpn-endpoint-open"]["Routes"] != []
    summary = doc["results"]["summary"]
    assert summary["rules_to_any_destination"] is None
    assert summary["routes_to_any_destination"] == 1
    assert summary["endpoints_with_unread_lists"] == 1
    status = json.loads((tmp_path / "status.json").read_text())
    assert status["code"] == "not_authorized" and "cvpn-endpoint-open" in status["error"]


def test_a_failed_endpoint_list_does_not_look_like_no_vpn(tmp_path):
    responses = {k: v for k, v in RESPONSES.items() if k != "ec2 describe-client-vpn-endpoints"}
    r, doc = _run(tmp_path, responses)
    assert r.returncode == 1
    assert doc["results"]["client_vpn_endpoints"] is None
    assert doc["results"]["summary"]["total_endpoints"] is None
    assert "describe-client-vpn-endpoints failed" in r.stderr
