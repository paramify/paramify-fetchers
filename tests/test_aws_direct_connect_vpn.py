"""aws_direct_connect_vpn records Direct Connect and site-to-site VPN settings, and never their keys.

The fake `aws` below answers with raw responses shaped like the AWS models. It
pages a response when the rule gives a list of pages, and it applies the
fetcher's own `--query` with jmespath when jmespath is installed (it ships with
boto3 and the dev extra). With FAKE_AWS_IGNORE_QUERY set it passes the raw
response through, so the jq step is shown to drop the secrets on its own too.

A failed call reads null, never an empty list, and the run still writes the
evidence file and exits 1. No resources at all is a successful empty result. A
region with no Direct Connect endpoint is "unsupported", not a failure.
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
FETCHER = REPO_ROOT / "fetchers" / "aws" / "direct_connect_vpn" / "fetcher.sh"
HAS_JMESPATH = importlib.util.find_spec("jmespath") is not None

pytestmark = pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("jq")), reason="requires bash and jq"
)

# Rules are keyed "<service> <operation>", plus " <gateway id>" for the
# associations call and " <path>" for the SSM call. A rule is {"body": ...}, {"pages": [...]} or {"error": "..."};
# a page given as a string is that page's error. A key with no rule is refused.
FAKE_AWS = r"""#!@PYTHON@
import json, os, sys
args = sys.argv[1:]
with open(os.environ["FAKE_AWS_CALLS"], "a") as f:
    f.write(json.dumps(args) + "\n")
key = " ".join(args[:2])
if "--direct-connect-gateway-id" in args:
    key += " " + args[args.index("--direct-connect-gateway-id") + 1]
if "--path" in args:
    key += " " + args[args.index("--path") + 1]
rules = json.load(open(os.environ["FAKE_AWS_RESPONSES"]))
if key not in rules:
    sys.stderr.write("An error occurred (AccessDeniedException) when calling the operation: "
                     "User is not authorized to perform: " + key + "\n")
    sys.exit(254)
rule = rules[key]
if "error" in rule:
    sys.stderr.write(rule["error"] + "\n")
    sys.exit(rule.get("exit", 254))
if "pages" in rule:
    i = 0
    if "--next-token" in args:
        i = int(args[args.index("--next-token") + 1].split("-")[1])
    if isinstance(rule["pages"][i], str):
        sys.stderr.write(rule["pages"][i] + "\n")
        sys.exit(254)
    result = dict(rule["pages"][i])
    if i + 1 < len(rule["pages"]):
        result["nextToken"] = "page-%d" % (i + 1)
else:
    result = rule["body"]
if "--query" in args and not os.environ.get("FAKE_AWS_IGNORE_QUERY"):
    import jmespath
    result = jmespath.search(args[args.index("--query") + 1], result)
out = json.dumps(result)
with open(os.environ["FAKE_AWS_STDOUT"], "a") as f:
    f.write(out + "\n")
print(out)
"""

PSK = "example-psk-Do-Not-Leak-0123456789"
BGP_KEY = "example-bgp-auth-key-Do-Not-Leak"
ROUTER_CONFIG = "neighbor 169.254.0.1 password " + BGP_KEY


def _denied(op: str) -> dict:
    return {"error": f"An error occurred (AccessDeniedException) when calling the {op} operation: "
                     f"User is not authorized to perform: directconnect:{op}"}


def _tunnel(ip: str) -> dict:
    return {
        "OutsideIpAddress": ip,
        "TunnelInsideCidr": "169.254.10.0/30",
        "PreSharedKey": PSK,
        "Phase1LifetimeSeconds": 28800,
        "Phase2LifetimeSeconds": 3600,
        "DpdTimeoutSeconds": 30,
        "DpdTimeoutAction": "restart",
        "IkeVersions": [{"Value": "ikev2"}],
        "Phase1EncryptionAlgorithms": [{"Value": "AES256-GCM-16"}],
        "Phase2EncryptionAlgorithms": [{"Value": "AES256-GCM-16"}],
        "Phase1IntegrityAlgorithms": [{"Value": "SHA2-384"}],
        "Phase2IntegrityAlgorithms": [{"Value": "SHA2-384"}],
        "Phase1DHGroupNumbers": [{"Value": 20}],
        "Phase2DHGroupNumbers": [{"Value": 20}],
        "StartupAction": "start",
        "LogOptions": {"CloudWatchLogOptions": {
            "LogEnabled": True, "LogOutputFormat": "json",
            "LogGroupArn": "arn:aws-us-gov:logs:us-gov-west-1:111111111111:log-group:example-vpn"}},
    }


VPN_CONNECTION = {
    "VpnConnectionId": "vpn-0example1",
    "State": "available",
    "Type": "ipsec.1",
    "Category": "VPN",
    "CustomerGatewayId": "cgw-0example1",
    "TransitGatewayId": "tgw-0example1",
    "CustomerGatewayConfiguration": "<vpn_connection><pre_shared_key>" + PSK + "</pre_shared_key></vpn_connection>",
    "PreSharedKeyArn": "arn:aws-us-gov:secretsmanager:us-gov-west-1:111111111111:secret:example-psk",
    "Options": {
        "StaticRoutesOnly": True,
        "EnableAcceleration": False,
        "TunnelInsideIpVersion": "ipv4",
        "OutsideIpAddressType": "PublicIpv4",
        "TunnelOptions": [
            _tunnel("192.0.2.10"),
            # A tunnel left at the AWS defaults returns no algorithm lists.
            {"OutsideIpAddress": "192.0.2.11", "TunnelInsideCidr": "169.254.11.0/30", "PreSharedKey": PSK},
        ],
    },
    "Routes": [{"DestinationCidrBlock": "10.20.0.0/16", "Source": "Static", "State": "available"}],
    "VgwTelemetry": [
        {"OutsideIpAddress": "192.0.2.10", "Status": "UP", "StatusMessage": "",
         "LastStatusChange": "2026-12-01T00:00:00+00:00", "AcceptedRouteCount": 1},
        {"OutsideIpAddress": "192.0.2.11", "Status": "DOWN", "StatusMessage": "",
         "LastStatusChange": "2026-12-01T00:00:00+00:00", "AcceptedRouteCount": 0},
    ],
    "Tags": [{"Key": "Name", "Value": "example-site-a"}],
}

CUSTOMER_GATEWAY = {
    "CustomerGatewayId": "cgw-0example1", "BgpAsn": "65000", "IpAddress": "192.0.2.1",
    "Type": "ipsec.1", "State": "available", "DeviceName": "example-router",
    "Tags": [{"Key": "Name", "Value": "example-cgw"}],
}


def _connection(cid: str, **extra) -> dict:
    return {
        "ownerAccount": "111111111111", "connectionId": cid, "connectionName": "example-" + cid,
        "connectionState": "available", "region": "us-gov-west-1", "location": "ExampleLoc1",
        "bandwidth": "10Gbps", "hasLogicalRedundancy": "yes", "macSecCapable": True,
        "encryptionMode": "must_encrypt", "portEncryptionStatus": "Encryption Up",
        "macSecKeys": [{"secretARN": "arn:aws-us-gov:secretsmanager:us-gov-west-1:111111111111:secret:example-cak",
                        "ckn": "0123456789abcdef", "state": "associated", "startOn": "2026-12-01"}],
    } | extra


LAG = {
    "lagId": "dxlag-example1", "lagName": "example-lag", "lagState": "available",
    "location": "ExampleLoc1", "region": "us-gov-west-1", "connectionsBandwidth": "10Gbps",
    "numberOfConnections": 2, "minimumLinks": 1, "ownerAccount": "111111111111",
    "connections": [{"connectionId": "dxcon-example2"}, {"connectionId": "dxcon-example3"}],
    "macSecCapable": True, "encryptionMode": "should_encrypt",
    "macSecKeys": [{"secretARN": "arn:aws-us-gov:secretsmanager:us-gov-west-1:111111111111:secret:example-lag",
                    "ckn": "fedcba9876543210", "state": "associating", "startOn": "2026-12-02"}],
}

VIF = {
    "ownerAccount": "111111111111", "virtualInterfaceId": "dxvif-example1",
    "virtualInterfaceName": "example-transit", "virtualInterfaceType": "transit",
    "virtualInterfaceState": "available", "vlan": 101, "connectionId": "dxcon-example1",
    "asn": 65001, "amazonSideAsn": 64512, "authKey": BGP_KEY, "addressFamily": "ipv4",
    "customerRouterConfig": ROUTER_CONFIG, "mtu": 8500, "jumboFrameCapable": True,
    "directConnectGatewayId": "dxgw-example1", "region": "us-gov-west-1", "location": "ExampleLoc1",
    "routeFilterPrefixes": [], "siteLinkEnabled": False,
    "bgpPeers": [{"bgpPeerId": "dxpeer-example1", "asn": 65001, "authKey": BGP_KEY,
                  "addressFamily": "ipv4", "bgpPeerState": "available", "bgpStatus": "up"}],
}

GATEWAY = {
    "directConnectGatewayId": "dxgw-example1", "directConnectGatewayName": "example-dxgw",
    "amazonSideAsn": 64512, "ownerAccount": "111111111111", "directConnectGatewayState": "available",
}

ASSOCIATION = {
    "directConnectGatewayId": "dxgw-example1", "associationState": "associated",
    "associationId": "example-assoc-1",
    "associatedGateway": {"id": "tgw-0example1", "type": "transitGateway",
                          "ownerAccount": "111111111111", "region": "us-gov-west-1"},
    "allowedPrefixesToDirectConnectGateway": [{"cidr": "10.0.0.0/16"}],
}


def _responses() -> dict:
    return {
        "sts get-caller-identity": {"body": {"Account": "111111111111",
                                             "Arn": "arn:aws-us-gov:iam::111111111111:role/example-reader"}},
        "ec2 describe-vpn-connections": {"body": {"VpnConnections": [VPN_CONNECTION]}},
        "ec2 describe-customer-gateways": {"body": {"CustomerGateways": [CUSTOMER_GATEWAY]}},
        "directconnect describe-connections": {"body": {"connections": [_connection("dxcon-example1")]}},
        "directconnect describe-lags": {"body": {"lags": [LAG]}},
        "directconnect describe-virtual-interfaces": {"body": {"virtualInterfaces": [VIF]}},
        "directconnect describe-direct-connect-gateways": {"body": {"directConnectGateways": [GATEWAY]}},
        "directconnect describe-direct-connect-gateway-associations dxgw-example1":
            {"body": {"directConnectGatewayAssociations": [ASSOCIATION]}},
    }


def _empty() -> dict:
    r = _responses()
    r["ec2 describe-vpn-connections"] = {"body": {"VpnConnections": []}}
    r["ec2 describe-customer-gateways"] = {"body": {"CustomerGateways": []}}
    r["directconnect describe-connections"] = {"body": {"connections": []}}
    r["directconnect describe-lags"] = {"body": {"lags": []}}
    r["directconnect describe-virtual-interfaces"] = {"body": {"virtualInterfaces": []}}
    r["directconnect describe-direct-connect-gateways"] = {"body": {"directConnectGateways": []}}
    del r["directconnect describe-direct-connect-gateway-associations dxgw-example1"]
    return r


class Run:
    def __init__(self, proc, path, text, calls, stdout, status):
        self.proc, self.path, self.text, self.calls, self.stdout, self.status = proc, path, text, calls, stdout, status
        self.doc = json.loads(text)
        self.summary = self.doc["summary"]
        self.metadata = self.doc["metadata"]
        self.dx = self.doc["direct_connect"]
        self.vpn = self.doc["site_to_site_vpn"]


def _run(tmp_path: Path, responses: dict, *, ignore_query: bool = False, region: str = "us-gov-west-1") -> Run:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    exe = bin_dir / "aws"
    exe.write_text(FAKE_AWS.replace("@PYTHON@", sys.executable))
    exe.chmod(0o755)
    resp_file = tmp_path / "responses.json"
    resp_file.write_text(json.dumps(responses))
    calls, stdout = tmp_path / "calls.log", tmp_path / "stdout.log"
    calls.touch()
    stdout.touch()
    evidence = tmp_path / "evidence"
    status = tmp_path / "status.json"
    env = {k: v for k, v in os.environ.items() if not k.startswith("AWS_")} | {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "FAKE_AWS_RESPONSES": str(resp_file),
        "FAKE_AWS_CALLS": str(calls),
        "FAKE_AWS_STDOUT": str(stdout),
        "EVIDENCE_DIR": str(evidence),
        "FETCHER_STATUS_FILE": str(status),
        "AWS_DEFAULT_REGION": region,
    }
    if ignore_query or not HAS_JMESPATH:
        env["FAKE_AWS_IGNORE_QUERY"] = "1"
    proc = subprocess.run(["bash", str(FETCHER)], cwd=tmp_path, env=env, capture_output=True, text=True)
    (out,) = evidence.glob("*.json")
    return Run(proc, out, out.read_text(), [json.loads(c) for c in calls.read_text().splitlines()],
               stdout.read_text(), json.loads(status.read_text()) if status.exists() else None)


def test_records_direct_connect_and_vpn_settings(tmp_path):
    run = _run(tmp_path, _responses())
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.path.name == "aws_direct_connect_vpn_ambient_us-gov-west-1.json"
    assert run.metadata["partial_failure"] is False and run.metadata["api_failures"] == []
    assert run.summary == {
        "direct_connect_status": "collected", "connections": 1, "lags": 1, "virtual_interfaces": 1,
        "direct_connect_gateways": 1, "direct_connect_gateway_associations": 1,
        "vpn_connections": 1, "vpn_tunnels": 2, "customer_gateways": 1,
    }

    (conn,) = run.dx["connections"]
    assert conn["encryption_mode"] == "must_encrypt" and conn["macsec_capable"] is True
    assert conn["port_encryption_status"] == "Encryption Up"
    assert conn["macsec_keys"] == [{"ckn": "0123456789abcdef", "state": "associated", "start_on": "2026-12-01"}]

    (lag,) = run.dx["lags"]
    assert lag["connection_ids"] == ["dxcon-example2", "dxcon-example3"]
    assert lag["encryption_mode"] == "should_encrypt" and lag["macsec_keys"][0]["state"] == "associating"

    (vif,) = run.dx["virtual_interfaces"]
    assert vif["type"] == "transit" and vif["vlan"] == 101 and vif["state"] == "available"
    assert vif["direct_connect_gateway_id"] == "dxgw-example1" and vif["virtual_gateway_id"] is None
    assert vif["address_family"] == "ipv4"
    assert vif["bgp_peers"] == [{"bgp_peer_id": "dxpeer-example1", "address_family": "ipv4", "asn": 65001,
                                 "bgp_peer_state": "available", "bgp_status": "up"}]

    (gw,) = run.dx["gateways"]
    assert gw["associations"] == [{
        "association_id": "example-assoc-1", "association_state": "associated",
        "associated_gateway_id": "tgw-0example1", "associated_gateway_type": "transitGateway",
        "associated_gateway_region": "us-gov-west-1", "associated_gateway_owner_account": "111111111111",
        "associated_core_network_id": None, "associated_core_network_owner_account": None,
        "allowed_prefixes": ["10.0.0.0/16"],
    }]

    (vpn,) = run.vpn["vpn_connections"]
    assert vpn["name"] == "example-site-a" and vpn["state"] == "available" and vpn["type"] == "ipsec.1"
    assert vpn["customer_gateway_id"] == "cgw-0example1" and vpn["transit_gateway_id"] == "tgw-0example1"
    assert vpn["vpn_gateway_id"] is None and vpn["vpn_concentrator_id"] is None
    assert vpn["static_routes_only"] is True
    assert vpn["pre_shared_key_in_secrets_manager"] is True
    assert vpn["routes"] == [{"destination_cidr_block": "10.20.0.0/16", "source": "Static", "state": "available"}]
    set_tunnel, default_tunnel = vpn["tunnels"]
    assert set_tunnel["ike_versions"] == ["ikev2"]
    assert set_tunnel["phase1_encryption_algorithms"] == ["AES256-GCM-16"]
    assert set_tunnel["phase2_integrity_algorithms"] == ["SHA2-384"]
    assert set_tunnel["phase1_dh_group_numbers"] == [20]
    assert set_tunnel["phase1_lifetime_seconds"] == 28800 and set_tunnel["dpd_timeout_action"] == "restart"
    assert set_tunnel["startup_action"] == "start" and set_tunnel["log_enabled"] is True
    assert default_tunnel["phase1_encryption_algorithms"] is None, "unset means the AWS defaults apply"
    assert default_tunnel["log_enabled"] is False
    assert [t["status"] for t in vpn["telemetry"]] == ["UP", "DOWN"]

    (cgw,) = run.vpn["customer_gateways"]
    assert cgw == {"customer_gateway_id": "cgw-0example1", "name": "example-cgw", "state": "available",
                   "type": "ipsec.1", "bgp_asn": "65000", "ip_address": "192.0.2.1",
                   "device_name": "example-router", "certificate_arn": None}


@pytest.mark.parametrize("ignore_query", [False, True], ids=["query-applied", "query-ignored"])
def test_pre_shared_keys_and_bgp_keys_never_reach_the_evidence(tmp_path, ignore_query):
    """Both layers drop the secrets: the CLI query, and the jq step if the query were bypassed."""
    run = _run(tmp_path, _responses(), ignore_query=ignore_query)
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.vpn["vpn_connections"][0]["tunnels"][0]["outside_ip_address"] == "192.0.2.10"
    for secret in (PSK, BGP_KEY, "PreSharedKey", "pre_shared_key>", "CustomerGatewayConfiguration",
                   "authKey", "customerRouterConfig", "secretARN", "example-cak"):
        assert secret not in run.text, f"{secret!r} reached the evidence"
        assert secret not in run.proc.stderr


@pytest.mark.skipif(not HAS_JMESPATH, reason="needs jmespath to apply the fetcher's --query")
def test_the_query_keeps_the_keys_inside_the_cli(tmp_path):
    """What the CLI hands the fetcher already has no pre-shared key or BGP key, so none reaches a temp file."""
    run = _run(tmp_path, _responses())
    assert run.proc.returncode == 0, run.proc.stderr
    assert PSK not in run.stdout and BGP_KEY not in run.stdout
    assert "192.0.2.10" in run.stdout and "dxpeer-example1" in run.stdout


def test_no_resources_is_a_successful_empty_result(tmp_path):
    run = _run(tmp_path, _empty())
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.summary == {
        "direct_connect_status": "collected", "connections": 0, "lags": 0, "virtual_interfaces": 0,
        "direct_connect_gateways": 0, "direct_connect_gateway_associations": 0,
        "vpn_connections": 0, "vpn_tunnels": 0, "customer_gateways": 0,
    }
    assert run.dx["connections"] == [] and run.dx["gateways"] == []
    assert run.vpn == {"vpn_connections": [], "customer_gateways": []}
    assert run.status is None
    assert not any("describe-direct-connect-gateway-associations" in c for call in run.calls for c in call)


def test_a_denied_call_reads_null_and_fails_the_run(tmp_path):
    responses = _responses()
    responses["directconnect describe-virtual-interfaces"] = _denied("DescribeVirtualInterfaces")
    responses["ec2 describe-customer-gateways"] = {
        "error": "An error occurred (UnauthorizedOperation) when calling the DescribeCustomerGateways "
                 "operation: You are not authorized to perform this operation."}
    run = _run(tmp_path, responses)
    assert run.proc.returncode == 1
    assert run.dx["virtual_interfaces"] is None and run.summary["virtual_interfaces"] is None
    assert run.vpn["customer_gateways"] is None and run.summary["customer_gateways"] is None
    assert run.summary["direct_connect_status"] == "failed"
    # What could be read is still written.
    assert run.summary["connections"] == 1 and run.summary["vpn_connections"] == 1
    assert len(run.dx["connections"]) == 1
    assert run.metadata["partial_failure"] is True
    ops = [f["operation"] for f in run.metadata["api_failures"]]
    assert ops == ["ec2:DescribeCustomerGateways", "directconnect:DescribeVirtualInterfaces"]
    assert all(f["type"] == "not_authorized" for f in run.metadata["api_failures"])
    assert run.status["code"] == "not_authorized"


def test_a_failed_association_call_reads_null_for_that_gateway(tmp_path):
    responses = _responses()
    responses["directconnect describe-direct-connect-gateways"] = {"body": {"directConnectGateways": [
        GATEWAY, GATEWAY | {"directConnectGatewayId": "dxgw-example2"}]}}
    run = _run(tmp_path, responses)
    assert run.proc.returncode == 1
    first, second = run.dx["gateways"]
    assert len(first["associations"]) == 1
    assert second["associations"] is None
    assert run.summary["direct_connect_gateway_associations"] is None
    assert run.metadata["api_failures"][0]["operation"] == "directconnect:DescribeDirectConnectGatewayAssociations"


def test_every_page_is_read(tmp_path):
    responses = _responses()
    responses["directconnect describe-connections"] = {"pages": [
        {"connections": [_connection("dxcon-example1")]},
        {"connections": [_connection("dxcon-example2")]},
        {"connections": [_connection("dxcon-example3")]},
    ]}
    responses["directconnect describe-virtual-interfaces"] = {"pages": [
        {"virtualInterfaces": [VIF]},
        {"virtualInterfaces": [VIF | {"virtualInterfaceId": "dxvif-example2", "virtualInterfaceType": "private",
                                      "directConnectGatewayId": None, "virtualGatewayId": "vgw-0example1"}]},
    ]}
    responses["directconnect describe-direct-connect-gateways"] = {"pages": [
        {"directConnectGateways": [GATEWAY]},
        {"directConnectGateways": [GATEWAY | {"directConnectGatewayId": "dxgw-example2"}]},
    ]}
    responses["directconnect describe-direct-connect-gateway-associations dxgw-example2"] = {"pages": [
        {"directConnectGatewayAssociations": [ASSOCIATION | {"associationId": "example-assoc-2"}]},
        {"directConnectGatewayAssociations": [ASSOCIATION | {"associationId": "example-assoc-3"}]},
    ]}
    run = _run(tmp_path, responses)
    assert run.proc.returncode == 0, run.proc.stderr
    assert [c["connection_id"] for c in run.dx["connections"]] == ["dxcon-example1", "dxcon-example2", "dxcon-example3"]
    assert [v["type"] for v in run.dx["virtual_interfaces"]] == ["transit", "private"]
    assert run.dx["virtual_interfaces"][1]["virtual_gateway_id"] == "vgw-0example1"
    assert [a["association_id"] for a in run.dx["gateways"][1]["associations"]] == ["example-assoc-2", "example-assoc-3"]
    assert run.summary["connections"] == 3 and run.summary["direct_connect_gateways"] == 2
    assert run.summary["direct_connect_gateway_associations"] == 3
    tokens = [c[c.index("--next-token") + 1] for c in run.calls if c[:2] == ["directconnect", "describe-connections"]
              and "--next-token" in c]
    assert tokens == ["page-1", "page-2"]


def test_a_failed_later_page_fails_the_whole_list(tmp_path):
    """A short list that looks complete is worse than none: the list reads null."""
    responses = _responses()
    responses["directconnect describe-lags"] = {"pages": [
        {"lags": [LAG]},
        "An error occurred (ThrottlingException) when calling the DescribeLags operation: Rate exceeded",
    ]}
    run = _run(tmp_path, responses)
    assert run.proc.returncode == 1
    assert run.dx["lags"] is None and run.summary["lags"] is None
    assert run.metadata["api_failures"][0]["operation"] == "directconnect:DescribeLags"
    assert run.status["code"] == "rate_limited"


def test_cloud_wan_and_concentrator_attachments_are_recorded(tmp_path):
    """A gateway association to a Cloud WAN core network, and a VPN connection on a VPN concentrator."""
    responses = _responses()
    responses["directconnect describe-direct-connect-gateway-associations dxgw-example1"] = {"body": {
        "directConnectGatewayAssociations": [{
            "directConnectGatewayId": "dxgw-example1", "associationState": "associated",
            "associationId": "example-assoc-cwan",
            "associatedCoreNetwork": {"id": "core-network-0example1", "ownerAccount": "222222222222",
                                      "attachmentId": "attachment-0example1"},
            "allowedPrefixesToDirectConnectGateway": []}]}}
    responses["ec2 describe-vpn-connections"] = {"body": {"VpnConnections": [
        {k: v for k, v in VPN_CONNECTION.items() if k != "TransitGatewayId"} | {"VpnConcentratorId": "vcn-0example1"}]}}
    run = _run(tmp_path, responses)
    assert run.proc.returncode == 0, run.proc.stderr
    (assoc,) = run.dx["gateways"][0]["associations"]
    assert assoc["associated_core_network_id"] == "core-network-0example1"
    assert assoc["associated_core_network_owner_account"] == "222222222222"
    assert assoc["associated_gateway_id"] is None and assoc["associated_gateway_type"] is None
    (vpn,) = run.vpn["vpn_connections"]
    assert vpn["vpn_concentrator_id"] == "vcn-0example1"
    assert vpn["transit_gateway_id"] is None and vpn["vpn_gateway_id"] is None


DX_REGIONS = "ssm get-parameters-by-path /aws/service/global-infrastructure/services/directconnect/regions"
OFFERED = ["us-gov-west-1", "us-gov-east-1", "us-east-1"]


def _offered(regions) -> dict:
    """The answer of the public SSM parameter that lists the regions that offer Direct Connect."""
    return {"body": {"Parameters": [
        {"Name": f"/aws/service/global-infrastructure/services/directconnect/regions/{r}", "Value": r}
        for r in regions]}}


def _no_endpoint(region: str) -> dict:
    return {"error": f'Could not connect to the endpoint URL: "https://directconnect.{region}.amazonaws.com/"'}


def test_a_region_without_direct_connect_is_unsupported_not_failed(tmp_path):
    """The public SSM region list confirms that the region does not offer Direct Connect."""
    responses = _responses()
    responses["directconnect describe-connections"] = _no_endpoint("us-example-1")
    responses[DX_REGIONS] = _offered(OFFERED)
    run = _run(tmp_path, responses, region="us-example-1")
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.summary["direct_connect_status"] == "unsupported" and run.dx["status"] == "unsupported"
    assert run.dx["connections"] is None and run.summary["connections"] is None
    assert run.metadata["partial_failure"] is False and run.metadata["api_failures"] == []
    assert run.summary["vpn_connections"] == 1, "the VPN half is still read"
    assert not any(c[0] == "directconnect" and c[1] != "describe-connections" for c in run.calls)
    assert run.status is None
    # The shared error log is restored with cp, not `head -n <count>`, which fails on macOS for 0.
    assert "head:" not in run.proc.stderr


def test_an_unsupported_region_keeps_the_cause_of_another_failure(tmp_path):
    """The endpoint error leaves the shared error log, so it does not become the cause of the EC2 failure."""
    responses = _responses()
    responses["ec2 describe-customer-gateways"] = {
        "error": "An error occurred (UnauthorizedOperation) when calling the DescribeCustomerGateways "
                 "operation: You are not authorized to perform this operation."}
    responses["directconnect describe-connections"] = _no_endpoint("us-example-1")
    responses[DX_REGIONS] = _offered(OFFERED)
    run = _run(tmp_path, responses, region="us-example-1")
    assert run.proc.returncode == 1
    assert run.summary["direct_connect_status"] == "unsupported"
    assert [f["operation"] for f in run.metadata["api_failures"]] == ["ec2:DescribeCustomerGateways"]
    assert run.status["code"] == "not_authorized"
    assert "directconnect." not in run.status["error"]


@pytest.mark.parametrize("regions", [
    _offered(OFFERED),
    # The region list could not be read, or came back empty: "not offered" is not confirmed.
    {"error": "An error occurred (AccessDeniedException) when calling the GetParametersByPath operation: "
              "User is not authorized to perform: ssm:GetParametersByPath"},
    _offered([]),
], ids=["region-offers-direct-connect", "region-list-denied", "region-list-empty"])
def test_a_blocked_direct_connect_endpoint_is_a_failure(tmp_path, regions):
    """A proxy or DNS rule can block the Direct Connect endpoint while EC2 answers."""
    responses = _responses()
    responses["directconnect describe-connections"] = _no_endpoint("us-east-1")
    responses[DX_REGIONS] = regions
    run = _run(tmp_path, responses, region="us-east-1")
    assert run.proc.returncode == 1
    assert run.summary["direct_connect_status"] == "failed"
    assert run.dx["connections"] is None
    assert [f["operation"] for f in run.metadata["api_failures"]] == ["directconnect:DescribeConnections"]
    assert run.metadata["api_failures"][0]["type"] == "target_unreachable"
    assert run.summary["vpn_connections"] == 1
    # The region list is not the cause, so its own error does not change the code.
    assert run.status["code"] == "target_unreachable"


def test_an_unreachable_region_is_a_failure_not_unsupported(tmp_path):
    """When EC2 cannot be reached either, the network is the problem, not Direct Connect."""
    unreachable = {"error": 'Could not connect to the endpoint URL: "https://example.amazonaws.com/"'}
    responses = _responses()
    responses["ec2 describe-vpn-connections"] = unreachable
    responses["ec2 describe-customer-gateways"] = unreachable
    responses["directconnect describe-connections"] = {
        "error": 'Could not connect to the endpoint URL: "https://directconnect.us-gov-west-1.amazonaws.com/"'}
    run = _run(tmp_path, responses)
    assert run.proc.returncode == 1
    assert run.summary["direct_connect_status"] == "failed"
    assert run.dx["connections"] is None and run.vpn["vpn_connections"] is None
    assert run.status["code"] == "target_unreachable"


def test_summary_fields_match_the_instructions(tmp_path, assert_summary_documented):
    run = _run(tmp_path, _responses())
    assert_summary_documented("aws/direct_connect_vpn", run.summary)
