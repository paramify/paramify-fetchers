"""aws_client_vpn_endpoints reports each Client VPN endpoint's split tunnel, associations, rules and routes.

The test runs the real fetcher against a fake AWS that answers with raw EC2
responses and refuses a field that the EC2 model does not have. That is what makes
`test_a_mutual_tls_endpoint_reports_its_client_root_certificate` and
`test_the_self_service_portal_url_is_read` real checks rather than restatements
of the fixture.

A failed per-endpoint call reads null, never an empty list, and the run still
writes the evidence file. An unread endpoint list writes
`results.client_vpn_endpoints: null`, which no endpoint-free account can produce.
No endpoints is a successful empty result. results.summary counts the rules and
routes, and a count over a list that was not read is null, not 0.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

pytest.importorskip("boto3")

from tests import aws_parity  # noqa: E402
from tests.aws_fake import on  # noqa: E402


def _raw_endpoint(eid, name, split, auth, *, portal_url=None):
    """A DescribeClientVpnEndpoints member, shaped like the EC2 model."""
    ep = {
        "ClientVpnEndpointId": eid,
        "Description": "remote access",
        "Status": {"Code": "available"},
        "DnsName": eid + ".example.vpn",
        "ClientCidrBlock": "10.1.0.0/22",
        "DnsServers": ["10.0.0.2"],
        "SplitTunnel": split,
        "VpnProtocol": "openvpn",
        "TransportProtocol": "udp",
        "VpnPort": 443,
        "ServerCertificateArn": "arn:aws:acm:us-gov-west-1:111122223333:certificate/server",
        "AuthenticationOptions": auth,
        "ConnectionLogOptions": {
            "Enabled": True, "CloudwatchLogGroup": "vpn", "CloudwatchLogStream": "connections",
        },
        "SecurityGroupIds": ["sg-1"],
        "VpcId": "vpc-1",
        "ClientConnectOptions": {"Enabled": False},
        "SessionTimeoutHours": 24,
        "DisconnectOnSessionTimeout": True,
        "ClientRouteEnforcementOptions": {"Enforced": True},
    }
    if name is not None:
        ep["Tags"] = [{"Key": "Name", "Value": name}]
    if portal_url is not None:
        ep["SelfServicePortalUrl"] = portal_url
    return ep


FEDERATED = [{
    "Type": "federated-authentication",
    "FederatedAuthentication": {
        "SamlProviderArn": "arn:aws:iam::111122223333:saml-provider/Example",
    },
}]
# The response carries ClientRootCertificateChain; ClientRootCertificateChainArn
# exists only on the Create/Modify *request*.
CERT_CHAIN_ARN = "arn:aws:acm:us-gov-west-1:111122223333:certificate/client-root"
MUTUAL_TLS = [{
    "Type": "certificate-authentication",
    "MutualAuthentication": {"ClientRootCertificateChain": CERT_CHAIN_ARN},
}]
PORTAL_URL = "https://self-service.clientvpn.amazonaws.com/endpoints/cvpn-endpoint-pre"

# Keyed by service, operation and the endpoint the call is for.
RESPONSES = {
    "ec2 describe-client-vpn-endpoints": {"ClientVpnEndpoints": [
        _raw_endpoint("cvpn-endpoint-pre", "pre-vpn", True, FEDERATED, portal_url=PORTAL_URL),
        _raw_endpoint("cvpn-endpoint-prod", None, False, FEDERATED),
        _raw_endpoint("cvpn-endpoint-mtls", "mtls-vpn", False, MUTUAL_TLS),
    ]},
    "ec2 describe-client-vpn-target-networks cvpn-endpoint-pre": {"ClientVpnTargetNetworks": [
        {"AssociationId": "cvpn-assoc-1", "VpcId": "vpc-1", "TargetNetworkId": "subnet-a",
         "Status": {"Code": "associated"}, "SecurityGroups": ["sg-1"]},
    ]},
    "ec2 describe-client-vpn-target-networks cvpn-endpoint-prod": {"ClientVpnTargetNetworks": []},
    "ec2 describe-client-vpn-target-networks cvpn-endpoint-mtls": {"ClientVpnTargetNetworks": []},
    "ec2 describe-client-vpn-authorization-rules cvpn-endpoint-pre": {"AuthorizationRules": [
        {"DestinationCidr": "10.0.0.0/16", "AccessAll": False, "GroupId": "group-eng",
         "Description": "engineering", "Status": {"Code": "active"}},
        {"DestinationCidr": "10.2.0.0/16", "AccessAll": True,
         "Description": "everyone", "Status": {"Code": "active"}},
    ]},
    "ec2 describe-client-vpn-authorization-rules cvpn-endpoint-prod": {"AuthorizationRules": []},
    "ec2 describe-client-vpn-authorization-rules cvpn-endpoint-mtls": {"AuthorizationRules": []},
    "ec2 describe-client-vpn-routes cvpn-endpoint-pre": {"Routes": [
        {"DestinationCidr": "10.0.0.0/16", "TargetSubnet": "subnet-a", "Origin": "add-route",
         "Type": "Nat", "Status": {"Code": "active"}, "Description": "app"},
    ]},
    "ec2 describe-client-vpn-routes cvpn-endpoint-prod": {"Routes": []},
    "ec2 describe-client-vpn-routes cvpn-endpoint-mtls": {"Routes": []},
}


def _run(tmp_path: Path, responses: dict) -> tuple[dict, dict]:
    """A call with no answer in `responses` is denied."""
    rules = []
    for call, answer in responses.items():
        service, command, *endpoint = call.split()
        rules.append(on(service, command.replace("-", "_"), answer,
                        when={"ClientVpnEndpointId": endpoint[0]} if endpoint else None))
    run = aws_parity.run_python("client_vpn_endpoints", aws_parity.case(*rules), tmp_path)
    ((name, evidence),) = run["files"].items()
    assert name == "aws_client_vpn_endpoints_ambient_us-gov-west-1.json"
    return run, evidence


def test_each_endpoint_reports_split_tunnel_associations_rules_and_routes(tmp_path):
    r, doc = _run(tmp_path, RESPONSES)
    assert r["exit"] == 0, r["stderr"]
    by_id = {e["Id"]: e for e in doc["results"]["client_vpn_endpoints"]}

    pre = by_id["cvpn-endpoint-pre"]
    assert pre["Name"] == "pre-vpn" and pre["SplitTunnel"] is True
    assert pre["Status"] == "available"
    assert pre["TargetNetworks"] == [{
        "AssociationId": "cvpn-assoc-1", "VpcId": "vpc-1", "SubnetId": "subnet-a",
        "Status": "associated", "SecurityGroupIds": ["sg-1"],
    }]
    assert pre["AuthorizationRules"][0]["AccessGroupId"] == "group-eng"
    assert pre["AuthorizationRules"][1]["AuthorizeAllGroups"] is True
    assert pre["AuthorizationRules"][1]["AccessGroupId"] is None
    assert pre["Routes"][0]["Origin"] == "add-route"
    assert pre["Authentication"][0]["Type"] == "federated-authentication"
    assert pre["ConnectionLogging"]["Enabled"] is True
    assert pre["RouteEnforcement"] is True

    prod = by_id["cvpn-endpoint-prod"]
    assert prod["Name"] == "" and prod["SplitTunnel"] is False
    assert prod["TargetNetworks"] == [] and prod["AuthorizationRules"] == [] and prod["Routes"] == []


def test_a_mutual_tls_endpoint_reports_its_client_root_certificate(tmp_path):
    """Guards the field name: MutualAuthentication carries ClientRootCertificateChain.

    ClientRootCertificateChainArn is the Create/Modify request's name for it.
    """
    r, doc = _run(tmp_path, RESPONSES)
    assert r["exit"] == 0, r["stderr"]
    mtls = next(e for e in doc["results"]["client_vpn_endpoints"] if e["Id"] == "cvpn-endpoint-mtls")
    option = mtls["Authentication"][0]
    assert option["Type"] == "certificate-authentication"
    assert option["ClientRootCertificateChain"] == CERT_CHAIN_ARN
    assert option["SamlProviderArn"] is None and option["DirectoryId"] is None


def test_the_self_service_portal_url_is_read(tmp_path):
    """Guards the field name: the response carries SelfServicePortalUrl, not SelfServicePortal."""
    r, doc = _run(tmp_path, RESPONSES)
    assert r["exit"] == 0, r["stderr"]
    by_id = {e["Id"]: e for e in doc["results"]["client_vpn_endpoints"]}
    assert by_id["cvpn-endpoint-pre"]["SelfServicePortalUrl"] == PORTAL_URL
    assert by_id["cvpn-endpoint-mtls"]["SelfServicePortalUrl"] is None


def test_no_endpoints_is_a_successful_empty_result(tmp_path):
    r, doc = _run(tmp_path, {"ec2 describe-client-vpn-endpoints": {"ClientVpnEndpoints": []}})
    assert r["exit"] == 0, r["stderr"]
    assert doc["results"]["client_vpn_endpoints"] == []
    summary = doc["results"]["summary"]
    assert summary["total_endpoints"] == 0 and summary["rules_to_any_destination"] == 0
    assert summary["endpoints_without_authorization_rules"] == 0 and summary["endpoints_with_unread_lists"] == 0


def test_a_failed_per_endpoint_call_reads_null_not_empty(tmp_path):
    responses = {k: v for k, v in RESPONSES.items()
                 if k != "ec2 describe-client-vpn-routes cvpn-endpoint-pre"}
    r, doc = _run(tmp_path, responses)
    assert r["exit"] == 1
    assert "describe-client-vpn-routes (cvpn-endpoint-pre) failed" in r["failure"]["error"]
    pre = next(e for e in doc["results"]["client_vpn_endpoints"] if e["Id"] == "cvpn-endpoint-pre")
    assert pre["Routes"] is None
    assert len(pre["AuthorizationRules"]) == 2
    prod = next(e for e in doc["results"]["client_vpn_endpoints"] if e["Id"] == "cvpn-endpoint-prod")
    assert prod["Routes"] == []
    summary = doc["results"]["summary"]
    assert summary["total_routes"] is None and summary["routes_to_any_destination"] is None
    assert summary["total_authorization_rules"] == 2 and summary["endpoints_without_authorization_rules"] == 2
    assert summary["endpoints_with_unread_lists"] == 1
    status = r["failure"]
    assert status["code"] == "not_authorized" and "cvpn-endpoint-pre" in status["error"]


def test_a_failed_endpoint_list_does_not_look_like_no_vpn(tmp_path):
    """An unread list reads null; only an account with no endpoints reads []."""
    r, doc = _run(tmp_path, {k: v for k, v in RESPONSES.items() if k != "ec2 describe-client-vpn-endpoints"})
    assert r["exit"] == 1
    assert doc["results"]["client_vpn_endpoints"] is None
    assert set(doc["results"]["summary"].values()) == {None}
    assert "describe-client-vpn-endpoints failed" in r["failure"]["error"]


def test_summary_counts_what_the_endpoints_open(tmp_path, assert_summary_documented):
    responses = json.loads(json.dumps(RESPONSES))
    responses["ec2 describe-client-vpn-authorization-rules cvpn-endpoint-mtls"]["AuthorizationRules"] = [
        {"DestinationCidr": "0.0.0.0/0", "AccessAll": True, "Status": {"Code": "active"}},
        {"DestinationCidr": "::/0", "AccessAll": False, "GroupId": "group-ops", "Status": {"Code": "revoking"}},
    ]
    responses["ec2 describe-client-vpn-routes cvpn-endpoint-mtls"]["Routes"] = [
        {"DestinationCidr": "0.0.0.0/0", "TargetSubnet": "subnet-b", "Origin": "add-route",
         "Type": "Nat", "Status": {"Code": "active"}},
    ]
    r, doc = _run(tmp_path, responses)
    assert r["exit"] == 0, r["stderr"]
    summary = doc["results"]["summary"]
    assert summary == {
        "total_endpoints": 3,
        "split_tunnel_endpoints": 1,
        "total_authorization_rules": 4,
        "rules_to_any_destination": 2,  # a revoking rule still counts
        "rules_authorizing_all_groups": 2,
        "endpoints_without_authorization_rules": 1,
        "total_routes": 2,
        "routes_to_any_destination": 1,
        "endpoints_with_unread_lists": 0,
    }
    assert_summary_documented("aws/client_vpn_endpoints", summary)


@pytest.mark.parametrize("unread", ["authorization-rules", "target-networks"])
def test_an_unread_list_is_not_counted_as_empty(tmp_path, unread):
    responses = {k: v for k, v in RESPONSES.items() if k != f"ec2 describe-client-vpn-{unread} cvpn-endpoint-prod"}
    r, doc = _run(tmp_path, responses)
    assert r["exit"] == 1
    summary = doc["results"]["summary"]
    assert summary["endpoints_with_unread_lists"] == 1
    if unread == "authorization-rules":
        # prod's rules are unknown, so whether it has none is unknown too.
        assert summary["endpoints_without_authorization_rules"] is None
        assert summary["rules_to_any_destination"] is None
    else:
        assert summary["endpoints_without_authorization_rules"] == 2
        assert summary["total_authorization_rules"] == 2
