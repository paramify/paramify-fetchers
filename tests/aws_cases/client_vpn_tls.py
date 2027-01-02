from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty"

OP = ("ec2", "describe_client_vpn_endpoints")
CERT = {"Type": "certificate-authentication", "MutualAuthentication": {"ClientRootCertificateChain": "arn:aws:acm:example"}}
SAML = {"Type": "federated-authentication", "FederatedAuthentication": {"SamlProviderArn": "arn:aws:iam::111122223333:saml-provider/idp"}}
AD = {"Type": "directory-service-authentication", "ActiveDirectory": {"DirectoryId": "d-1"}}


def vpn(ident: str, *auth: dict, **extra) -> dict:
    return {"ClientVpnEndpointId": ident, "AuthenticationOptions": list(auth), **extra}


FULL = {"Description": "Admin", "Status": {"Code": "available"}, "ServerCertificateArn": "arn:aws:acm:server",
        "ConnectionLogOptions": {"Enabled": True, "CloudwatchLogGroup": "vpn"}, "SplitTunnel": True, "TransportProtocol": "udp",
        "VpnProtocol": "openvpn", "DnsName": "*.cvpn-1.example.com", "CreationTime": "2026-01-01T00:00:00", "VpnPort": 443}
CASES = {
    "empty": case(on(*OP, {"ClientVpnEndpoints": []})),
    "populated": case(on(*OP, {"ClientVpnEndpoints": [vpn("cvpn-1", CERT, SAML, **FULL), vpn("cvpn-2", AD, SplitTunnel=False,
                                                          Description="", ConnectionLogOptions={"Enabled": False})]},
                              {"ClientVpnEndpoints": [vpn("cvpn-3", CERT, **FULL), vpn("cvpn-4"), {}]})),
    # Kept from the bash: the counts by type count options, so this endpoint counts twice.
    "one_type_twice": case(on(*OP, {"ClientVpnEndpoints": [vpn("cvpn-1", SAML, SAML)]})),
    "denied": case(on(*OP, error="UnauthorizedOperation")),
    "second_page_fails": case(on(*OP, {"ClientVpnEndpoints": [vpn("cvpn-1", CERT)]}, error="RequestLimitExceeded", on_page=1)),
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*OP, error="ExpiredToken")),
}
