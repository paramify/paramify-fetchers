from tests.aws_parity import case, on

ENDPOINTS, NETWORKS = ("ec2", "describe_client_vpn_endpoints"), ("ec2", "describe_client_vpn_target_networks")
RULES, ROUTES = ("ec2", "describe_client_vpn_authorization_rules"), ("ec2", "describe_client_vpn_routes")


def endpoint(ident: str, split: bool, **extra) -> dict:
    return {"ClientVpnEndpointId": ident, "Description": "é", "Status": {"Code": "available", "Message": ""}, "CreationTime": "2026-01-01",
            "DnsName": f"{ident}.example", "ClientCidrBlock": "10.1.0.0/22", "DnsServers": [], "SplitTunnel": split, "VpnProtocol": "openvpn",
            "TransportProtocol": "udp", "VpnPort": 443, "ServerCertificateArn": "arn:server", "VpcId": "vpc-1", "SecurityGroupIds": ["sg-1"],
            "ConnectionLogOptions": {"Enabled": False}, "ClientConnectOptions": {"Enabled": False, "Status": {"Code": "applied"}},
            "AuthenticationOptions": [], "Tags": [], **extra}


def authorization(cidr: str, everyone: bool, **extra) -> dict:
    return {"ClientVpnEndpointId": "e", "DestinationCidr": cidr, "AccessAll": everyone, "Status": {"Code": "active", "Message": "m"}, **extra}


def route(cidr: str, **extra) -> dict:
    return {"ClientVpnEndpointId": "e", "DestinationCidr": cidr, "TargetSubnet": "subnet-a", "Type": "Nat", "Origin": "associate",
            "Status": {"Code": "active"}, **extra}


def children(ident: str, networks: list, rules: list, routes: list) -> dict:
    """The per-endpoint answers of one endpoint; each argument is its pages."""
    when = {"ClientVpnEndpointId": ident}
    return {f"networks_{ident}": on(*NETWORKS, *({"ClientVpnTargetNetworks": p} for p in networks), when=when),
            f"rules_{ident}": on(*RULES, *({"AuthorizationRules": p} for p in rules), when=when),
            f"routes_{ident}": on(*ROUTES, *({"Routes": p} for p in routes), when=when)}


AUTHENTICATION = [
    {"Type": "certificate-authentication", "MutualAuthentication": {"ClientRootCertificateChain": "arn:root"}},
    {"Type": "directory-service-authentication", "ActiveDirectory": {"DirectoryId": "d-1"}},
    {"Type": "federated-authentication", "FederatedAuthentication": {"SamlProviderArn": "arn:saml", "SelfServiceSamlProviderArn": "arn:self"}}]
FULL = {
    "endpoints": on(*ENDPOINTS, {"ClientVpnEndpoints": [
        endpoint("vpn-b", True, AuthenticationOptions=AUTHENTICATION, Tags=[{"Key": "Env", "Value": "x"}, {"Key": "Name", "Value": "staff"}],
                 ConnectionLogOptions={"Enabled": True, "CloudwatchLogGroup": "g", "CloudwatchLogStream": "s"}, SessionTimeoutHours=24,
                 SelfServicePortalUrl="https://portal.example", ClientRouteEnforcementOptions={"Enforced": False}, DisconnectOnSessionTimeout=True,
                 ClientLoginBannerOptions={"Enabled": True})]}, {"ClientVpnEndpoints": [endpoint("vpn-a", False), {"ClientVpnEndpointId": "vpn-c"}]}),
    **children("vpn-b", [[{"AssociationId": "a-1", "VpcId": "vpc-1", "TargetNetworkId": "subnet-a", "Status": {"Code": "associated"}, "SecurityGroups": ["sg-1"]}],
                         [{"AssociationId": "a-2"}]],
               [[authorization("0.0.0.0/0", True), authorization("::/0", False, GroupId="g", Description="d", Status={"Code": "revoking"})],
                [authorization("10.0.0.0/8", True), {}]],
               [[route("0.0.0.0/0"), route("10.0.0.0/8", Description="d")], [route("::/0"), {}]]),
    **children("vpn-a", [[]], [[]], [[]]),
    **children("vpn-c", [[]], [[authorization("10.0.0.0/8", False)]], [[route("10.0.0.0/8")]]),
}


def full(**changed) -> dict:
    """The populated account, with some of its answers changed."""
    return case(*(FULL | {k.replace("vpn_", "vpn-"): v for k, v in changed.items()}).values())


B, DENIED = {"ClientVpnEndpointId": "vpn-b"}, {"error": "UnauthorizedOperation"}
ONE = on(*ENDPOINTS, {"ClientVpnEndpoints": [endpoint("vpn-b", False)]})
CASES = {
    "empty": case(on(*ENDPOINTS, {"ClientVpnEndpoints": []})),
    "no_list_in_answer": case(on(*ENDPOINTS, {})),
    "populated": full(),
    "answers_without_lists": case(ONE, on(*NETWORKS, {}), on(*RULES, {}), on(*ROUTES, {})),
    "endpoints_denied": case(on(*ENDPOINTS, **DENIED)),
    "networks_denied": full(networks_vpn_b=on(*NETWORKS, when=B, **DENIED)),
    "rules_denied": full(rules_vpn_b=on(*RULES, when=B, **DENIED)),
    "routes_denied": full(routes_vpn_b=on(*ROUTES, when=B, **DENIED)),
    "later_page_fails": full(routes_vpn_b=on(*ROUTES, {"Routes": [route("0.0.0.0/0")]}, when=B, error="RequestLimitExceeded", on_page=1)),
    "all_denied_below": case(ONE, *(on(*op, **DENIED) for op in (NETWORKS, RULES, ROUTES))),
}
