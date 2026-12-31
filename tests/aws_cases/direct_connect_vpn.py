from tests.aws_parity import case, on

SINCE_BASH = "no space at the end of a message"

VPN, CGW = ("ec2", "describe_vpn_connections"), ("ec2", "describe_customer_gateways")
CONNECTIONS, LAGS, VIFS, GATEWAYS, ASSOCIATIONS = (("directconnect", f"describe_{name}") for name in (
    "connections", "lags", "virtual_interfaces", "direct_connect_gateways", "direct_connect_gateway_associations"))
REGIONS = ("ssm", "get_parameters_by_path")
SECRET = "arn:aws-us-gov:secretsmanager:us-gov-west-1:111122223333:secret:example"
ALGORITHMS = {f"Phase{n}{kind}": [{"Value": value}] for n in (1, 2) for kind, value in (
    ("EncryptionAlgorithms", "AES256-GCM-16"), ("IntegrityAlgorithms", "SHA2-384"), ("DHGroupNumbers", 20 + n))}

TUNNEL = {
    "OutsideIpAddress": "192.0.2.10", "TunnelInsideCidr": "169.254.10.0/30", "TunnelInsideIpv6Cidr": "fd00::/126",
    "PreSharedKey": "secret", "IkeVersions": [{"Value": "ikev1"}, {"Value": "ikev2"}], **ALGORITHMS,
    "Phase1LifetimeSeconds": 28800, "Phase2LifetimeSeconds": 3600, "RekeyMarginTimeSeconds": 540,
    "RekeyFuzzPercentage": 0, "ReplayWindowSize": 1024, "DpdTimeoutSeconds": 30, "DpdTimeoutAction": "restart",
    "StartupAction": "start", "EnableTunnelLifecycleControl": False,
    "LogOptions": {"CloudWatchLogOptions": {"LogEnabled": True, "LogGroupArn": "arn:logs", "LogOutputFormat": "json"}}}
VPN_FULL = {
    "VpnConnectionId": "vpn-1", "State": "available", "Type": "ipsec.1", "Category": "VPN", "CustomerGatewayId": "cgw-1",
    "VpnGatewayId": "vgw-1", "TransitGatewayId": "tgw-1", "VpnConcentratorId": "vcn-1", "CoreNetworkArn": "arn:core",
    "GatewayAssociationState": "associated", "PreSharedKeyArn": SECRET, "CustomerGatewayConfiguration": "<psk/>",
    "Options": {"StaticRoutesOnly": False, "EnableAcceleration": True, "LocalIpv4NetworkCidr": "10.0.0.0/8",
                "RemoteIpv4NetworkCidr": "0.0.0.0/0", "LocalIpv6NetworkCidr": "::/0", "RemoteIpv6NetworkCidr": "fd00::/8",
                "OutsideIpAddressType": "PublicIpv4", "TunnelInsideIpVersion": "ipv4",
                "TunnelOptions": [TUNNEL,
                                  {"OutsideIpAddress": "192.0.2.11", "IkeVersions": [],
                                   "LogOptions": {"CloudWatchLogOptions": {"LogEnabled": False}}},
                                  {"LogOptions": {}}]},
    "Routes": [{"DestinationCidrBlock": "10.20.0.0/16", "Source": "Static", "State": "available"}, {}],
    "VgwTelemetry": [{"OutsideIpAddress": "192.0.2.10", "Status": "UP", "StatusMessage": "",
                      "LastStatusChange": "2026-11-01T00:00:00.123+00:00", "AcceptedRouteCount": 0,
                      "CertificateArn": "arn:cert"}, {}],
    "Tags": [{"Key": "env", "Value": "x"}, {"Key": "Name", "Value": "site-é"}, {"Key": "Name", "Value": "second"}]}
CGW_FULL = {"CustomerGatewayId": "cgw-1", "BgpAsn": "65000", "BgpAsnExtended": "4200000000", "IpAddress": "192.0.2.1",
            "Type": "ipsec.1", "State": "available", "DeviceName": "router", "CertificateArn": "arn:cert",
            "Tags": [{"Key": "Name", "Value": ""}]}
KEYS = [{"secretARN": SECRET, "ckn": "0123", "state": "associated", "startOn": "2026-12-01"}, {"ckn": "4567"}]
CONNECTION = {
    "ownerAccount": "111122223333", "connectionId": "dxcon-1", "connectionName": "one", "connectionState": "available",
    "region": "us-gov-west-1", "location": "Loc1", "bandwidth": "10Gbps", "lagId": "dxlag-1", "partnerName": "partner",
    "providerName": "provider", "hasLogicalRedundancy": "yes", "macSecCapable": True, "encryptionMode": "must_encrypt",
    "portEncryptionStatus": "Encryption Up", "macSecKeys": KEYS}
LAG = {
    "lagId": "dxlag-1", "lagName": "lag", "lagState": "available", "location": "Loc1", "region": "us-gov-west-1",
    "connectionsBandwidth": "10Gbps", "numberOfConnections": 2, "minimumLinks": 0, "ownerAccount": "111122223333",
    "hasLogicalRedundancy": "no", "connections": [CONNECTION, {"connectionId": "dxcon-2"}, {}], "macSecCapable": False,
    "encryptionMode": "should_encrypt", "macSecKeys": KEYS}
VIF = {
    "ownerAccount": "111122223333", "virtualInterfaceId": "dxvif-1", "virtualInterfaceName": "vif",
    "virtualInterfaceType": "transit", "virtualInterfaceState": "available", "vlan": 101, "connectionId": "dxcon-1",
    "asn": 65001, "amazonSideAsn": 64512, "authKey": "secret", "addressFamily": "ipv4", "customerRouterConfig": "secret",
    "mtu": 8500, "jumboFrameCapable": True, "virtualGatewayId": "vgw-1", "directConnectGatewayId": "dxgw-1",
    "region": "us-gov-west-1", "location": "Loc1", "siteLinkEnabled": False,
    "routeFilterPrefixes": [{"cidr": "192.0.2.0/24"}, {}],
    "bgpPeers": [{"bgpPeerId": "peer-1", "asn": 65001, "authKey": "secret", "addressFamily": "ipv4",
                  "bgpPeerState": "available", "bgpStatus": "up"}, {"asn": 0, "asnLong": 4200000000}, {}]}
# asnLong is 0 here: a number, so it is kept.
VIF_LONG = {"virtualInterfaceId": "dxvif-2", "asn": 1, "asnLong": 0, "jumboFrameCapable": False, "siteLinkEnabled": True}
GATEWAY = {"directConnectGatewayId": "dxgw-1", "directConnectGatewayName": "gateway", "amazonSideAsn": 64512,
           "ownerAccount": "111122223333", "directConnectGatewayState": "available"}
GATEWAY_2, GATEWAY_3 = {"directConnectGatewayId": "dxgw-2"}, {"directConnectGatewayId": "dxgw-3"}
ASSOCIATION = {
    "directConnectGatewayId": "dxgw-1", "associationState": "associated", "associationId": "assoc-1",
    "associatedGateway": {"id": "tgw-1", "type": "transitGateway", "ownerAccount": "1", "region": "us-gov-west-1"},
    "virtualGatewayId": "ignored", "virtualGatewayRegion": "ignored", "virtualGatewayOwnerAccount": "ignored",
    "allowedPrefixesToDirectConnectGateway": [{"cidr": "10.0.0.0/16"}, {}]}
OLD_ASSOCIATION = {"associationId": "assoc-2", "virtualGatewayId": "vgw-1", "virtualGatewayRegion": "us-gov-east-1",
                   "virtualGatewayOwnerAccount": "2"}
CORE_ASSOCIATION = {"associationId": "assoc-3", "associatedCoreNetwork": {"id": "core-1", "ownerAccount": "3"}}


def of(gateway: str) -> dict:
    return {"when": {"directConnectGatewayId": gateway}}


NO_VPN = [on(*VPN, {"VpnConnections": []}), on(*CGW, {"CustomerGateways": []})]
NO_DX = [on(*CONNECTIONS, {"connections": []}), on(*LAGS, {"lags": []}), on(*VIFS, {"virtualInterfaces": []}),
         on(*GATEWAYS, {"directConnectGateways": []})]
SOME_VPN = [on(*VPN, {"VpnConnections": [VPN_FULL, {"VpnConnectionId": "vpn-2"}]}),
            on(*CGW, {"CustomerGateways": [CGW_FULL, {"CustomerGatewayId": "cgw-2", "BgpAsn": "65001", "Tags": []}]})]
SOME_DX = [
    on(*CONNECTIONS, {"connections": [CONNECTION]}, {"connections": [{"connectionId": "dxcon-2", "macSecKeys": []}]},
       {"connections": [{"connectionId": "dxcon-3", "macSecCapable": False}]}),
    on(*LAGS, {"lags": [LAG]}, {"lags": [{"lagId": "dxlag-2"}]}),
    on(*VIFS, {"virtualInterfaces": [VIF]}, {"virtualInterfaces": [VIF_LONG, {"virtualInterfaceId": "dxvif-3"}]}),
    on(*GATEWAYS, {"directConnectGateways": [GATEWAY]}, {"directConnectGateways": [GATEWAY_2, GATEWAY_3]}),
    on(*ASSOCIATIONS, {"directConnectGatewayAssociations": [ASSOCIATION]},
       {"directConnectGatewayAssociations": [OLD_ASSOCIATION, CORE_ASSOCIATION]}, **of("dxgw-1")),
    on(*ASSOCIATIONS, {"directConnectGatewayAssociations": []}, **of("dxgw-2")),
    on(*ASSOCIATIONS, {"directConnectGatewayAssociations": [{"associationId": "assoc-4"}]}, **of("dxgw-3"))]


def offered(*regions: str) -> dict:
    # Two pages, the wanted region on the last one.
    pages = [{"Parameters": [{"Name": f"/regions/{r}", "Value": r}]} for r in regions]
    return on(*REGIONS, *(pages or [{"Parameters": []}]))


def no_endpoint(*rules: dict, **extra) -> dict:
    return case(on(*CONNECTIONS, error="EndpointConnectionError"), *rules, **extra)


CASES = {
    "empty": case(*NO_VPN, *NO_DX),
    "populated": case(*SOME_VPN, *SOME_DX),
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), *NO_VPN, *NO_DX),
    "vpn_denied": case(on(*VPN, error="UnauthorizedOperation"), on(*CGW, error="RequestLimitExceeded"), *SOME_DX),
    "all_dx_denied": case(*SOME_VPN, *(on(*op, error="AccessDenied") for op in (CONNECTIONS, LAGS, VIFS, GATEWAYS))),
    "later_pages_fail": case(
        *NO_VPN, on(*CONNECTIONS, {"connections": [CONNECTION]}, error="ThrottlingException", on_page=1),
        on(*LAGS, {"lags": [LAG]}, error="ThrottlingException", on_page=1),
        on(*VIFS, {"virtualInterfaces": [VIF]}, error="DirectConnectServerException", on_page=1),
        on(*GATEWAYS, {"directConnectGateways": [GATEWAY]}, error="ThrottlingException", on_page=1)),
    "one_gateway_denied": case(*NO_VPN, *NO_DX[:3], *SOME_DX[3:5],
                               on(*ASSOCIATIONS, error="AccessDenied", **of("dxgw-2")), *SOME_DX[6:]),
    "one_list_denied": case(*NO_VPN, *NO_DX[:1], on(*LAGS, error="AccessDenied"), *NO_DX[2:]),
    "interfaces_denied": case(*NO_VPN, *NO_DX[:2], on(*VIFS, error="AccessDenied"), *NO_DX[3:]),
    # Direct Connect cannot be reached, and AWS's list of its regions says whether it is offered at all.
    "region_not_offered": no_endpoint(*SOME_VPN, offered("us-east-1", "us-gov-west-1"), region="us-example-1"),
    # The endpoint error must not name the cause of the other failure.
    "region_not_offered_other_failure": no_endpoint(*NO_VPN[:1], on(*CGW, error="InternalError"),
                                                    offered("us-east-1"), region="us-example-1"),
    "region_offered": no_endpoint(*SOME_VPN, *SOME_DX[1:], offered("us-east-1", "us-gov-west-1")),
    "region_list_denied": no_endpoint(*NO_VPN, *NO_DX[1:], on(*REGIONS, error="AccessDenied")),
    "region_list_empty": no_endpoint(*NO_VPN, *NO_DX[1:], offered()),
    "region_list_bare": no_endpoint(*NO_VPN, *NO_DX[1:], on(*REGIONS, {})),
    "unsupported_operation": case(*NO_VPN, on(*CONNECTIONS, error="UnsupportedOperation"), *NO_DX[1:],
                                  offered("us-east-1")),
    "not_available_in_region": case(*NO_VPN, on(*CONNECTIONS, error="DirectConnectClientException",
                                                message="Direct Connect is not currently available in this region"),
                                    *NO_DX[1:], offered("us-east-1")),
    # The fake answers page-0 with the token of page-0, so following it would never end.
    "page_token_repeats": case(*NO_VPN, *NO_DX[:1], on(*LAGS, {"lags": [LAG], "nextToken": "page-0"}), *NO_DX[2:]),
    "no_region": case(region=""),
}
