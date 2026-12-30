#!/usr/bin/env python3
"""AWS Direct Connect and site-to-site VPN.

Direct Connect connections, LAGs, virtual interfaces and gateways, and
site-to-site VPN connections and customer gateways, in one region. A list that
could not be read is null, never []. Every record is built from a fixed list of
fields, so pre-shared keys, the customer gateway configuration, BGP
authentication keys and MACsec secrets never reach the evidence.

Output: $EVIDENCE_DIR/aws_direct_connect_vpn_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Literal, Optional, Union

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

Row = Dict[str, Any]
Rows = Optional[List[Row]]

# What a failed Direct Connect call says when the region has no endpoint. A proxy or
# DNS rule that blocks only this endpoint gives the same text, so `not_offered` must confirm it.
NO_ENDPOINT = re.compile(
    r'Could not connect to the endpoint URL: "?https?://directconnect\.|'
    r"not (currently )?(supported|available) in (this|the) region|UnsupportedOperation|UnknownEndpoint", re.IGNORECASE)
ENDPOINT_REGION = re.compile(r"https://directconnect(?:-fips)?\.([a-z0-9-]*)\.amazonaws")
OFFERED_REGIONS = "/aws/service/global-infrastructure/services/directconnect/regions"

# Evidence field: the AWS field it is copied from.
CONNECTION = {
    "connection_id": "connectionId", "name": "connectionName", "state": "connectionState", "location": "location",
    "region": "region", "bandwidth": "bandwidth", "lag_id": "lagId", "partner_name": "partnerName",
    "provider_name": "providerName", "owner_account": "ownerAccount", "has_logical_redundancy": "hasLogicalRedundancy",
    "encryption_mode": "encryptionMode", "macsec_capable": "macSecCapable",
    "port_encryption_status": "portEncryptionStatus"}
LAG = {
    "lag_id": "lagId", "name": "lagName", "state": "lagState", "location": "location", "region": "region",
    "connections_bandwidth": "connectionsBandwidth", "number_of_connections": "numberOfConnections",
    "minimum_links": "minimumLinks", "owner_account": "ownerAccount", "has_logical_redundancy": "hasLogicalRedundancy"}
MACSEC_KEY = {"ckn": "ckn", "state": "state", "start_on": "startOn"}
INTERFACE = {
    "virtual_interface_id": "virtualInterfaceId", "name": "virtualInterfaceName", "type": "virtualInterfaceType",
    "state": "virtualInterfaceState", "vlan": "vlan", "connection_id": "connectionId",
    "virtual_gateway_id": "virtualGatewayId", "direct_connect_gateway_id": "directConnectGatewayId",
    "address_family": "addressFamily"}
INTERFACE_SETTINGS = {
    "amazon_side_asn": "amazonSideAsn", "mtu": "mtu", "jumbo_frame_capable": "jumboFrameCapable",
    "site_link_enabled": "siteLinkEnabled", "region": "region", "location": "location", "owner_account": "ownerAccount"}
GATEWAY = {
    "direct_connect_gateway_id": "directConnectGatewayId", "name": "directConnectGatewayName",
    "state": "directConnectGatewayState", "amazon_side_asn": "amazonSideAsn", "owner_account": "ownerAccount"}
VPN = {
    "state": "State", "type": "Type", "category": "Category", "customer_gateway_id": "CustomerGatewayId",
    "vpn_gateway_id": "VpnGatewayId", "transit_gateway_id": "TransitGatewayId",
    "vpn_concentrator_id": "VpnConcentratorId", "core_network_arn": "CoreNetworkArn",
    "gateway_association_state": "GatewayAssociationState"}
VPN_OPTIONS = {
    "static_routes_only": "StaticRoutesOnly", "enable_acceleration": "EnableAcceleration",
    "local_ipv4_network_cidr": "LocalIpv4NetworkCidr", "remote_ipv4_network_cidr": "RemoteIpv4NetworkCidr",
    "local_ipv6_network_cidr": "LocalIpv6NetworkCidr", "remote_ipv6_network_cidr": "RemoteIpv6NetworkCidr",
    "outside_ip_address_type": "OutsideIpAddressType", "tunnel_inside_ip_version": "TunnelInsideIpVersion"}
ROUTE = {"destination_cidr_block": "DestinationCidrBlock", "source": "Source", "state": "State"}
TUNNEL = {
    "outside_ip_address": "OutsideIpAddress", "tunnel_inside_cidr": "TunnelInsideCidr",
    "tunnel_inside_ipv6_cidr": "TunnelInsideIpv6Cidr"}
TUNNEL_ALGORITHMS = {
    "ike_versions": "IkeVersions",
    "phase1_encryption_algorithms": "Phase1EncryptionAlgorithms",
    "phase2_encryption_algorithms": "Phase2EncryptionAlgorithms",
    "phase1_integrity_algorithms": "Phase1IntegrityAlgorithms",
    "phase2_integrity_algorithms": "Phase2IntegrityAlgorithms",
    "phase1_dh_group_numbers": "Phase1DHGroupNumbers", "phase2_dh_group_numbers": "Phase2DHGroupNumbers"}
TUNNEL_TIMERS = {
    "phase1_lifetime_seconds": "Phase1LifetimeSeconds", "phase2_lifetime_seconds": "Phase2LifetimeSeconds",
    "rekey_margin_time_seconds": "RekeyMarginTimeSeconds", "rekey_fuzz_percentage": "RekeyFuzzPercentage",
    "replay_window_size": "ReplayWindowSize", "dpd_timeout_seconds": "DpdTimeoutSeconds",
    "dpd_timeout_action": "DpdTimeoutAction", "startup_action": "StartupAction"}
TELEMETRY = {
    "outside_ip_address": "OutsideIpAddress", "status": "Status", "status_message": "StatusMessage",
    "last_status_change": "LastStatusChange", "accepted_route_count": "AcceptedRouteCount"}


def copy(source: Row, fields: Dict[str, str]) -> Row:
    return {name: source.get(field) for name, field in fields.items()}


def copies(sources: Rows, fields: Dict[str, str]) -> List[Row]:
    return [copy(source, fields) for source in sources or []]


def first(*values: Any) -> Any:
    """The first value AWS sent; 0 and "" are values."""
    return next((value for value in values if value is not None), None)


def name_tag(resource: Row) -> Optional[str]:
    return next((tag.get("Value") for tag in resource.get("Tags") or [] if tag.get("Key") == "Name"), None)


def connection_record(connection: Row) -> Row:
    return {**copy(connection, CONNECTION), "macsec_keys": copies(connection.get("macSecKeys"), MACSEC_KEY)}


def lag_record(lag: Row) -> Row:
    return {
        **copy(lag, LAG),
        "connection_ids": [member.get("connectionId") for member in lag.get("connections") or []],
        "encryption_mode": lag.get("encryptionMode"),
        "macsec_capable": lag.get("macSecCapable"),
        "macsec_keys": copies(lag.get("macSecKeys"), MACSEC_KEY),
    }


def interface_record(interface: Row) -> Row:
    return {
        **copy(interface, INTERFACE),
        "asn": first(interface.get("asnLong"), interface.get("asn")),
        **copy(interface, INTERFACE_SETTINGS),
        "route_filter_prefixes": [prefix.get("cidr") for prefix in interface.get("routeFilterPrefixes") or []],
        "bgp_peers": [{
            "bgp_peer_id": peer.get("bgpPeerId"),
            "address_family": peer.get("addressFamily"),
            "asn": first(peer.get("asnLong"), peer.get("asn")),
            "bgp_peer_state": peer.get("bgpPeerState"),
            "bgp_status": peer.get("bgpStatus"),
        } for peer in interface.get("bgpPeers") or []],
    }


def association_record(association: Row) -> Row:
    gateway = association.get("associatedGateway") or {}
    core_network = association.get("associatedCoreNetwork") or {}
    return {
        "association_id": association.get("associationId"),
        "association_state": association.get("associationState"),
        "associated_gateway_id": first(gateway.get("id"), association.get("virtualGatewayId")),
        "associated_gateway_type": gateway.get("type"),
        "associated_gateway_region": first(gateway.get("region"), association.get("virtualGatewayRegion")),
        "associated_gateway_owner_account": first(gateway.get("ownerAccount"),
                                                  association.get("virtualGatewayOwnerAccount")),
        "associated_core_network_id": core_network.get("id"),
        "associated_core_network_owner_account": core_network.get("ownerAccount"),
        "allowed_prefixes": [prefix.get("cidr")
                             for prefix in association.get("allowedPrefixesToDirectConnectGateway") or []],
    }


def tunnel_record(tunnel: Row) -> Row:
    logs = (tunnel.get("LogOptions") or {}).get("CloudWatchLogOptions") or {}
    return {
        **copy(tunnel, TUNNEL),
        # null: the tunnel does not set the list, so the AWS default set applies.
        **{name: None if tunnel.get(field) is None else [item.get("Value") for item in tunnel[field]]
           for name, field in TUNNEL_ALGORITHMS.items()},
        **copy(tunnel, TUNNEL_TIMERS),
        "log_enabled": logs.get("LogEnabled") or False,
        "log_group_arn": logs.get("LogGroupArn"),
        "log_output_format": logs.get("LogOutputFormat"),
        "enable_tunnel_lifecycle_control": tunnel.get("EnableTunnelLifecycleControl"),
    }


def vpn_record(vpn: Row) -> Row:
    options = vpn.get("Options") or {}
    return {
        "vpn_connection_id": vpn.get("VpnConnectionId"),
        "name": name_tag(vpn),
        **copy(vpn, VPN),
        "pre_shared_key_in_secrets_manager": vpn.get("PreSharedKeyArn") is not None,
        **copy(options, VPN_OPTIONS),
        "routes": copies(vpn.get("Routes"), ROUTE),
        "tunnels": [tunnel_record(tunnel) for tunnel in options.get("TunnelOptions") or []],
        "telemetry": copies(vpn.get("VgwTelemetry"), TELEMETRY),
    }


def customer_gateway_record(gateway: Row) -> Row:
    return {
        "customer_gateway_id": gateway.get("CustomerGatewayId"),
        "name": name_tag(gateway),
        "state": gateway.get("State"),
        "type": gateway.get("Type"),
        "bgp_asn": first(gateway.get("BgpAsnExtended"), gateway.get("BgpAsn")),
        "ip_address": gateway.get("IpAddress"),
        "device_name": gateway.get("DeviceName"),
        "certificate_arn": gateway.get("CertificateArn"),
    }


def direct_connect_list(run: aws.Run, operation: str, key: str,
                        label: Union[str, None, Literal[False]] = None, **params: Any) -> Rows:
    """Every page of one list, or None when a page failed. boto3 has no paginator for
    three of these operations, so the token is followed here."""
    rows: List[Row] = []
    token = ""
    while True:
        page = run.call("directconnect", operation, label=label, paginate=False, **params, **({"nextToken": token} if token else {}))
        if page is None:
            return None
        if token and page.get("nextToken") == token:
            # The space at the end has always been in this evidence.
            run.error = "the same page token came back twice "
            if label is not False:
                run.fail(label or f"aws directconnect {operation.replace('_', '-')} failed")
            return None
        rows += page.get(key) or []
        token = page.get("nextToken") or ""
        if not token:
            return rows


def not_offered(run: aws.Run, region: str) -> bool:
    """True only when the public SSM list of the regions that offer Direct Connect was
    read, is not empty, and does not name `region`."""
    if not region:
        return False
    listed = run.call("ssm", "get_parameters_by_path", Path=OFFERED_REGIONS, label=False) or {}
    regions = [parameter.get("Value") for parameter in listed.get("Parameters") or []]
    return bool(regions) and region not in regions


def connections_or_unsupported(run: aws.Run) -> Union[Rows, Literal["unsupported"]]:
    before = len(run.errors)
    connections = direct_connect_list(run, "describe_connections", "connections", label=False)
    if connections is not None:
        return connections
    error, seen = run.error, len(run.errors)
    # The endpoint URL names the region that was used, also for an ambient region.
    named = ENDPOINT_REGION.search(error)
    region = (named[1] if named else "") or run.region
    if NO_ENDPOINT.search(error) and not_offered(run, region):
        # A fact about the region, not a failure: its error must not name the cause of another one.
        del run.errors[before:]
        run.logger.info("Direct Connect is not offered in region %s; its lists are not read", region)
        return "unsupported"
    # The region list lookup is not the cause either.
    del run.errors[seen:]
    run.fail("aws directconnect describe-connections failed", operation="directconnect:DescribeConnections",
             kind=aws.classify([error]), message=error)
    return None


def gateway_records(run: aws.Run) -> Rows:
    gateways = direct_connect_list(run, "describe_direct_connect_gateways", "directConnectGateways")
    if gateways is None:
        return None
    # The associations call needs a gateway id, so it is one call per gateway.
    records = []
    for gateway in gateways:
        ident = gateway["directConnectGatewayId"]
        associations = direct_connect_list(
            run, "describe_direct_connect_gateway_associations", "directConnectGatewayAssociations",
            label=f"aws directconnect describe-direct-connect-gateway-associations ({ident}) failed",
            directConnectGatewayId=ident)
        records.append({**copy(gateway, GATEWAY), "associations": records_of(association_record, associations)})
    return records


def records_of(build: Callable[[Row], Row], rows: Rows) -> Rows:
    return None if rows is None else [build(row) for row in rows]


def count(rows: Rows) -> Optional[int]:
    return None if rows is None else len(rows)


def total(rows: Rows, key: str) -> Optional[int]:
    """How many `key` entries all rows have together, or None when any of them was not read."""
    if rows is None or any(row[key] is None for row in rows):
        return None
    return sum(len(row[key]) for row in rows)


def collect(run: aws.Run) -> None:
    answer = run.call("ec2", "describe_vpn_connections")
    vpns = records_of(vpn_record, None if answer is None else answer.get("VpnConnections") or [])
    answer = run.call("ec2", "describe_customer_gateways")
    customer_gateways = records_of(customer_gateway_record,
                                   None if answer is None else answer.get("CustomerGateways") or [])

    # Every list starts as null (not read) and becomes a list only when all of its pages were read.
    status = "collected"
    connections: Rows = None
    lags: Rows = None
    interfaces: Rows = None
    gateways: Rows = None
    listed = connections_or_unsupported(run)
    if listed == "unsupported":
        status = "unsupported"
    else:
        connections = records_of(connection_record, listed)
        lags = records_of(lag_record, direct_connect_list(run, "describe_lags", "lags"))
        interfaces = records_of(interface_record,
                                direct_connect_list(run, "describe_virtual_interfaces", "virtualInterfaces"))
        gateways = gateway_records(run)
        if None in (connections, lags, interfaces, gateways) or total(gateways, "associations") is None:
            status = "failed"

    run.evidence = {
        "metadata": {**run.metadata, **run.failed_calls()},
        "summary": {
            "direct_connect_status": status,
            "connections": count(connections),
            "lags": count(lags),
            "virtual_interfaces": count(interfaces),
            "direct_connect_gateways": count(gateways),
            "direct_connect_gateway_associations": total(gateways, "associations"),
            "vpn_connections": count(vpns),
            "vpn_tunnels": total(vpns, "tunnels"),
            "customer_gateways": count(customer_gateways),
        },
        "direct_connect": {"status": status, "connections": connections, "lags": lags,
                           "virtual_interfaces": interfaces, "gateways": gateways},
        "site_to_site_vpn": {"vpn_connections": vpns, "customer_gateways": customer_gateways},
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_direct_connect_vpn", collect, results=None))
