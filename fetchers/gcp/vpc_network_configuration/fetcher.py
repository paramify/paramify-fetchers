#!/usr/bin/env python3
"""
GCP VPC Network Configuration

Network-segmentation evidence for one project: every VPC network with its subnet
mode (legacy / auto / custom), routing mode, peerings and subnet count; and every
subnet with its CIDR, Private Google Access, and VPC flow logs — enabled or not,
and when enabled the aggregation interval, sampling rate, metadata setting and
any capture filter. Whether the auto-created `default` network still exists is
reported explicitly.

Since 0.2.0 it also reports what connects those networks to anything else: each
peering's peer network, state and route exchange; routes with their next hop (the
default route to the internet marked); Cloud VPN tunnels and gateways; Cloud Routers
with their BGP peers and Cloud NAT gateways; and Interconnect VLAN attachments.

Ported from Prowler's GCP compute service (Apache-2.0). The connectivity part is not
in Prowler; its fields come from the Compute Engine v1 resources directly.
"""

import logging
import os
import re
import sys
from pathlib import Path

from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from gcp_common import (  # noqa: E402
    Collector,
    IncompleteList,
    basename,
    build_payload,
    coverage_percentage,
    credentials,
    first,
    resolve_project,
    sanitize_for_filename,
    service_disabled,
    write_evidence,
    report_failure,
)

logger = logging.getLogger("gcp_vpc_network_configuration")

# Compute lists no method under cloud-platform.read-only; compute.readonly is its read scope.
SCOPES = ["https://www.googleapis.com/auth/compute.readonly"]

# The auto-created network every new project gets: auto mode, one subnet per
# region, permissive default-allow rules — Prowler's compute_network_default_in_use.
DEFAULT_NETWORK_NAME = "default"

_SUBNET_MODE_LEGACY = "legacy"
_SUBNET_MODE_AUTO = "auto"
_SUBNET_MODE_CUSTOM = "custom"


# --- pure transforms ---

def subnet_mode(network: dict) -> str:
    """Prowler's legacy / auto / custom classification.

    A presence test, not a boolean read: a legacy network has no
    `autoCreateSubnetworks` field at all, so absent and `False` differ.
    GAPIC `to_dict()` omits unset optional fields, so that distinction survives.
    """
    for key in ("autoCreateSubnetworks", "auto_create_subnetworks"):
        if key in network:
            return _SUBNET_MODE_AUTO if network[key] else _SUBNET_MODE_CUSTOM
    return _SUBNET_MODE_LEGACY


# --- pure transforms added in 0.2.0: peerings, routes, VPN, Cloud Routers, Interconnect ---

# Private services access (Cloud SQL private IP, Memorystore, …) peers the network with
# a Google-run network under these two fixed names. Anything else is a peering with
# some other network, Google's or not.
SERVICE_NETWORKING_PEERING_NAME = "servicenetworking-googleapis-com"
SERVICE_NETWORKING_PEER_NETWORK = "servicenetworking"

DEFAULT_INTERNET_GATEWAY = "default-internet-gateway"
_DEFAULT_DESTINATIONS = frozenset({"0.0.0.0/0", "::/0"})

# Route next-hop fields, most specific first: a peering route can also carry
# nextHopNetwork, and the peering is what tells it apart from a local subnet route.
_NEXT_HOP_FIELDS = (
    ("gateway", "nextHopGateway", "next_hop_gateway"),
    ("vpn_tunnel", "nextHopVpnTunnel", "next_hop_vpn_tunnel"),
    ("interconnect_attachment", "nextHopInterconnectAttachment", "next_hop_interconnect_attachment"),
    ("hub", "nextHopHub", "next_hop_hub"),
    ("peering", "nextHopPeering", "next_hop_peering"),
    ("ilb", "nextHopIlb", "next_hop_ilb"),
    ("instance", "nextHopInstance", "next_hop_instance"),
    ("ip", "nextHopIp", "next_hop_ip"),
    ("network", "nextHopNetwork", "next_hop_network"),
)
# Next hops whose value is a resource URL worth shortening to its name.
_URL_NEXT_HOPS = frozenset({"gateway", "vpn_tunnel", "interconnect_attachment", "instance", "network"})

_NETWORK_URL = re.compile(r"projects/([^/]+)/global/networks/([^/]+)/?$")


def peering_record(peering: dict) -> dict:
    """Normalize one VPC peering of a network: who the peer is and what routes cross it.

    Route-exchange flags are copied as the API gives them and are null when it gives
    none; no default is filled in.
    """
    name = first(peering, "name")
    peer_url = first(peering, "network")
    match = _NETWORK_URL.search(str(peer_url or ""))
    peer_network = match.group(2) if match else basename(peer_url)
    return {
        "name": name,
        "peer_network": peer_network,
        "peer_project": match.group(1) if match else None,
        "peer_network_url": peer_url,
        "state": first(peering, "state"),
        "state_details": first(peering, "stateDetails", "state_details"),
        "active": str(first(peering, "state") or "") == "ACTIVE",
        # The two fixed names of the private services access peering. The peer project
        # is a Google-run tenant project whose id differs per customer, so it is
        # reported, not tested.
        "service_networking": (
            name == SERVICE_NETWORKING_PEERING_NAME and peer_network == SERVICE_NETWORKING_PEER_NETWORK
        ),
        "exchange_subnet_routes": first(peering, "exchangeSubnetRoutes", "exchange_subnet_routes"),
        "export_custom_routes": first(peering, "exportCustomRoutes", "export_custom_routes"),
        "import_custom_routes": first(peering, "importCustomRoutes", "import_custom_routes"),
        "export_subnet_routes_with_public_ip": first(
            peering, "exportSubnetRoutesWithPublicIp", "export_subnet_routes_with_public_ip"
        ),
        "import_subnet_routes_with_public_ip": first(
            peering, "importSubnetRoutesWithPublicIp", "import_subnet_routes_with_public_ip"
        ),
        "stack_type": first(peering, "stackType", "stack_type"),
        "peer_mtu": first(peering, "peerMtu", "peer_mtu"),
        "update_strategy": first(peering, "updateStrategy", "update_strategy"),
    }


def route_record(route: dict) -> dict:
    """Normalize one route as `routes.list` returns it.

    That list holds subnet routes and static routes (the default route to the internet
    is a static route). It does not hold routes learned over BGP, static or dynamic
    routes imported from a peer, or policy-based routes; the Cloud Routers and their
    BGP peers reported beside it are how the absence of dynamic routes is shown.

    `category`: "subnet" (routeType SUBNET, or a next hop that is only the local
    network), "peering" (next hop is a peering), "dynamic" (routeType BGP or TRANSIT),
    "default_internet" (0.0.0.0/0 or ::/0 to the default internet gateway), else
    "static". `system_generated` is true for subnet, peering and dynamic routes, false
    for other static routes, and null for the default internet route: Google creates one
    with the network, a user can delete and re-create it, and the API does not tell
    them apart.
    """
    hops = {}
    for kind, camel, snake in _NEXT_HOP_FIELDS:
        value = first(route, camel, snake)
        if value:
            hops[kind] = basename(value) if kind in _URL_NEXT_HOPS else value
    kind = next(iter(hops), None)
    dest_range = first(route, "destRange", "dest_range")
    route_type = first(route, "routeType", "route_type")
    via_internet_gateway = hops.get("gateway") == DEFAULT_INTERNET_GATEWAY
    default_destination = str(dest_range or "") in _DEFAULT_DESTINATIONS

    upper_type = str(route_type or "").upper()
    if upper_type == "SUBNET" or (not upper_type and kind == "network"):
        category = "subnet"
    elif kind == "peering":
        category = "peering"
    elif upper_type in ("BGP", "TRANSIT"):
        category = "dynamic"
    elif default_destination and via_internet_gateway:
        category = "default_internet"
    else:
        category = "static"
    system_generated = {"subnet": True, "peering": True, "dynamic": True, "default_internet": None}.get(
        category, False
    )
    return {
        "name": first(route, "name"),
        "id": first(route, "id"),
        "description": first(route, "description"),
        "network": basename(first(route, "network")),
        "dest_range": dest_range,
        "priority": first(route, "priority"),
        "tags": sorted(first(route, "tags") or []),
        "route_type": route_type,
        "route_status": first(route, "routeStatus", "route_status"),
        "next_hop_kind": kind,
        "next_hop": hops.get(kind) if kind else None,
        "next_hops": hops,
        "category": category,
        "system_generated": system_generated,
        "default_destination": default_destination,
        "via_default_internet_gateway": via_internet_gateway,
        "default_internet_route": category == "default_internet",
        "creation_timestamp": first(route, "creationTimestamp", "creation_timestamp"),
    }


def vpn_tunnel_record(tunnel: dict) -> dict:
    """Normalize one Cloud VPN tunnel. Never the pre-shared key.

    The resource carries `sharedSecret` and `sharedSecretHash`; neither is copied.
    """
    ha_gateway = basename(first(tunnel, "vpnGateway", "vpn_gateway")) or None
    classic_gateway = basename(first(tunnel, "targetVpnGateway", "target_vpn_gateway")) or None
    status = first(tunnel, "status")
    return {
        "name": first(tunnel, "name"),
        "id": first(tunnel, "id"),
        "region": basename(first(tunnel, "region")),
        "description": first(tunnel, "description"),
        "kind": "ha" if ha_gateway else ("classic" if classic_gateway else None),
        "status": status,
        "detailed_status": first(tunnel, "detailedStatus", "detailed_status"),
        "established": str(status or "") == "ESTABLISHED",
        "ike_version": first(tunnel, "ikeVersion", "ike_version"),
        "peer_ip": first(tunnel, "peerIp", "peer_ip"),
        "vpn_gateway": ha_gateway,
        "vpn_gateway_interface": first(tunnel, "vpnGatewayInterface", "vpn_gateway_interface"),
        "target_vpn_gateway": classic_gateway,
        "peer_external_gateway": basename(
            first(tunnel, "peerExternalGateway", "peer_external_gateway")
        ) or None,
        "peer_external_gateway_interface": first(
            tunnel, "peerExternalGatewayInterface", "peer_external_gateway_interface"
        ),
        # Set when the other end is another HA VPN gateway in Google Cloud.
        "peer_gcp_gateway": first(tunnel, "peerGcpGateway", "peer_gcp_gateway"),
        "router": basename(first(tunnel, "router")) or None,
        "local_traffic_selector": sorted(
            first(tunnel, "localTrafficSelector", "local_traffic_selector") or []
        ),
        "remote_traffic_selector": sorted(
            first(tunnel, "remoteTrafficSelector", "remote_traffic_selector") or []
        ),
        "creation_timestamp": first(tunnel, "creationTimestamp", "creation_timestamp"),
    }


def vpn_gateway_record(gateway: dict, kind: str) -> dict:
    """Normalize one VPN gateway: `kind` "ha" (vpnGateways) or "classic" (targetVpnGateways)."""
    interfaces = [
        {
            "id": first(i, "id"),
            "ip_address": first(i, "ipAddress", "ip_address"),
            "ipv6_address": first(i, "ipv6Address", "ipv6_address"),
            "interconnect_attachment": basename(
                first(i, "interconnectAttachment", "interconnect_attachment")
            ) or None,
        }
        for i in (first(gateway, "vpnInterfaces", "vpn_interfaces") or [])
    ]
    interfaces.sort(key=lambda i: (i["id"] is None, i["id"] or 0))
    return {
        "name": first(gateway, "name"),
        "id": first(gateway, "id"),
        "kind": kind,
        "region": basename(first(gateway, "region")),
        "description": first(gateway, "description"),
        "network": basename(first(gateway, "network")),
        # Classic gateways only.
        "status": first(gateway, "status"),
        "tunnels": sorted(basename(t) for t in (first(gateway, "tunnels") or [])),
        "forwarding_rules": sorted(
            basename(r) for r in (first(gateway, "forwardingRules", "forwarding_rules") or [])
        ),
        # HA gateways only.
        "stack_type": first(gateway, "stackType", "stack_type"),
        "gateway_ip_version": first(gateway, "gatewayIpVersion", "gateway_ip_version"),
        "interfaces": interfaces,
        "creation_timestamp": first(gateway, "creationTimestamp", "creation_timestamp"),
    }


def _advertised_ranges(holder: dict) -> list[str]:
    ranges = first(holder, "advertisedIpRanges", "advertised_ip_ranges") or []
    # `range` over REST, `range_` from a GAPIC to_dict().
    return sorted(str(first(r, "range", "range_")) for r in ranges if first(r, "range", "range_"))


def bgp_peer_record(peer: dict) -> dict:
    """One BGP session of a Cloud Router. `enable` is the string TRUE or FALSE; absent means TRUE."""
    return {
        "name": first(peer, "name"),
        "interface_name": first(peer, "interfaceName", "interface_name"),
        "ip_address": first(peer, "ipAddress", "ip_address"),
        "peer_ip_address": first(peer, "peerIpAddress", "peer_ip_address"),
        "peer_asn": first(peer, "peerAsn", "peer_asn"),
        "enabled": str(first(peer, "enable") or "TRUE").upper() != "FALSE",
        "management_type": first(peer, "managementType", "management_type"),
        "advertise_mode": first(peer, "advertiseMode", "advertise_mode"),
        "advertised_groups": sorted(first(peer, "advertisedGroups", "advertised_groups") or []),
        "advertised_ip_ranges": _advertised_ranges(peer),
        "router_appliance_instance": basename(
            first(peer, "routerApplianceInstance", "router_appliance_instance")
        ) or None,
        # The key's name only; the key itself is never returned by the API nor copied here.
        "md5_authentication_enabled": bool(
            first(peer, "md5AuthenticationKeyName", "md5_authentication_key_name")
        ),
    }


def nat_record(nat: dict) -> dict:
    """One Cloud NAT gateway of a Cloud Router.

    `public` is true unless the type is PRIVATE: Google documents PUBLIC as the default
    when no type is given. An empty `endpoint_types` means VM instances, by the same rule.
    """
    log_config = first(nat, "logConfig", "log_config") or {}
    nat_type = first(nat, "type", "type_")
    source_ranges = first(nat, "sourceSubnetworkIpRangesToNat", "source_subnetwork_ip_ranges_to_nat")
    subnetworks = [
        {
            "name": basename(first(s, "name")),
            "source_ip_ranges_to_nat": sorted(
                first(s, "sourceIpRangesToNat", "source_ip_ranges_to_nat") or []
            ),
            "secondary_ip_range_names": sorted(
                first(s, "secondaryIpRangeNames", "secondary_ip_range_names") or []
            ),
        }
        for s in (first(nat, "subnetworks") or [])
    ]
    subnetworks.sort(key=lambda s: s["name"] or "")
    return {
        "name": first(nat, "name"),
        "type": nat_type,
        "public": str(nat_type or "PUBLIC").upper() != "PRIVATE",
        "nat_ip_allocate_option": first(nat, "natIpAllocateOption", "nat_ip_allocate_option"),
        "nat_ips": sorted(basename(ip) for ip in (first(nat, "natIps", "nat_ips") or [])),
        "source_subnetwork_ip_ranges_to_nat": source_ranges,
        "all_subnetworks": str(source_ranges or "").upper().startswith("ALL_SUBNETWORKS"),
        "subnetworks": subnetworks,
        "endpoint_types": sorted(first(nat, "endpointTypes", "endpoint_types") or []),
        "logging_enabled": bool(first(log_config, "enable")),
        "log_filter": first(log_config, "filter"),
        "min_ports_per_vm": first(nat, "minPortsPerVm", "min_ports_per_vm"),
        "max_ports_per_vm": first(nat, "maxPortsPerVm", "max_ports_per_vm"),
        "dynamic_port_allocation": bool(
            first(nat, "enableDynamicPortAllocation", "enable_dynamic_port_allocation")
        ),
        "endpoint_independent_mapping": bool(
            first(nat, "enableEndpointIndependentMapping", "enable_endpoint_independent_mapping")
        ),
        "rule_count": len(first(nat, "rules") or []),
    }


def router_record(router: dict) -> dict:
    """Normalize one Cloud Router with its BGP sessions, interfaces and NAT gateways.

    `md5AuthenticationKeys[].key` is the BGP session password; only the key names are kept.
    """
    bgp = first(router, "bgp") or {}
    peers = sorted(
        (bgp_peer_record(p) for p in (first(router, "bgpPeers", "bgp_peers") or [])),
        key=lambda p: p["name"] or "",
    )
    nats = sorted((nat_record(n) for n in (first(router, "nats") or [])), key=lambda n: n["name"] or "")
    interfaces = [
        {
            "name": first(i, "name"),
            "ip_range": first(i, "ipRange", "ip_range"),
            "linked_vpn_tunnel": basename(first(i, "linkedVpnTunnel", "linked_vpn_tunnel")) or None,
            "linked_interconnect_attachment": basename(
                first(i, "linkedInterconnectAttachment", "linked_interconnect_attachment")
            ) or None,
            "subnetwork": basename(first(i, "subnetwork")) or None,
            "management_type": first(i, "managementType", "management_type"),
        }
        for i in (first(router, "interfaces") or [])
    ]
    interfaces.sort(key=lambda i: i["name"] or "")
    return {
        "name": first(router, "name"),
        "id": first(router, "id"),
        "region": basename(first(router, "region")),
        "description": first(router, "description"),
        "network": basename(first(router, "network")),
        "bgp_asn": first(bgp, "asn"),
        "bgp_advertise_mode": first(bgp, "advertiseMode", "advertise_mode"),
        "bgp_advertised_groups": sorted(first(bgp, "advertisedGroups", "advertised_groups") or []),
        "bgp_advertised_ip_ranges": _advertised_ranges(bgp),
        "encrypted_interconnect_router": bool(
            first(router, "encryptedInterconnectRouter", "encrypted_interconnect_router")
        ),
        "interfaces": interfaces,
        "bgp_peer_count": len(peers),
        "bgp_peers": peers,
        "nat_count": len(nats),
        "nats": nats,
        "md5_authentication_key_names": sorted(
            str(first(k, "name"))
            for k in (first(router, "md5AuthenticationKeys", "md5_authentication_keys") or [])
            if first(k, "name")
        ),
        "creation_timestamp": first(router, "creationTimestamp", "creation_timestamp"),
    }


def interconnect_attachment_record(attachment: dict) -> dict:
    """Normalize one VLAN attachment. `pairingKey`, which lets a partner provision the link, is not copied."""
    return {
        "name": first(attachment, "name"),
        "id": first(attachment, "id"),
        "region": basename(first(attachment, "region")),
        "description": first(attachment, "description"),
        "type": first(attachment, "type", "type_"),
        "state": first(attachment, "state"),
        "operational_status": first(attachment, "operationalStatus", "operational_status"),
        "admin_enabled": first(attachment, "adminEnabled", "admin_enabled"),
        "router": basename(first(attachment, "router")) or None,
        "interconnect": basename(first(attachment, "interconnect")) or None,
        "encryption": first(attachment, "encryption"),
        "bandwidth": first(attachment, "bandwidth"),
        "vlan_tag": first(attachment, "vlanTag8021q", "vlan_tag8021q"),
        "stack_type": first(attachment, "stackType", "stack_type"),
        "edge_availability_domain": first(
            attachment, "edgeAvailabilityDomain", "edge_availability_domain"
        ),
        "creation_timestamp": first(attachment, "creationTimestamp", "creation_timestamp"),
    }


def summarize_connectivity(
    networks: list[dict],
    *,
    routes: list[dict] | None,
    vpn_tunnels: list[dict] | None,
    vpn_gateways: list[dict] | None,
    routers: list[dict] | None,
    interconnect_attachments: list[dict] | None,
    networks_readable: bool = True,
) -> dict:
    """What connects the project's networks to anything else. A list is None when it was not read.

    `networks_readable` is false when the network list itself was not read: the peerings
    come with it, so the paths out are then not complete whatever else was read.
    """
    peerings = [
        (n["name"], p) for n in networks for p in (n.get("peering_details") or [])
    ]

    def peering_ids(predicate) -> list[str]:
        return sorted(f"{network}/{p['name']}" for network, p in peerings if predicate(p))

    route_list = routes or []
    internet_routes = [r for r in route_list if r["default_internet_route"]]
    static_routes = [r for r in route_list if r["category"] == "static"]
    dynamic_routes = [r for r in route_list if r["category"] == "dynamic"]
    tunnels = vpn_tunnels or []
    gateways = vpn_gateways or []
    router_list = routers or []
    attachments = interconnect_attachments or []
    bgp_peers = sorted(
        f"{r['region']}/{r['name']}/{p['name']}" for r in router_list for p in r["bgp_peers"]
    )
    nats = [(r, n) for r in router_list for n in r["nats"]]
    nat_ids = sorted(f"{r['region']}/{r['name']}/{n['name']}" for r, n in nats)
    internet_networks = sorted({r["network"] for r in internet_routes if r["network"]})

    paths = {
        "default_internet_route": bool(internet_routes),
        "custom_static_route": bool(static_routes),
        # A learned route that the route list did return: a way out even when the
        # router that learned it is not one of this project's (so no BGP peer shows).
        "dynamic_route": bool(dynamic_routes),
        "nat_gateway": bool(nats),
        "vpn_tunnel": bool(tunnels),
        "vpn_gateway": bool(gateways),
        "interconnect_attachment": bool(attachments),
        "bgp_peer": bool(bgp_peers),
        "service_networking_peering": any(p["service_networking"] for _n, p in peerings),
        "other_peering": any(not p["service_networking"] for _n, p in peerings),
    }
    all_read = networks_readable and None not in (
        routes, vpn_tunnels, vpn_gateways, routers, interconnect_attachments
    )
    return {
        # --- peerings (read with the networks) ---
        "total_peerings": len(peerings),
        "active_peerings": sum(1 for _n, p in peerings if p["active"]),
        "service_networking_peerings": sum(1 for _n, p in peerings if p["service_networking"]),
        # The verdict above goes by the peering's name and the peer network's name, which
        # a customer could also choose. The peer projects are Google's tenant projects
        # when the peering is the real one; a validator can pin them.
        "service_networking_peer_projects": sorted(
            {str(p["peer_project"]) for _n, p in peerings if p["service_networking"] and p["peer_project"]}
        ),
        "peerings_not_service_networking": peering_ids(lambda p: not p["service_networking"]),
        "peerings_exporting_custom_routes": peering_ids(lambda p: p["export_custom_routes"] is True),
        "peerings_importing_custom_routes": peering_ids(lambda p: p["import_custom_routes"] is True),
        "peerings_exporting_public_ip_subnet_routes": peering_ids(
            lambda p: p["export_subnet_routes_with_public_ip"] is True
        ),
        "peerings_importing_public_ip_subnet_routes": peering_ids(
            lambda p: p["import_subnet_routes_with_public_ip"] is True
        ),
        # --- routes ---
        "routes_readable": routes is not None,
        "total_routes": len(route_list),
        "subnet_routes": sum(1 for r in route_list if r["category"] == "subnet"),
        "peering_routes": sum(1 for r in route_list if r["category"] == "peering"),
        "dynamic_routes_listed": len(dynamic_routes),
        "default_internet_routes": len(internet_routes),
        "networks_with_default_internet_route": internet_networks,
        "networks_without_default_internet_route": (
            sorted(n["name"] for n in networks if n["name"] and n["name"] not in internet_networks)
            if routes is not None
            else []
        ),
        "custom_static_routes": len(static_routes),
        "custom_static_route_names": sorted(str(r["name"]) for r in static_routes),
        "custom_static_route_next_hop_kinds": sorted(
            {str(r["next_hop_kind"]) for r in static_routes if r["next_hop_kind"]}
        ),
        # --- VPN ---
        "vpn_tunnels_readable": vpn_tunnels is not None,
        "vpn_gateways_readable": vpn_gateways is not None,
        "total_vpn_tunnels": len(tunnels),
        "established_vpn_tunnels": sum(1 for t in tunnels if t["established"]),
        "vpn_tunnel_peer_ips": sorted({str(t["peer_ip"]) for t in tunnels if t["peer_ip"]}),
        "ikev1_vpn_tunnels": sum(1 for t in tunnels if t["ike_version"] == 1),
        "total_vpn_gateways": len(gateways),
        "ha_vpn_gateways": sum(1 for g in gateways if g["kind"] == "ha"),
        "classic_vpn_gateways": sum(1 for g in gateways if g["kind"] == "classic"),
        # --- Cloud Routers: BGP and NAT ---
        "routers_readable": routers is not None,
        "total_routers": len(router_list),
        "total_bgp_peers": len(bgp_peers),
        "bgp_peers": bgp_peers,
        "total_nat_gateways": len(nats),
        "public_nat_gateways": sum(1 for _r, n in nats if n["public"]),
        "nat_gateways": nat_ids,
        "nat_gateways_without_logging": sorted(
            f"{r['region']}/{r['name']}/{n['name']}" for r, n in nats if not n["logging_enabled"]
        ),
        "nat_gateways_covering_all_subnetworks": sum(1 for _r, n in nats if n["all_subnetworks"]),
        # --- Interconnect ---
        "interconnect_attachments_readable": interconnect_attachments is not None,
        "total_interconnect_attachments": len(attachments),
        # --- every way out, in one list ---
        # The kinds of connection found, each named once. An isolated network that only
        # reaches Google's service network shows ["service_networking_peering"] (plus
        # "default_internet_route" if that route was left in place).
        "network_paths_out": sorted(kind for kind, present in paths.items() if present),
        # False when the networks or one of the lists above was not read: the list of
        # paths may be short.
        "network_paths_out_complete": all_read,
    }


def network_record(network: dict) -> dict:
    """Normalize one VPC network into an evidence record."""
    mode = subnet_mode(network)
    subnetworks = first(network, "subnetworks") or []
    peerings = first(network, "peerings") or []
    name = first(network, "name")
    return {
        "name": name,
        "id": first(network, "id"),
        "description": first(network, "description"),
        "subnet_mode": mode,
        "auto_mode": mode == _SUBNET_MODE_AUTO,
        "custom_mode": mode == _SUBNET_MODE_CUSTOM,
        "legacy": mode == _SUBNET_MODE_LEGACY,
        "is_default_network": name == DEFAULT_NETWORK_NAME,
        # Only a legacy network has a network-wide IPv4 range.
        "legacy_ipv4_range": first(network, "IPv4Range", "I_pv4_range", "ipv4_range"),
        "routing_mode": first(
            first(network, "routingConfig", "routing_config") or {},
            "routingMode",
            "routing_mode",
        ),
        "mtu": first(network, "mtu"),
        "subnet_count": len(subnetworks),
        "subnet_names": sorted(basename(s) for s in subnetworks),
        "peering_count": len(peerings),
        "peerings": sorted(
            {
                str(first(p, "name"))
                for p in peerings
                if first(p, "name")
            }
        ),
        # Added in 0.2.0: the same peerings with their peer, state and route exchange.
        "peering_details": sorted(
            (peering_record(p) for p in peerings), key=lambda p: p["name"] or ""
        ),
        "firewall_policy_enforcement_order": first(
            network,
            "networkFirewallPolicyEnforcementOrder",
            "network_firewall_policy_enforcement_order",
        ),
        "creation_timestamp": first(network, "creationTimestamp", "creation_timestamp"),
    }


def subnet_record(subnet: dict) -> dict:
    """Normalize one subnet into an evidence record.

    `logConfig.enable` is the field the API maintains; `enableFlowLogs` is the
    deprecated top-level flag Prowler reads, kept here as a fallback.
    """
    log_config = first(subnet, "logConfig", "log_config") or {}
    log_config_enable = first(log_config, "enable")
    legacy_flag = first(subnet, "enableFlowLogs", "enable_flow_logs")
    flow_logs = bool(log_config_enable if log_config_enable is not None else legacy_flag)
    filter_expr = first(log_config, "filterExpr", "filter_expr")

    return {
        "name": first(subnet, "name"),
        "id": first(subnet, "id"),
        "region": basename(first(subnet, "region")),
        "network": basename(first(subnet, "network")),
        "ip_cidr_range": first(subnet, "ipCidrRange", "ip_cidr_range"),
        "secondary_range_count": len(
            first(subnet, "secondaryIpRanges", "secondary_ip_ranges") or []
        ),
        "purpose": first(subnet, "purpose"),
        "role": first(subnet, "role"),
        "stack_type": first(subnet, "stackType", "stack_type"),
        "state": first(subnet, "state"),
        # Lets a VM with no external IP reach Google APIs.
        "private_google_access": bool(
            first(subnet, "privateIpGoogleAccess", "private_ip_google_access")
        ),
        # --- VPC flow logs ---
        "flow_logs_enabled": flow_logs,
        "flow_log_aggregation_interval": first(
            log_config, "aggregationInterval", "aggregation_interval"
        ),
        "flow_log_sampling": first(log_config, "flowSampling", "flow_sampling"),
        "flow_log_metadata": first(log_config, "metadata"),
        "flow_log_metadata_field_count": len(
            first(log_config, "metadataFields", "metadata_fields") or []
        ),
        # A filter narrows what is captured, so full-coverage claims need it read.
        "flow_log_filtered": bool(filter_expr),
        "flow_log_filter": filter_expr,
        "creation_timestamp": first(subnet, "creationTimestamp", "creation_timestamp"),
    }


def summarize(
    networks: list[dict],
    subnets: list[dict],
    *,
    api_readable: bool = True,
    networks_readable: bool = True,
    routes: list[dict] | None = None,
    vpn_tunnels: list[dict] | None = None,
    vpn_gateways: list[dict] | None = None,
    routers: list[dict] | None = None,
    interconnect_attachments: list[dict] | None = None,
) -> dict:
    """The 0.1.0 fields, unchanged, then the connectivity fields added in 0.2.0."""
    with_subnets = {s["network"] for s in subnets if s["network"]}
    flow_logs = sum(1 for s in subnets if s["flow_logs_enabled"])
    private_access = sum(1 for s in subnets if s["private_google_access"])
    connectivity = summarize_connectivity(
        networks,
        routes=routes,
        vpn_tunnels=vpn_tunnels,
        vpn_gateways=vpn_gateways,
        routers=routers,
        interconnect_attachments=interconnect_attachments,
        networks_readable=networks_readable,
    )
    return {
        # False when compute.googleapis.com is disabled or a list call failed —
        # "could not look", not "no networks".
        "compute_api_readable": api_readable,
        "total_networks": len(networks),
        "default_network_present": any(n["is_default_network"] for n in networks),
        "legacy_networks": sum(1 for n in networks if n["legacy"]),
        "auto_mode_networks": sum(1 for n in networks if n["auto_mode"]),
        "custom_mode_networks": sum(1 for n in networks if n["custom_mode"]),
        "custom_mode_percentage": coverage_percentage(
            sum(1 for n in networks if n["custom_mode"]), len(networks)
        ),
        "peered_networks": sum(1 for n in networks if n["peering_count"] > 0),
        "networks_without_subnets": sorted(
            n["name"] for n in networks if n["name"] and n["name"] not in with_subnets
        ),
        "total_subnets": len(subnets),
        "regions_with_subnets": sorted({s["region"] for s in subnets if s["region"]}),
        "subnets_with_flow_logs": flow_logs,
        "flow_log_percentage": coverage_percentage(flow_logs, len(subnets)),
        "subnets_with_filtered_flow_logs": sum(1 for s in subnets if s["flow_log_filtered"]),
        "flow_log_aggregation_intervals": sorted(
            {
                str(s["flow_log_aggregation_interval"])
                for s in subnets
                if s["flow_logs_enabled"] and s["flow_log_aggregation_interval"]
            }
        ),
        # One subnet at 0.1% is the weak link in an otherwise fully-logged VPC.
        "lowest_flow_log_sampling": min(
            (
                s["flow_log_sampling"]
                for s in subnets
                if s["flow_logs_enabled"] and s["flow_log_sampling"] is not None
            ),
            default=None,
        ),
        "subnets_with_private_google_access": private_access,
        "private_google_access_percentage": coverage_percentage(private_access, len(subnets)),
        **connectivity,
    }


# --- collection ---

def collect_networks(project, creds, collector: Collector) -> list[dict] | None:
    """Every VPC network in the project, or None when Compute could not be listed."""
    from google.cloud import compute_v1

    def _list():
        client = compute_v1.NetworksClient(credentials=creds)
        # Networks are a global resource; the GAPIC pager walks every page.
        return [
            network_record(compute_v1.Network.to_dict(n))
            for n in client.list(project=project)
        ]

    records = collector.guard("compute.networks.list", _list, tolerate=service_disabled)
    if records is None:
        return None
    return sorted(records, key=lambda r: r.get("name") or "")


def collect_subnets(project, creds, collector: Collector) -> list[dict] | None:
    """Every subnet in the project, or None when Compute could not be listed."""
    from google.cloud import compute_v1

    def _list():
        client = compute_v1.SubnetworksClient(credentials=creds)
        out = []
        for _region, scoped in client.aggregated_list(project=project):
            for subnet in getattr(scoped, "subnetworks", []) or []:
                out.append(subnet_record(compute_v1.Subnetwork.to_dict(subnet)))
        return out

    records = collector.guard(
        "compute.subnetworks.aggregatedList", _list, tolerate=service_disabled
    )
    if records is None:
        return None
    return sorted(
        records,
        key=lambda r: (r.get("network") or "", r.get("region") or "", r.get("name") or ""),
    )


def collect_routes(project, creds, collector: Collector) -> list[dict] | None:
    """Every route `routes.list` returns for the project, or None when it could not be listed."""
    from google.cloud import compute_v1

    def _list():
        client = compute_v1.RoutesClient(credentials=creds)
        # Routes are a global resource; the GAPIC pager walks every page.
        return [route_record(compute_v1.Route.to_dict(r)) for r in client.list(project=project)]

    records = collector.guard("compute.routes.list", _list, tolerate=service_disabled)
    if records is None:
        return None
    return sorted(
        records,
        key=lambda r: (r.get("network") or "", r.get("dest_range") or "", r.get("name") or ""),
    )


# Warning codes on one scope of an aggregatedList that mean its resources are missing
# from the answer. NO_RESULTS_ON_PAGE, the usual one, only says the scope holds none.
_PARTIAL_SCOPE_WARNINGS = frozenset(
    {"UNREACHABLE", "PARTIAL_SUCCESS", "NOT_CRITICAL_ERROR", "LIST_OVERHEAD_QUOTA_EXCEED"}
)


def refuse_partial_scope(scope, scoped) -> None:
    """Raise when Compute marks one scope of an aggregatedList as not fully read.

    The call is made without returnPartialSuccess, so Google documents a failure in
    that case; this is for the answer that comes back 200 with the scope marked anyway.
    A short list must never be taken for the whole one.
    """
    warning = getattr(scoped, "warning", None)
    code = str(getattr(warning, "code", "") or "")
    if code in _PARTIAL_SCOPE_WARNINGS:
        raise IncompleteList(
            f"the aggregated list is incomplete: scope {scope} answered {code}"
            f" ({getattr(warning, 'message', '') or 'no message'})"
        )


def collect_regional(
    project, creds, collector: Collector, operation: str, client_name: str, attr: str,
    message_name: str, to_record,
) -> list[dict] | None:
    """One aggregatedList over every region, as records sorted by region and name.

    `attr` is the field of each per-region entry that holds the resources. It is read
    with a plain getattr so that a wrong name raises instead of reading as "none".
    A region Compute cannot reach fails the call (returnPartialSuccess is left off, and
    a region that comes back marked unreachable is refused).
    """
    from google.cloud import compute_v1

    def _list():
        client = getattr(compute_v1, client_name)(credentials=creds)
        message = getattr(compute_v1, message_name)
        out = []
        for region, scoped in client.aggregated_list(project=project):
            refuse_partial_scope(region, scoped)
            for item in getattr(scoped, attr):
                out.append(to_record(message.to_dict(item)))
        return out

    records = collector.guard(operation, _list, tolerate=service_disabled)
    if records is None:
        return None
    return sorted(records, key=lambda r: (r.get("region") or "", r.get("name") or ""))


def collect_vpn_gateways(project, creds, collector: Collector) -> list[dict] | None:
    """HA and Classic VPN gateways in one list, or None when either kind could not be listed."""
    ha = collect_regional(
        project, creds, collector, "compute.vpnGateways.aggregatedList", "VpnGatewaysClient",
        "vpn_gateways", "VpnGateway", lambda raw: vpn_gateway_record(raw, "ha"),
    )
    classic = collect_regional(
        project, creds, collector, "compute.targetVpnGateways.aggregatedList",
        "TargetVpnGatewaysClient", "target_vpn_gateways", "TargetVpnGateway",
        lambda raw: vpn_gateway_record(raw, "classic"),
    )
    if ha is None or classic is None:
        return None
    return sorted(ha + classic, key=lambda g: (g["region"] or "", g["kind"], g["name"] or ""))


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    collector = Collector(logger)

    proj = resolve_project(collector)
    project = proj["project"]
    creds = collector.guard("google.auth.default (credentials)", lambda: credentials(SCOPES))

    networks: list[dict] | None = None
    subnets: list[dict] | None = None
    routes = vpn_tunnels = vpn_gateways = routers = attachments = None
    if project and creds is not None:
        networks = collect_networks(project, creds, collector)
        subnets = collect_subnets(project, creds, collector)
        routes = collect_routes(project, creds, collector)
        vpn_tunnels = collect_regional(
            project, creds, collector, "compute.vpnTunnels.aggregatedList", "VpnTunnelsClient",
            "vpn_tunnels", "VpnTunnel", vpn_tunnel_record,
        )
        vpn_gateways = collect_vpn_gateways(project, creds, collector)
        routers = collect_regional(
            project, creds, collector, "compute.routers.aggregatedList", "RoutersClient",
            "routers", "Router", router_record,
        )
        attachments = collect_regional(
            project, creds, collector, "compute.interconnectAttachments.aggregatedList",
            "InterconnectAttachmentsClient", "interconnect_attachments", "InterconnectAttachment",
            interconnect_attachment_record,
        )
    elif not project:
        collector.record(
            "resolve_project",
            RuntimeError("no project id (set GOOGLE_CLOUD_PROJECT or configure ADC)"),
        )

    evidence = build_payload(
        project=project,
        project_source=proj["project_source"],
        collector=collector,
        results={
            "networks": networks or [],
            "subnets": subnets or [],
            # --- added in 0.2.0 ---
            "routes": routes or [],
            "vpn_tunnels": vpn_tunnels or [],
            "vpn_gateways": vpn_gateways or [],
            "routers": routers or [],
            "interconnect_attachments": attachments or [],
        },
        summary=summarize(
            networks or [],
            subnets or [],
            api_readable=networks is not None and subnets is not None,
            networks_readable=networks is not None,
            routes=routes,
            vpn_tunnels=vpn_tunnels,
            vpn_gateways=vpn_gateways,
            routers=routers,
            interconnect_attachments=attachments,
        ),
    )

    filename = f"gcp_vpc_network_configuration_{sanitize_for_filename(project or 'unknown')}.json"
    path = write_evidence(output_dir, filename, evidence)

    if not collector.ok:
        reason, code = collector.failure_report()
        report_failure(reason, code)
        return 1
    logger.info("Evidence saved to %s", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
