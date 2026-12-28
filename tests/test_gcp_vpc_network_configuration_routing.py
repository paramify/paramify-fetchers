"""gcp_vpc_network_configuration 0.2.0: peering details, routes, Cloud VPN, Cloud Routers (BGP, NAT) and Interconnect.

The fixtures are REST-shaped (camelCase). Each is checked against Google's API description, then turned into the
GAPIC message and back through `to_dict()`, so the record functions are proven on both spellings.
"""

from __future__ import annotations

import json

import pytest

from tests.gcp_compute_fake import (
    aggregated,
    compute_fake_fixture,  # noqa: F401
    filled,
    listed,
)
from tests.gcp_fake import (
    load_fetcher,
    permission_denied,
    service_disabled,
    unknown_fields,
)

fetcher = load_fetcher("vpc_network_configuration")

API = "https://www.googleapis.com/compute/v1/projects/proj-a"
VPC = f"{API}/global/networks/vpc"
EAST = f"{API}/regions/us-east4"

SERVICE_PEERING = {
    "name": "servicenetworking-googleapis-com",
    "network": "https://www.googleapis.com/compute/v1/projects/a1b2c3d4e5-tp/global/networks/servicenetworking",
    "state": "ACTIVE", "stateDetails": "[2026-05-01T10:00:00.000-07:00]: Connected.",
    "exchangeSubnetRoutes": True, "exportCustomRoutes": False, "importCustomRoutes": False,
    "exportSubnetRoutesWithPublicIp": False, "importSubnetRoutesWithPublicIp": False,
    "autoCreateRoutes": True, "stackType": "IPV4_ONLY", "peerMtu": 1460,
}
PARTNER_PEERING = {
    "name": "to-partner", "network": "https://www.googleapis.com/compute/v1/projects/partner-proj/global/networks/shared",
    "state": "INACTIVE", "stateDetails": "[2026-06-01T10:00:00.000-07:00]: Waiting for peer network to connect.",
    "exportCustomRoutes": True, "importCustomRoutes": True,
    "exportSubnetRoutesWithPublicIp": True, "importSubnetRoutesWithPublicIp": True,
}
NETWORK = {
    "name": "vpc", "id": "1", "autoCreateSubnetworks": False, "routingConfig": {"routingMode": "REGIONAL"},
    "subnetworks": [f"{EAST}/subnetworks/app"], "peerings": [PARTNER_PEERING, SERVICE_PEERING],
}
ISOLATED_NETWORK = {"name": "isolated", "id": "2", "autoCreateSubnetworks": False}

ROUTE_INTERNET = {
    "name": "default-route-1a2b", "id": "11", "network": VPC, "destRange": "0.0.0.0/0", "priority": 1000,
    "nextHopGateway": f"{API}/global/gateways/default-internet-gateway",
    "description": "Default route to the Internet.", "routeType": "STATIC",
}
ROUTE_INTERNET_V6 = {
    "name": "default-route-v6", "id": "12", "network": VPC, "destRange": "::/0", "priority": 1000,
    "nextHopGateway": "projects/proj-a/global/gateways/default-internet-gateway",
}
ROUTE_SUBNET = {
    "name": "default-route-9f8e", "id": "13", "network": VPC, "destRange": "10.10.0.0/24", "priority": 0,
    "nextHopNetwork": VPC, "routeType": "SUBNET",
}
ROUTE_PEERING = {
    "name": "peering-route-77aa", "id": "14", "network": VPC, "destRange": "10.50.0.0/24", "priority": 0,
    "nextHopPeering": "servicenetworking-googleapis-com", "nextHopNetwork": VPC,
}
ROUTE_VIA_PROXY = {
    "name": "egress-via-proxy", "id": "15", "network": VPC, "destRange": "0.0.0.0/0", "priority": 900,
    "nextHopInstance": f"{API}/zones/us-east4-a/instances/egress-proxy", "tags": ["needs-proxy", "app"],
    "routeType": "STATIC",
}
ROUTE_VIA_VPN = {
    "name": "to-onprem", "id": "16", "network": VPC, "destRange": "192.168.0.0/16", "priority": 1000,
    "nextHopVpnTunnel": f"{EAST}/vpnTunnels/classic-tunnel", "routeType": "STATIC",
}
ROUTE_VIA_ILB = {
    "name": "to-appliance", "id": "17", "network": f"{API}/global/networks/isolated", "destRange": "172.16.0.0/12",
    "priority": 800, "nextHopIlb": "10.10.0.99",
}
ROUTE_BGP = {
    "name": "learned", "id": "18", "network": VPC, "destRange": "192.168.50.0/24", "priority": 100,
    "nextHopIp": "169.254.0.2", "nextHopVpnTunnel": f"{EAST}/vpnTunnels/ha-tunnel-0", "routeType": "BGP",
    "routeStatus": "ACTIVE",
}
ROUTES = [ROUTE_INTERNET, ROUTE_INTERNET_V6, ROUTE_SUBNET, ROUTE_PEERING, ROUTE_VIA_PROXY, ROUTE_VIA_VPN, ROUTE_VIA_ILB]

HA_TUNNEL = {
    "name": "ha-tunnel-0", "id": "21", "region": EAST, "status": "ESTABLISHED",
    "detailedStatus": "Tunnel is up and running.", "ikeVersion": 2, "peerIp": "203.0.113.7",
    "vpnGateway": f"{EAST}/vpnGateways/ha-gw", "vpnGatewayInterface": 0,
    "peerExternalGateway": f"{API}/global/externalVpnGateways/onprem", "peerExternalGatewayInterface": 0,
    "router": f"{EAST}/routers/edge-router",
    "sharedSecret": "*************", "sharedSecretHash": "AOs4oVY4bXHASHHASH",
    "localTrafficSelector": ["0.0.0.0/0"], "remoteTrafficSelector": ["0.0.0.0/0"],
}
CLASSIC_TUNNEL = {
    "name": "classic-tunnel", "id": "22", "region": EAST, "status": "NO_INCOMING_PACKETS", "ikeVersion": 1,
    "peerIp": "198.51.100.9", "targetVpnGateway": f"{EAST}/targetVpnGateways/classic-gw",
    "sharedSecret": "correct-horse-battery-staple", "sharedSecretHash": "Zm9vYmFyHASH",
    "localTrafficSelector": ["10.10.0.0/24"], "remoteTrafficSelector": ["192.168.0.0/16"],
}
HA_GATEWAY = {
    "name": "ha-gw", "id": "31", "region": EAST, "network": VPC, "stackType": "IPV4_ONLY",
    "vpnInterfaces": [{"id": 1, "ipAddress": "35.220.0.2"}, {"id": 0, "ipAddress": "35.220.0.1"}],
}
CLASSIC_GATEWAY = {
    "name": "classic-gw", "id": "32", "region": EAST, "network": VPC, "status": "READY",
    "tunnels": [f"{EAST}/vpnTunnels/classic-tunnel"],
    "forwardingRules": [f"{EAST}/forwardingRules/vpn-udp500", f"{EAST}/forwardingRules/vpn-esp"],
}

EDGE_ROUTER = {
    "name": "edge-router", "id": "41", "region": EAST, "network": VPC,
    "bgp": {"asn": 64512, "advertiseMode": "CUSTOM", "advertisedGroups": ["ALL_SUBNETS"],
            "advertisedIpRanges": [{"range": "10.10.0.0/16", "description": "app"}]},
    "interfaces": [{"name": "if-0", "ipRange": "169.254.0.1/30", "linkedVpnTunnel": f"{EAST}/vpnTunnels/ha-tunnel-0"}],
    "bgpPeers": [
        {"name": "onprem-peer", "interfaceName": "if-0", "ipAddress": "169.254.0.1", "peerIpAddress": "169.254.0.2",
         "peerAsn": 65001, "enable": "TRUE", "managementType": "MANAGED_BY_USER", "advertiseMode": "DEFAULT",
         "md5AuthenticationKeyName": "onprem-key"},
        {"name": "disabled-peer", "peerAsn": 65002, "peerIpAddress": "169.254.1.2", "enable": "FALSE"},
    ],
    "md5AuthenticationKeys": [{"name": "onprem-key", "key": "bgp-session-password"}],
}
NAT_ROUTER = {
    "name": "nat-router", "id": "42", "region": f"{API}/regions/us-central1", "network": VPC,
    "nats": [
        {"name": "egress-nat", "natIpAllocateOption": "MANUAL_ONLY", "natIps": [f"{API}/regions/us-central1/addresses/nat-ip-1"],
         "sourceSubnetworkIpRangesToNat": "LIST_OF_SUBNETWORKS",
         "subnetworks": [{"name": f"{API}/regions/us-central1/subnetworks/app", "sourceIpRangesToNat": ["PRIMARY_IP_RANGE"]}],
         "logConfig": {"enable": True, "filter": "ERRORS_ONLY"}, "endpointTypes": ["ENDPOINT_TYPE_VM"],
         "minPortsPerVm": 64, "enableEndpointIndependentMapping": False},
        {"name": "all-nat", "type": "PUBLIC", "natIpAllocateOption": "AUTO_ONLY",
         "sourceSubnetworkIpRangesToNat": "ALL_SUBNETWORKS_ALL_IP_RANGES"},
        {"name": "private-nat", "type": "PRIVATE", "sourceSubnetworkIpRangesToNat": "LIST_OF_SUBNETWORKS",
         "logConfig": {"enable": False}},
    ],
}
ATTACHMENT = {
    "name": "partner-vlan", "id": "51", "region": EAST, "type": "PARTNER", "state": "ACTIVE",
    "operationalStatus": "OS_ACTIVE", "adminEnabled": True, "router": f"{EAST}/routers/edge-router",
    "encryption": "NONE", "bandwidth": "BPS_1G", "vlanTag8021q": 1001, "edgeAvailabilityDomain": "AVAILABILITY_DOMAIN_1",
    "pairingKey": "7e51371e-72a3-40b5-b844-2e3efefaee59/us-east4/1",
}

NETWORK_KEYS_0_1_0 = {
    "name", "id", "description", "subnet_mode", "auto_mode", "custom_mode", "legacy", "is_default_network",
    "legacy_ipv4_range", "routing_mode", "mtu", "subnet_count", "subnet_names", "peering_count", "peerings",
    "firewall_policy_enforcement_order", "creation_timestamp",
}
SUMMARY_KEYS_0_1_0 = {
    "compute_api_readable", "total_networks", "default_network_present", "legacy_networks", "auto_mode_networks",
    "custom_mode_networks", "custom_mode_percentage", "peered_networks", "networks_without_subnets", "total_subnets",
    "regions_with_subnets", "subnets_with_flow_logs", "flow_log_percentage", "subnets_with_filtered_flow_logs",
    "flow_log_aggregation_intervals", "lowest_flow_log_sampling", "subnets_with_private_google_access",
    "private_google_access_percentage",
}


def records():
    return {
        "networks": [fetcher.network_record(n) for n in (ISOLATED_NETWORK, NETWORK)],
        "routes": [fetcher.route_record(r) for r in ROUTES],
        "vpn_tunnels": [fetcher.vpn_tunnel_record(t) for t in (CLASSIC_TUNNEL, HA_TUNNEL)],
        "vpn_gateways": [fetcher.vpn_gateway_record(CLASSIC_GATEWAY, "classic"), fetcher.vpn_gateway_record(HA_GATEWAY, "ha")],
        "routers": [fetcher.router_record(r) for r in (NAT_ROUTER, EDGE_ROUTER)],
        "interconnect_attachments": [fetcher.interconnect_attachment_record(ATTACHMENT)],
    }


def summary_of(data, subnets=(), **overrides):
    lists = {k: data[k] for k in ("routes", "vpn_tunnels", "vpn_gateways", "routers", "interconnect_attachments")}
    lists.update(overrides)
    return fetcher.summarize(data["networks"], list(subnets), **lists)


# --- peerings ---

def test_the_service_networking_peering_is_named_with_its_peer_and_route_exchange():
    record = fetcher.peering_record(SERVICE_PEERING)
    assert record == {
        "name": "servicenetworking-googleapis-com", "peer_network": "servicenetworking", "peer_project": "a1b2c3d4e5-tp",
        "peer_network_url": SERVICE_PEERING["network"], "state": "ACTIVE",
        "state_details": "[2026-05-01T10:00:00.000-07:00]: Connected.", "active": True, "service_networking": True,
        "exchange_subnet_routes": True, "export_custom_routes": False, "import_custom_routes": False,
        "export_subnet_routes_with_public_ip": False, "import_subnet_routes_with_public_ip": False,
        "stack_type": "IPV4_ONLY", "peer_mtu": 1460, "update_strategy": None,
    }


def test_any_other_peering_is_not_service_networking_even_if_one_name_matches():
    partner = fetcher.peering_record(PARTNER_PEERING)
    assert (partner["peer_project"], partner["peer_network"], partner["state"], partner["active"]) == (
        "partner-proj", "shared", "INACTIVE", False)
    assert partner["service_networking"] is False
    assert (partner["export_custom_routes"], partner["import_subnet_routes_with_public_ip"]) == (True, True)
    assert partner["exchange_subnet_routes"] is None  # not stated by the API: no default is filled in
    renamed = fetcher.peering_record({**SERVICE_PEERING, "name": "my-peering"})
    other_net = fetcher.peering_record({"name": "servicenetworking-googleapis-com", "network": "projects/x/global/networks/corp"})
    assert renamed["service_networking"] is False and other_net["service_networking"] is False
    partial = fetcher.peering_record({"name": "p", "network": "global/networks/same-project-net"})
    assert (partial["peer_project"], partial["peer_network"]) == (None, "same-project-net")


def test_the_network_record_keeps_the_0_1_0_fields_and_adds_the_details():
    record = fetcher.network_record(NETWORK)
    assert set(record) == NETWORK_KEYS_0_1_0 | {"peering_details"}
    assert record["peerings"] == ["servicenetworking-googleapis-com", "to-partner"] and record["peering_count"] == 2
    assert [p["name"] for p in record["peering_details"]] == ["servicenetworking-googleapis-com", "to-partner"]
    assert (record["subnet_mode"], record["routing_mode"], record["subnet_names"]) == ("custom", "REGIONAL", ["app"])
    assert fetcher.network_record(ISOLATED_NETWORK)["peering_details"] == []


# --- routes ---

def test_the_default_route_to_the_internet_is_marked():
    record = fetcher.route_record(ROUTE_INTERNET)
    assert (record["name"], record["network"], record["dest_range"], record["priority"]) == (
        "default-route-1a2b", "vpc", "0.0.0.0/0", 1000)
    assert (record["next_hop_kind"], record["next_hop"]) == ("gateway", "default-internet-gateway")
    assert record["category"] == "default_internet" and record["default_internet_route"] is True
    assert record["via_default_internet_gateway"] is True and record["default_destination"] is True
    assert record["system_generated"] is None  # the API cannot tell Google's default route from a re-created one
    assert record["description"] == "Default route to the Internet."
    v6 = fetcher.route_record(ROUTE_INTERNET_V6)
    assert (v6["dest_range"], v6["default_internet_route"], v6["route_type"]) == ("::/0", True, None)


@pytest.mark.parametrize("raw, category, kind, hop, system", [
    (ROUTE_SUBNET, "subnet", "network", "vpc", True),
    # A subnet route from an API version that sends no routeType: the local network is the only next hop.
    ({"name": "old", "destRange": "10.0.0.0/24", "nextHopNetwork": VPC}, "subnet", "network", "vpc", True),
    # A peering route also names the network; the peering is what tells it from a local subnet.
    (ROUTE_PEERING, "peering", "peering", "servicenetworking-googleapis-com", True),
    (ROUTE_VIA_PROXY, "static", "instance", "egress-proxy", False),
    (ROUTE_VIA_VPN, "static", "vpn_tunnel", "classic-tunnel", False),
    (ROUTE_VIA_ILB, "static", "ilb", "10.10.0.99", False),
    (ROUTE_BGP, "dynamic", "vpn_tunnel", "ha-tunnel-0", True),
    ({"name": "ip", "destRange": "10.9.0.0/16", "nextHopIp": "10.10.0.5"}, "static", "ip", "10.10.0.5", False),
    ({"name": "hub", "destRange": "10.8.0.0/16", "nextHopHub": "projects/p/locations/global/hubs/h"}, "static", "hub",
     "projects/p/locations/global/hubs/h", False),
    ({"name": "none", "destRange": "10.7.0.0/16"}, "static", None, None, False),
])
def test_each_route_is_classified_by_its_type_and_next_hop(raw, category, kind, hop, system):
    record = fetcher.route_record(raw)
    assert (record["category"], record["next_hop_kind"], record["next_hop"], record["system_generated"]) == (
        category, kind, hop, system)
    assert record["default_internet_route"] is False


def test_a_default_destination_that_leaves_through_something_else_is_a_static_route_not_the_internet_route():
    record = fetcher.route_record(ROUTE_VIA_PROXY)
    assert record["default_destination"] is True and record["via_default_internet_gateway"] is False
    assert record["default_internet_route"] is False and record["tags"] == ["app", "needs-proxy"]
    # And the internet gateway for a narrower destination is not the default route either.
    narrow = fetcher.route_record({"name": "n", "destRange": "8.8.8.8/32",
                                   "nextHopGateway": "global/gateways/default-internet-gateway"})
    assert (narrow["via_default_internet_gateway"], narrow["default_internet_route"], narrow["category"]) == (True, False, "static")


def test_a_route_with_two_next_hop_fields_keeps_both():
    record = fetcher.route_record(ROUTE_BGP)
    assert record["next_hops"] == {"vpn_tunnel": "ha-tunnel-0", "ip": "169.254.0.2"}
    assert record["route_status"] == "ACTIVE"


# --- VPN ---

def test_a_vpn_tunnel_never_carries_its_shared_secret_or_the_hash():
    ha = fetcher.vpn_tunnel_record(HA_TUNNEL)
    classic = fetcher.vpn_tunnel_record(CLASSIC_TUNNEL)
    for record in (ha, classic):
        assert not [k for k in record if "secret" in k.lower()]
    blob = json.dumps([ha, classic])
    for secret in ("correct-horse-battery-staple", "Zm9vYmFyHASH", "AOs4oVY4bXHASHHASH", "*************"):
        assert secret not in blob


def test_ha_and_classic_tunnels_report_peer_status_ike_and_router():
    ha = fetcher.vpn_tunnel_record(HA_TUNNEL)
    assert (ha["kind"], ha["status"], ha["established"], ha["ike_version"], ha["peer_ip"]) == (
        "ha", "ESTABLISHED", True, 2, "203.0.113.7")
    assert (ha["vpn_gateway"], ha["vpn_gateway_interface"], ha["target_vpn_gateway"]) == ("ha-gw", 0, None)
    assert (ha["peer_external_gateway"], ha["peer_external_gateway_interface"], ha["router"], ha["region"]) == (
        "onprem", 0, "edge-router", "us-east4")
    classic = fetcher.vpn_tunnel_record(CLASSIC_TUNNEL)
    assert (classic["kind"], classic["established"], classic["ike_version"], classic["router"]) == ("classic", False, 1, None)
    assert (classic["target_vpn_gateway"], classic["vpn_gateway"]) == ("classic-gw", None)
    assert classic["remote_traffic_selector"] == ["192.168.0.0/16"]


def test_vpn_gateways_of_both_kinds_share_one_shape():
    ha = fetcher.vpn_gateway_record(HA_GATEWAY, "ha")
    assert (ha["kind"], ha["network"], ha["region"], ha["stack_type"]) == ("ha", "vpc", "us-east4", "IPV4_ONLY")
    assert [(i["id"], i["ip_address"]) for i in ha["interfaces"]] == [(0, "35.220.0.1"), (1, "35.220.0.2")]
    classic = fetcher.vpn_gateway_record(CLASSIC_GATEWAY, "classic")
    assert (classic["kind"], classic["status"], classic["tunnels"]) == ("classic", "READY", ["classic-tunnel"])
    assert classic["forwarding_rules"] == ["vpn-esp", "vpn-udp500"] and classic["interfaces"] == []
    assert set(ha) == set(classic)


# --- Cloud Routers ---

def test_a_router_lists_its_bgp_peers_without_the_session_password():
    record = fetcher.router_record(EDGE_ROUTER)
    assert (record["name"], record["region"], record["network"], record["bgp_asn"]) == ("edge-router", "us-east4", "vpc", 64512)
    assert (record["bgp_advertise_mode"], record["bgp_advertised_groups"], record["bgp_advertised_ip_ranges"]) == (
        "CUSTOM", ["ALL_SUBNETS"], ["10.10.0.0/16"])
    assert record["bgp_peer_count"] == 2 and record["nat_count"] == 0
    assert record["bgp_peers"][1] == {
        "name": "onprem-peer", "interface_name": "if-0", "ip_address": "169.254.0.1", "peer_ip_address": "169.254.0.2",
        "peer_asn": 65001, "enabled": True, "management_type": "MANAGED_BY_USER", "advertise_mode": "DEFAULT",
        "advertised_groups": [], "advertised_ip_ranges": [], "router_appliance_instance": None,
        "md5_authentication_enabled": True,
    }
    assert (record["bgp_peers"][0]["name"], record["bgp_peers"][0]["enabled"]) == ("disabled-peer", False)
    assert record["interfaces"] == [{"name": "if-0", "ip_range": "169.254.0.1/30", "linked_vpn_tunnel": "ha-tunnel-0",
                                     "linked_interconnect_attachment": None, "subnetwork": None, "management_type": None}]
    assert record["md5_authentication_key_names"] == ["onprem-key"]
    assert "bgp-session-password" not in json.dumps(record)
    # A peer with no `enable` at all is enabled: TRUE is Google's documented default.
    assert fetcher.bgp_peer_record({"name": "p"})["enabled"] is True


def test_a_router_lists_its_nat_gateways_with_subnets_logging_and_endpoint_types():
    record = fetcher.router_record(NAT_ROUTER)
    assert (record["region"], record["nat_count"], record["bgp_peer_count"], record["bgp_asn"]) == ("us-central1", 3, 0, None)
    all_nat, egress, private = record["nats"]
    assert egress == {
        "name": "egress-nat", "type": None, "public": True, "nat_ip_allocate_option": "MANUAL_ONLY",
        "nat_ips": ["nat-ip-1"], "source_subnetwork_ip_ranges_to_nat": "LIST_OF_SUBNETWORKS", "all_subnetworks": False,
        "subnetworks": [{"name": "app", "source_ip_ranges_to_nat": ["PRIMARY_IP_RANGE"], "secondary_ip_range_names": []}],
        "endpoint_types": ["ENDPOINT_TYPE_VM"], "logging_enabled": True, "log_filter": "ERRORS_ONLY",
        "min_ports_per_vm": 64, "max_ports_per_vm": None, "dynamic_port_allocation": False,
        "endpoint_independent_mapping": False, "rule_count": 0,
    }
    assert (all_nat["name"], all_nat["public"], all_nat["all_subnetworks"], all_nat["logging_enabled"]) == (
        "all-nat", True, True, False)
    assert (private["type"], private["public"], private["logging_enabled"]) == ("PRIVATE", False, False)


def test_the_nat_enums_are_the_ones_the_api_defines(gcp_enums):
    assert set(gcp_enums("RouterNat", "type")) == {"PRIVATE", "PUBLIC"}
    options = gcp_enums("RouterNat", "sourceSubnetworkIpRangesToNat")
    assert sorted(o for o in options if o.startswith("ALL_SUBNETWORKS")) == [
        "ALL_SUBNETWORKS_ALL_IP_RANGES", "ALL_SUBNETWORKS_ALL_PRIMARY_IP_RANGES"]
    assert set(gcp_enums("RouterBgpPeer", "enable")) == {"FALSE", "TRUE"}
    assert {"BGP", "STATIC", "SUBNET", "TRANSIT"} == set(gcp_enums("Route", "routeType"))
    assert "ESTABLISHED" in gcp_enums("VpnTunnel", "status") and set(gcp_enums("NetworkPeering", "state")) == {"ACTIVE", "INACTIVE"}


def test_an_interconnect_attachment_never_carries_its_pairing_key():
    record = fetcher.interconnect_attachment_record(ATTACHMENT)
    assert (record["name"], record["region"], record["type"], record["state"]) == ("partner-vlan", "us-east4", "PARTNER", "ACTIVE")
    assert (record["router"], record["encryption"], record["vlan_tag"], record["admin_enabled"]) == ("edge-router", "NONE", 1001, True)
    assert "7e51371e" not in json.dumps(record) and not [k for k in record if "pairing" in k]


# --- summary ---

def test_the_summary_names_every_path_out():
    summary = summary_of(records())
    new = {k: v for k, v in summary.items() if k not in SUMMARY_KEYS_0_1_0}
    assert new == {
        "total_peerings": 2,
        "active_peerings": 1,
        "service_networking_peerings": 1,
        "service_networking_peer_projects": ["a1b2c3d4e5-tp"],
        "peerings_not_service_networking": ["vpc/to-partner"],
        "peerings_exporting_custom_routes": ["vpc/to-partner"],
        "peerings_importing_custom_routes": ["vpc/to-partner"],
        "peerings_exporting_public_ip_subnet_routes": ["vpc/to-partner"],
        "peerings_importing_public_ip_subnet_routes": ["vpc/to-partner"],
        "routes_readable": True,
        "total_routes": 7,
        "subnet_routes": 1,
        "peering_routes": 1,
        "dynamic_routes_listed": 0,
        "default_internet_routes": 2,
        "networks_with_default_internet_route": ["vpc"],
        "networks_without_default_internet_route": ["isolated"],
        "custom_static_routes": 3,
        "custom_static_route_names": ["egress-via-proxy", "to-appliance", "to-onprem"],
        "custom_static_route_next_hop_kinds": ["ilb", "instance", "vpn_tunnel"],
        "vpn_tunnels_readable": True,
        "vpn_gateways_readable": True,
        "total_vpn_tunnels": 2,
        "established_vpn_tunnels": 1,
        "vpn_tunnel_peer_ips": ["198.51.100.9", "203.0.113.7"],
        "ikev1_vpn_tunnels": 1,
        "total_vpn_gateways": 2,
        "ha_vpn_gateways": 1,
        "classic_vpn_gateways": 1,
        "routers_readable": True,
        "total_routers": 2,
        "total_bgp_peers": 2,
        "bgp_peers": ["us-east4/edge-router/disabled-peer", "us-east4/edge-router/onprem-peer"],
        "total_nat_gateways": 3,
        "public_nat_gateways": 2,
        "nat_gateways": ["us-central1/nat-router/all-nat", "us-central1/nat-router/egress-nat", "us-central1/nat-router/private-nat"],
        "nat_gateways_without_logging": ["us-central1/nat-router/all-nat", "us-central1/nat-router/private-nat"],
        "nat_gateways_covering_all_subnetworks": 1,
        "interconnect_attachments_readable": True,
        "total_interconnect_attachments": 1,
        "network_paths_out": ["bgp_peer", "custom_static_route", "default_internet_route", "interconnect_attachment",
                              "nat_gateway", "other_peering", "service_networking_peering", "vpn_gateway", "vpn_tunnel"],
        "network_paths_out_complete": True,
    }


def test_a_network_that_only_reaches_googles_service_network_is_clean_evidence():
    """BitRip's claim: one custom-mode network, one peering to service networking, nothing else."""
    network = fetcher.network_record({**NETWORK, "peerings": [SERVICE_PEERING]})
    data = {"networks": [network], "routes": [fetcher.route_record(r) for r in (ROUTE_SUBNET, ROUTE_PEERING)],
            "vpn_tunnels": [], "vpn_gateways": [], "routers": [], "interconnect_attachments": []}
    summary = summary_of(data)
    assert summary["network_paths_out"] == ["service_networking_peering"] and summary["network_paths_out_complete"] is True
    assert summary["peerings_not_service_networking"] == [] and summary["service_networking_peerings"] == 1
    assert (summary["default_internet_routes"], summary["custom_static_routes"]) == (0, 0)
    assert summary["networks_without_default_internet_route"] == ["vpc"]
    assert (summary["total_bgp_peers"], summary["total_nat_gateways"], summary["total_vpn_tunnels"],
            summary["total_interconnect_attachments"], summary["total_routers"]) == (0, 0, 0, 0, 0)
    assert summary["custom_mode_networks"] == 1 and summary["peered_networks"] == 1


def test_the_0_1_0_summary_fields_keep_their_values_and_a_list_that_was_not_read_says_so():
    data = records()
    old_call = fetcher.summarize(data["networks"], [])
    new_call = summary_of(data)
    assert SUMMARY_KEYS_0_1_0 <= set(old_call)
    assert {k: old_call[k] for k in SUMMARY_KEYS_0_1_0} == {k: new_call[k] for k in SUMMARY_KEYS_0_1_0}
    assert (old_call["total_networks"], old_call["peered_networks"], old_call["custom_mode_networks"]) == (2, 1, 2)
    for key in ("routes_readable", "vpn_tunnels_readable", "vpn_gateways_readable", "routers_readable",
                "interconnect_attachments_readable"):
        assert old_call[key] is False
    assert old_call["network_paths_out_complete"] is False
    # Peerings come with the networks, so they are still reported; nothing else is claimed.
    assert old_call["network_paths_out"] == ["other_peering", "service_networking_peering"]
    assert old_call["networks_without_default_internet_route"] == [] and old_call["default_internet_routes"] == 0


def test_one_unread_list_makes_the_paths_incomplete():
    summary = summary_of(records(), routers=None)
    assert summary["routers_readable"] is False and summary["network_paths_out_complete"] is False
    assert "nat_gateway" not in summary["network_paths_out"] and summary["total_nat_gateways"] == 0


def test_the_paths_are_not_complete_when_the_networks_were_not_read():
    """Peerings come with the networks. Every other list read and the networks not: the paths out are not known."""
    data = records()
    summary = fetcher.summarize([], [], api_readable=False, networks_readable=False,
                                **{k: [] for k in ("routes", "vpn_tunnels", "vpn_gateways", "routers",
                                                   "interconnect_attachments")})
    assert summary["network_paths_out"] == [] and summary["network_paths_out_complete"] is False
    # Subnets alone failing leaves the paths complete: no path out is read from the subnets.
    lists = {k: data[k] for k in ("routes", "vpn_tunnels", "vpn_gateways", "routers", "interconnect_attachments")}
    assert fetcher.summarize(data["networks"], [], api_readable=False, **lists)["network_paths_out_complete"] is True


def test_a_listed_dynamic_route_is_a_path_out_even_with_no_bgp_peer_in_this_project():
    """A route learned from somewhere else (BGP or transit, for example through a Network Connectivity Center hub
    whose router lives in another project) leaves the network although this project shows no BGP peer."""
    network = fetcher.network_record({**NETWORK, "peerings": []})
    hub_route = {"name": "from-hub", "network": VPC, "destRange": "172.16.0.0/12", "routeType": "TRANSIT",
                 "nextHopHub": "projects/hub-proj/locations/global/hubs/core"}
    for raw in (ROUTE_BGP, hub_route):
        data = {"networks": [network], "routes": [fetcher.route_record(raw)], "vpn_tunnels": [], "vpn_gateways": [],
                "routers": [], "interconnect_attachments": []}
        summary = summary_of(data)
        assert (summary["dynamic_routes_listed"], summary["total_bgp_peers"]) == (1, 0)
        assert summary["network_paths_out"] == ["dynamic_route"], raw["name"]


def test_the_peer_projects_of_service_networking_peerings_are_named_in_the_summary():
    """The service networking verdict goes by two names a customer could also choose, so the peer project is given
    beside it: Google's tenant project, which a validator can pin."""
    lookalike = {"name": "servicenetworking-googleapis-com", "state": "ACTIVE",
                 "network": "https://www.googleapis.com/compute/v1/projects/someone-else/global/networks/servicenetworking"}
    assert fetcher.peering_record(lookalike)["service_networking"] is True  # the limit of a name test
    networks = [fetcher.network_record({**NETWORK, "peerings": [SERVICE_PEERING]}),
                fetcher.network_record({"name": "other", "autoCreateSubnetworks": False, "peerings": [lookalike]})]
    summary = fetcher.summarize(networks, [])
    assert summary["service_networking_peerings"] == 2
    assert summary["service_networking_peer_projects"] == ["a1b2c3d4e5-tp", "someone-else"]


# --- against Google's own definitions (needs the gcp extra) ---

@pytest.fixture(name="gcp_enums")
def gcp_enums_fixture():
    pytest.importorskip("googleapiclient", reason="needs the gcp extra: pip install -e '.[gcp]'")
    from tests.gcp_fake import _document

    schemas = _document("compute", "v1")["schemas"]
    return lambda schema, field: schemas[schema]["properties"][field]["enum"]


@pytest.fixture(name="compute_v1")
def compute_v1_fixture():
    return pytest.importorskip("google.cloud.compute_v1", reason="needs the gcp extra: pip install -e '.[gcp]'")


REST_FIXTURES = [
    ("Network", [NETWORK, ISOLATED_NETWORK], fetcher.network_record),
    ("Route", [*ROUTES, ROUTE_BGP], fetcher.route_record),
    ("VpnTunnel", [HA_TUNNEL, CLASSIC_TUNNEL], fetcher.vpn_tunnel_record),
    ("VpnGateway", [HA_GATEWAY], lambda raw: fetcher.vpn_gateway_record(raw, "ha")),
    ("TargetVpnGateway", [CLASSIC_GATEWAY], lambda raw: fetcher.vpn_gateway_record(raw, "classic")),
    ("Router", [EDGE_ROUTER, NAT_ROUTER], fetcher.router_record),
    ("InterconnectAttachment", [ATTACHMENT], fetcher.interconnect_attachment_record),
]


def test_fixtures_use_fields_the_api_defines():
    pytest.importorskip("googleapiclient", reason="needs the gcp extra: pip install -e '.[gcp]'")
    for schema, fixtures, _record in REST_FIXTURES:
        for fixture in fixtures:
            assert unknown_fields("compute", "v1", schema, fixture) == [], schema


def gapic_dict(compute_v1, message: str, rest: dict) -> dict:
    cls = getattr(compute_v1, message)
    return cls.to_dict(cls.from_json(json.dumps(rest)))


def test_the_api_does_return_the_secret_fields_this_fetcher_drops(compute_v1):
    """Proof that the drop matters: the library hands these over, under these names."""
    tunnel = gapic_dict(compute_v1, "VpnTunnel", CLASSIC_TUNNEL)
    assert tunnel["shared_secret"] == "correct-horse-battery-staple" and tunnel["shared_secret_hash"] == "Zm9vYmFyHASH"
    router = gapic_dict(compute_v1, "Router", EDGE_ROUTER)
    assert router["md5_authentication_keys"] == [{"name": "onprem-key", "key": "bgp-session-password"}]
    attachment = gapic_dict(compute_v1, "InterconnectAttachment", ATTACHMENT)
    assert attachment["pairing_key"].startswith("7e51371e")
    blob = json.dumps([fetcher.vpn_tunnel_record(tunnel), fetcher.router_record(router),
                       fetcher.interconnect_attachment_record(attachment)])
    for secret in ("correct-horse-battery-staple", "Zm9vYmFyHASH", "bgp-session-password", "7e51371e"):
        assert secret not in blob


# Every field of these resources that holds a secret or key material, by its path in the API description.
SECRET_FIELDS = {
    "VpnTunnel": ["VpnTunnel.sharedSecret", "VpnTunnel.sharedSecretHash"],
    "Router": ["Router.md5AuthenticationKeys[].key"],
    "InterconnectAttachment": ["InterconnectAttachment.pairingKey"],
}
SECRET_NAME = ("secret", "password", "privatekey", "pairingkey", "md5authenticationkeys[].key", "hash")
# Fields whose name matches SECRET_NAME but that hold no secret: fingerprints (optimistic-locking tokens) and settings.
NOT_SECRET = ("fingerprint", "labelFingerprint", "md5AuthenticationKeyName", "bgpMd5")


def _paths(value, found=None):
    """Every "<<path>>" marker in a filled resource."""
    found = set() if found is None else found
    if isinstance(value, dict):
        for child in value.values():
            _paths(child, found)
    elif isinstance(value, list):
        for child in value:
            _paths(child, found)
    elif isinstance(value, str) and value.startswith("<<"):
        found.add(value[2:-2])
    return found


@pytest.mark.parametrize("message, to_record", [
    ("VpnTunnel", lambda raw: fetcher.vpn_tunnel_record(raw)),
    ("Router", lambda raw: fetcher.router_record(raw)),
    ("InterconnectAttachment", lambda raw: fetcher.interconnect_attachment_record(raw)),
    ("VpnGateway", lambda raw: fetcher.vpn_gateway_record(raw, "ha")),
    ("TargetVpnGateway", lambda raw: fetcher.vpn_gateway_record(raw, "classic")),
    ("Route", lambda raw: fetcher.route_record(raw)),
    ("Network", lambda raw: fetcher.network_record(raw)),
    ("Subnetwork", lambda raw: fetcher.subnet_record(raw)),
])
def test_no_secret_bearing_field_of_any_resource_reaches_the_evidence(compute_v1, message, to_record):
    """Each resource with every field the API defines set to a marker of its own path, through the client library
    and through the record function. No marker of a secret-bearing field may come out, by either spelling."""
    rest = filled(message)
    every_path = _paths(rest)
    secret = {p for p in every_path
              if any(word in p.replace("_", "").lower() for word in SECRET_NAME)
              and not p.endswith(NOT_SECRET)}
    assert secret == set(SECRET_FIELDS.get(message, [])), "the list of secret fields above is out of date"
    # The installed client library does carry each of them (so the record function is what keeps them out).
    through_library = gapic_dict(compute_v1, message, rest)
    assert secret <= _paths(through_library)
    for shape in (rest, through_library):
        written = _paths(to_record(shape))
        assert not written & secret, f"{message}: {sorted(written & secret)} reached the evidence"
        blob = json.dumps(to_record(shape))
        for path in secret:
            assert path not in blob


def test_gapic_to_dict_spells_the_fields_the_way_the_record_functions_read_them(compute_v1):
    router = gapic_dict(compute_v1, "Router", NAT_ROUTER)
    assert router["nats"][1]["type_"] == "PUBLIC" and "type_" not in router["nats"][0]
    edge = gapic_dict(compute_v1, "Router", EDGE_ROUTER)
    assert edge["bgp"]["advertised_ip_ranges"][0]["range_"] == "10.10.0.0/16"
    assert gapic_dict(compute_v1, "InterconnectAttachment", ATTACHMENT)["type_"] == "PARTNER"
    assert gapic_dict(compute_v1, "InterconnectAttachment", ATTACHMENT)["vlan_tag8021q"] == 1001
    route = gapic_dict(compute_v1, "Route", ROUTE_INTERNET)
    assert route["next_hop_gateway"].endswith("default-internet-gateway") and route["dest_range"] == "0.0.0.0/0"
    peering = gapic_dict(compute_v1, "Network", NETWORK)["peerings"][0]
    assert peering["import_subnet_routes_with_public_ip"] is True and peering["state_details"].startswith("[2026")
    # Interface 0 must survive: 0 is a value, not "absent".
    assert gapic_dict(compute_v1, "VpnTunnel", HA_TUNNEL)["vpn_gateway_interface"] == 0


def test_every_record_is_the_same_from_the_rest_shape_and_from_gapic_to_dict(compute_v1):
    for message, fixtures, to_record in REST_FIXTURES:
        for fixture in fixtures:
            assert to_record(gapic_dict(compute_v1, message, fixture)) == to_record(fixture), f"{message} {fixture['name']}"


# --- main() through the real Compute clients, with canned HTTP answers (needs the gcp extra) ---

SUBNET = {"name": "app", "id": "61", "region": EAST, "network": VPC, "ipCidrRange": "10.10.0.0/24",
          "privateIpGoogleAccess": True, "logConfig": {"enable": True}}

METHODS = [
    "compute.networks.list", "compute.subnetworks.aggregatedList", "compute.routes.list",
    "compute.vpnTunnels.aggregatedList", "compute.vpnGateways.aggregatedList",
    "compute.targetVpnGateways.aggregatedList", "compute.routers.aggregatedList",
    "compute.interconnectAttachments.aggregatedList",
]
PATTERNS = {
    "networks": r"/global/networks(\?|$)", "subnetworks": r"/aggregated/subnetworks(\?|$)",
    "routes": r"/global/routes(\?|$)", "vpn_tunnels": r"/aggregated/vpnTunnels(\?|$)",
    "vpn_gateways": r"/aggregated/vpnGateways(\?|$)", "target_vpn_gateways": r"/aggregated/targetVpnGateways(\?|$)",
    "routers": r"/aggregated/routers(\?|$)", "interconnect_attachments": r"/aggregated/interconnectAttachments(\?|$)",
}


def route(fake, **replace):
    """One answer per call the fetcher makes; a keyword replaces one. A tuple of answers is served in order."""
    answers = {
        "networks": listed([NETWORK, ISOLATED_NETWORK]),
        "subnetworks": aggregated("SubnetworksScopedList", [SUBNET]),
        "routes": listed(ROUTES),
        "vpn_tunnels": aggregated("VpnTunnelsScopedList", [HA_TUNNEL, CLASSIC_TUNNEL]),
        "vpn_gateways": aggregated("VpnGatewaysScopedList", [HA_GATEWAY]),
        "target_vpn_gateways": aggregated("TargetVpnGatewaysScopedList", [CLASSIC_GATEWAY]),
        "routers": aggregated("RoutersScopedList", [EDGE_ROUTER, NAT_ROUTER]),
        "interconnect_attachments": aggregated("InterconnectAttachmentsScopedList", [ATTACHMENT]),
    }
    answers.update(replace)
    for key, answer in answers.items():
        fake.on(PATTERNS[key], *(answer if isinstance(answer, tuple) else (answer,)))
    return fake


def test_main_reads_every_list_through_the_real_clients_with_no_secret_in_the_evidence(compute_fake, monkeypatch, tmp_path):
    route(compute_fake,
          routes=(listed(ROUTES[:3], next_page_token="page2"), listed(ROUTES[3:])),
          routers=(aggregated("RoutersScopedList", [EDGE_ROUTER], next_page_token="page2"),
                   aggregated("RoutersScopedList", [NAT_ROUTER])))
    code, evidence, status = compute_fake.run_main(fetcher, monkeypatch, tmp_path, environment="prod")
    assert (code, status) == (0, None)
    assert sorted(compute_fake.method_ids) == sorted(METHODS + ["compute.routes.list", "compute.routers.aggregatedList"])
    assert "projects/proj-a/global/routes?pageToken=page2" in compute_fake.calls
    assert "projects/proj-a/aggregated/routers?pageToken=page2" in compute_fake.calls
    results, summary = evidence["results"], evidence["summary"]
    assert set(results) == {"networks", "subnets", "routes", "vpn_tunnels", "vpn_gateways", "routers", "interconnect_attachments"}
    assert [n["name"] for n in results["networks"]] == ["isolated", "vpc"]
    assert [p["peer_project"] for p in results["networks"][1]["peering_details"]] == ["a1b2c3d4e5-tp", "partner-proj"]
    assert [s["name"] for s in results["subnets"]] == ["app"] and results["subnets"][0]["flow_logs_enabled"] is True
    assert [(r["network"], r["dest_range"], r["name"]) for r in results["routes"]] == [
        ("isolated", "172.16.0.0/12", "to-appliance"),
        ("vpc", "0.0.0.0/0", "default-route-1a2b"), ("vpc", "0.0.0.0/0", "egress-via-proxy"),
        ("vpc", "10.10.0.0/24", "default-route-9f8e"), ("vpc", "10.50.0.0/24", "peering-route-77aa"),
        ("vpc", "192.168.0.0/16", "to-onprem"), ("vpc", "::/0", "default-route-v6"),
    ]
    assert [(t["name"], t["kind"], t["peer_ip"], t["ike_version"]) for t in results["vpn_tunnels"]] == [
        ("classic-tunnel", "classic", "198.51.100.9", 1), ("ha-tunnel-0", "ha", "203.0.113.7", 2)]
    assert [(g["kind"], g["name"]) for g in results["vpn_gateways"]] == [("classic", "classic-gw"), ("ha", "ha-gw")]
    assert [(r["region"], r["name"]) for r in results["routers"]] == [("us-central1", "nat-router"), ("us-east4", "edge-router")]
    assert results["routers"][1]["bgp_peers"][1]["peer_asn"] == 65001
    assert [n["name"] for n in results["routers"][0]["nats"]] == ["all-nat", "egress-nat", "private-nat"]
    assert results["interconnect_attachments"][0]["vlan_tag"] == 1001
    assert summary["compute_api_readable"] is True and summary["network_paths_out_complete"] is True
    assert (summary["total_networks"], summary["total_subnets"], summary["default_internet_routes"]) == (2, 1, 2)
    assert summary["bgp_peers"] == ["us-east4/edge-router/disabled-peer", "us-east4/edge-router/onprem-peer"]
    metadata = evidence["metadata"]
    assert (metadata["project"], metadata["environment"]) == ("proj-a", "prod")
    assert metadata["partial_failure"] is False and metadata["api_failures"] == []
    assert "skipped_calls" not in metadata
    assert (tmp_path / "evidence" / "gcp_vpc_network_configuration_proj-a.json").exists()
    blob = json.dumps(evidence)
    for secret in ("correct-horse-battery-staple", "Zm9vYmFyHASH", "AOs4oVY4bXHASHHASH", "bgp-session-password", "7e51371e",
                   "shared_secret", "sharedSecret", "pairing_key", "*************"):
        assert secret not in blob
    compute_fake.assert_clean()


def test_an_isolated_project_is_clean_evidence(compute_fake, monkeypatch, tmp_path):
    route(compute_fake,
          networks=listed([{**NETWORK, "peerings": [SERVICE_PEERING]}]), routes=listed([ROUTE_SUBNET, ROUTE_PEERING]),
          vpn_tunnels=aggregated("VpnTunnelsScopedList", []), vpn_gateways=aggregated("VpnGatewaysScopedList", []),
          target_vpn_gateways=aggregated("TargetVpnGatewaysScopedList", []), routers=aggregated("RoutersScopedList", []),
          interconnect_attachments=aggregated("InterconnectAttachmentsScopedList", []))
    code, evidence, _status = compute_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 0
    summary = evidence["summary"]
    assert summary["network_paths_out"] == ["service_networking_peering"] and summary["network_paths_out_complete"] is True
    assert (summary["total_networks"], summary["custom_mode_networks"], summary["total_peerings"]) == (1, 1, 1)
    assert evidence["results"]["routers"] == [] and summary["routers_readable"] is True
    assert sorted(compute_fake.method_ids) == sorted(METHODS)
    compute_fake.assert_clean()


def test_an_api_that_was_never_enabled_is_evidence_not_a_failure(compute_fake, monkeypatch, tmp_path):
    compute_fake.on(r".", service_disabled("compute.googleapis.com"))
    code, evidence, status = compute_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    summary = evidence["summary"]
    assert summary["compute_api_readable"] is False and summary["routes_readable"] is False
    assert summary["network_paths_out"] == [] and summary["network_paths_out_complete"] is False
    assert evidence["metadata"]["partial_failure"] is False
    assert [s["operation"] for s in evidence["metadata"]["skipped_calls"]] == METHODS


def test_a_denied_router_list_fails_the_run_and_does_not_claim_there_is_no_nat_or_bgp(compute_fake, monkeypatch, tmp_path):
    route(compute_fake, routers=permission_denied("compute.routers.list"))
    code, evidence, status = compute_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert status["code"] == "not_authorized" and "compute.routers.aggregatedList" in status["error"]
    assert evidence["metadata"]["partial_failure"] is True
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == ["compute.routers.aggregatedList"]
    summary = evidence["summary"]
    assert summary["routers_readable"] is False and summary["network_paths_out_complete"] is False
    # What 0.1.0 collected is intact.
    assert summary["compute_api_readable"] is True and summary["total_networks"] == 2


def test_one_kind_of_vpn_gateway_failing_keeps_neither(compute_fake, monkeypatch, tmp_path):
    route(compute_fake, target_vpn_gateways=permission_denied("compute.targetVpnGateways.list"))
    code, evidence, _status = compute_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert evidence["results"]["vpn_gateways"] == [] and evidence["summary"]["vpn_gateways_readable"] is False
    assert evidence["summary"]["total_vpn_tunnels"] == 2


def test_a_second_page_that_fails_keeps_no_partial_list(compute_fake, monkeypatch, tmp_path):
    route(compute_fake, vpn_tunnels=(aggregated("VpnTunnelsScopedList", [HA_TUNNEL], next_page_token="page2"),
                                     permission_denied("compute.vpnTunnels.list")))
    code, evidence, _status = compute_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert evidence["results"]["vpn_tunnels"] == [] and evidence["summary"]["vpn_tunnels_readable"] is False
    assert "vpn_tunnel" not in evidence["summary"]["network_paths_out"]


def test_a_region_compute_could_not_reach_fails_the_list_instead_of_shortening_it(compute_fake, monkeypatch, tmp_path):
    """An aggregated list can answer 200 with a region marked UNREACHABLE. Its routers and NAT gateways are then
    unknown, which must not read as "none"."""
    partial = aggregated("RoutersScopedList", [NAT_ROUTER])
    partial["items"]["regions/us-west9"] = {"warning": {"code": "UNREACHABLE", "message": "Scope 'regions/us-west9' is unreachable."}}
    route(compute_fake, routers=partial)
    code, evidence, status = compute_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and "compute.routers.aggregatedList" in status["error"] and "us-west9" in status["error"]
    assert status["code"] == "target_unreachable"
    summary = evidence["summary"]
    assert summary["routers_readable"] is False and summary["network_paths_out_complete"] is False
    assert evidence["results"]["routers"] == [] and "nat_gateway" not in summary["network_paths_out"]


def test_a_denied_network_list_leaves_the_paths_incomplete(compute_fake, monkeypatch, tmp_path):
    route(compute_fake, networks=permission_denied("compute.networks.list"))
    code, evidence, _status = compute_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    summary = evidence["summary"]
    assert summary["compute_api_readable"] is False and summary["routes_readable"] is True
    # The peerings were not read, so the list of paths may be short.
    assert summary["network_paths_out_complete"] is False and summary["total_peerings"] == 0


def test_a_role_with_only_the_0_1_0_permissions_fails_and_keeps_the_0_1_0_evidence(compute_fake, monkeypatch, tmp_path):
    new_calls = ["routes", "vpn_tunnels", "vpn_gateways", "target_vpn_gateways", "routers", "interconnect_attachments"]
    route(compute_fake, **{key: permission_denied(f"compute.{key}.list") for key in new_calls})
    code, evidence, status = compute_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "not_authorized"
    assert sorted(f["operation"] for f in evidence["metadata"]["api_failures"]) == sorted(set(METHODS) - {
        "compute.networks.list", "compute.subnetworks.aggregatedList"})
    summary = evidence["summary"]
    assert summary["compute_api_readable"] is True and (summary["total_networks"], summary["total_subnets"]) == (2, 1)
    assert [n["name"] for n in evidence["results"]["networks"]] == ["isolated", "vpc"]
    assert summary["network_paths_out_complete"] is False


def test_a_misnamed_region_field_fails_instead_of_reading_as_none(compute_fake, monkeypatch):
    route(compute_fake).install(fetcher, monkeypatch)
    collector = fetcher.Collector(fetcher.logger)
    creds = fetcher.credentials()
    assert fetcher.collect_regional("proj-a", creds, collector, "op", "RoutersClient", "router", "Router",
                                    fetcher.router_record) is None
    assert collector.failures[0]["type"] == "AttributeError"
    assert len(fetcher.collect_regional("proj-a", creds, collector, "op", "RoutersClient", "routers", "Router",
                                        fetcher.router_record)) == 2
