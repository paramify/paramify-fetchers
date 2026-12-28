#!/usr/bin/env python3
"""Azure VPN gateways, their connections' IKE/IPsec settings, and local network gateways."""

import logging
import os
import sys
from pathlib import Path

from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from azure_common import (  # noqa: E402
    NOT_REGISTERED,
    REGISTRATION_UNKNOWN,
    Collector,
    arm_client_kwargs,
    bad_read_scope_exit,
    basename,
    build_payload,
    classify_failure_code,
    coverage_percentage,
    credential,
    failure_reason,
    model_attr,
    provider_registration_status,
    read_scope_ok,
    report_failure,
    resolve_subscription,
    resource_group_from_id,
    sanitize_for_filename,
    write_evidence,
)
from resource_exclusions import ResourceExclusions, taken_out  # noqa: E402
from scope_exclusions import excluded_item  # noqa: E402
from vpn_crypto import (  # noqa: E402
    VPN_GATEWAY_DEFAULT_WEAK,
    effective_weak_algorithms,
    ike_is_v2,
    policy_source,
    project_ipsec_policy,
)

logger = logging.getLogger("azure_vpn_gateway_configuration")

IPSEC_CONNECTION_TYPES = ("ipsec", "vnet2vnet")
GROUP_LIST_OPERATIONS = (
    "network.virtual_network_gateways.list(",
    "network.virtual_network_gateway_connections.list(",
    "network.local_network_gateways.list(",
)


def project_gateway(gw) -> dict:
    sku = model_attr(gw, "sku")
    bgp = model_attr(gw, "bgp_settings")
    p2s = model_attr(gw, "vpn_client_configuration")
    return {
        "id": model_attr(gw, "id"),
        "name": model_attr(gw, "name"),
        "location": model_attr(gw, "location"),
        "tags": model_attr(gw, "tags"),
        "gateway_type": model_attr(gw, "gateway_type"),
        "vpn_type": model_attr(gw, "vpn_type"),
        "vpn_gateway_generation": model_attr(gw, "vpn_gateway_generation"),
        "sku_name": model_attr(sku, "name"),
        "sku_tier": model_attr(sku, "tier"),
        "active_active": model_attr(gw, "active_active"),
        "enable_bgp": model_attr(gw, "enable_bgp"),
        "bgp_asn": model_attr(bgp, "asn"),
        "disable_ip_sec_replay_protection": model_attr(gw, "disable_ip_sec_replay_protection"),
        "provisioning_state": model_attr(gw, "provisioning_state"),
        "p2s": None if p2s is None else {
            "vpn_client_protocols": model_attr(p2s, "vpn_client_protocols") or [],
            "vpn_authentication_types": model_attr(p2s, "vpn_authentication_types") or [],
            "vpn_client_address_prefixes": model_attr(
                model_attr(p2s, "vpn_client_address_pool"), "address_prefixes"
            ) or [],
            "aad_tenant": model_attr(p2s, "aad_tenant"),
            "root_certificates": len(model_attr(p2s, "vpn_client_root_certificates") or []),
            "revoked_certificates": len(model_attr(p2s, "vpn_client_revoked_certificates") or []),
            "radius_servers": len(model_attr(p2s, "radius_servers") or [])
            + (1 if model_attr(p2s, "radius_server_address") else 0),
            "ipsec_policies": [
                project_ipsec_policy(p) for p in (model_attr(p2s, "vpn_client_ipsec_policies") or [])
            ],
        },
    }


def project_connection(conn) -> dict:
    gw1 = model_attr(model_attr(conn, "virtual_network_gateway1"), "id")
    gw2 = model_attr(model_attr(conn, "virtual_network_gateway2"), "id")
    lng = model_attr(model_attr(conn, "local_network_gateway2"), "id")
    return {
        "id": model_attr(conn, "id"),
        "name": model_attr(conn, "name"),
        "location": model_attr(conn, "location"),
        "tags": model_attr(conn, "tags"),
        "connection_type": model_attr(conn, "connection_type"),
        "connection_protocol": model_attr(conn, "connection_protocol"),
        "connection_mode": model_attr(conn, "connection_mode"),
        "connection_status": model_attr(conn, "connection_status"),
        "authentication_type": model_attr(conn, "authentication_type"),
        "enable_bgp": model_attr(conn, "enable_bgp"),
        "use_policy_based_traffic_selectors": model_attr(conn, "use_policy_based_traffic_selectors"),
        "dpd_timeout_seconds": model_attr(conn, "dpd_timeout_seconds"),
        "virtual_network_gateway1": basename(gw1),
        "virtual_network_gateway2": basename(gw2),
        "local_network_gateway2": basename(lng),
        "ipsec_policies": [project_ipsec_policy(p) for p in (model_attr(conn, "ipsec_policies") or [])],
        "provisioning_state": model_attr(conn, "provisioning_state"),
    }


def project_local_gateway(lng) -> dict:
    space = model_attr(lng, "local_network_address_space")
    return {
        "id": model_attr(lng, "id"),
        "name": model_attr(lng, "name"),
        "location": model_attr(lng, "location"),
        "gateway_ip_address": model_attr(lng, "gateway_ip_address"),
        "fqdn": model_attr(lng, "fqdn"),
        "address_prefixes": model_attr(space, "address_prefixes") or [],
        "bgp_asn": model_attr(model_attr(lng, "bgp_settings"), "asn"),
        "provisioning_state": model_attr(lng, "provisioning_state"),
    }


def gateway_record(gw: dict) -> dict:
    return {
        **gw,
        "resource_group": resource_group_from_id(gw.get("id")),
        "tags": gw.get("tags") or {},
        "active_active": bool(gw.get("active_active") or False),
        "enable_bgp": bool(gw.get("enable_bgp") or False),
        # The list call returns a placeholder P2S block on gateways that never set P2S up; a client pool is the tell.
        "p2s_enabled": bool(gw.get("p2s") and gw["p2s"]["vpn_client_address_prefixes"]),
    }


def connection_record(conn: dict) -> dict:
    """ikev2 is None for connection types that are not IPsec tunnels (ExpressRoute)."""
    is_ipsec = str(conn.get("connection_type") or "").lower() in IPSEC_CONNECTION_TYPES
    policies = conn.get("ipsec_policies") or []
    return {
        **conn,
        "resource_group": resource_group_from_id(conn.get("id")),
        "tags": conn.get("tags") or {},
        "enable_bgp": bool(conn.get("enable_bgp") or False),
        "use_policy_based_traffic_selectors": bool(
            conn.get("use_policy_based_traffic_selectors") or False
        ),
        "is_ipsec_tunnel": is_ipsec,
        "ikev2": ike_is_v2(conn.get("connection_protocol")) if is_ipsec else None,
        "explicit_ipsec_policy": bool(policies),
        "ipsec_policy_source": policy_source(policies) if is_ipsec else None,
        "weak_ipsec_algorithms": (
            effective_weak_algorithms(policies, VPN_GATEWAY_DEFAULT_WEAK) if is_ipsec else []
        ),
    }


def summarize(gateways: list[dict], connections: list[dict], local_gateways: list[dict]) -> dict:
    tunnels = [c for c in connections if c["is_ipsec_tunnel"]]
    ikev2 = sum(1 for c in tunnels if c["ikev2"] is True)
    ikev1 = sum(1 for c in tunnels if c["ikev2"] is False)
    vpn = [g for g in gateways if str(g.get("gateway_type") or "").lower() == "vpn"]
    return {
        "total_gateways": len(gateways),
        "vpn_gateways": len(vpn),
        # Vpn-type gateways only: an ExpressRoute gateway has neither mode.
        "active_active_gateways": sum(1 for g in vpn if g["active_active"]),
        "p2s_enabled_gateways": sum(1 for g in vpn if g["p2s_enabled"]),
        "total_connections": len(connections),
        "ipsec_connections": len(tunnels),
        "ikev2_connections": ikev2,
        "ikev1_connections": ikev1,
        "ike_version_unknown_connections": len(tunnels) - ikev2 - ikev1,
        "ikev2_percentage": coverage_percentage(ikev2, len(tunnels)),
        "explicit_ipsec_policy_connections": sum(1 for c in tunnels if c["explicit_ipsec_policy"]),
        "azure_default_ipsec_policy_connections": sum(
            1 for c in tunnels if not c["explicit_ipsec_policy"]
        ),
        "connected_connections": sum(
            1 for c in connections if str(c.get("connection_status") or "").lower() == "connected"
        ),
        "weak_ipsec_policy_connections": sum(1 for c in tunnels if c["weak_ipsec_algorithms"]),
        "total_local_network_gateways": len(local_gateways),
    }


def record_connection(conn, owner_ids: dict) -> dict:
    owner_ids[model_attr(conn, "id")] = model_attr(model_attr(conn, "virtual_network_gateway1"), "id")
    return connection_record(project_connection(conn))


def split_connections(connections: list[dict], owner_ids: dict, out_gateways: list[dict],
                      exclusions: ResourceExclusions) -> tuple[list[dict], list[dict]]:
    """A connection leaves on its own match or with the gateway that owns it (gateway1); a connection to an excluded
    gateway2 or local network gateway stays."""
    by_gateway = {(e["id"] or "").lower(): e for e in out_gateways if taken_out(e)}
    kept, excluded = [], []
    for conn in connections:
        owner = by_gateway.get((owner_ids.get(conn["id"]) or "").lower())
        pattern = exclusions.match(conn["id"], conn.get("location"))
        if pattern is not None:
            reason, by, extra = "resource_matched", pattern, {}
        elif owner is not None:
            reason, by, extra = "gateway_matched", owner["pattern"], {"matched_id": owner["id"]}
        else:
            kept.append(conn)
            continue
        excluded.append(excluded_item(
            "connection", conn["name"], by, reason, id=conn["id"],
            resource_group=conn["resource_group"], location=conn.get("location"), **extra))
    return kept, excluded


def collect(subscription_id, cred, collector: Collector, exclusions: ResourceExclusions | None = None,
            excluded: list | None = None):
    """With exclusions, connection status is not read for excluded connections and they are appended to `excluded`.
    All three are None when the resource group list wasn't read."""
    def _clients():
        from azure.mgmt.network import NetworkManagementClient  # lazy

        try:
            from azure.mgmt.resource.resources import ResourceManagementClient  # lazy
        except ImportError:  # pragma: no cover - depends on installed SDK version
            from azure.mgmt.resource import ResourceManagementClient  # lazy
        return (
            ResourceManagementClient(credential=cred, subscription_id=subscription_id, **arm_client_kwargs()),
            NetworkManagementClient(credential=cred, subscription_id=subscription_id, **arm_client_kwargs()),
        )

    clients = collector.guard("network.NetworkManagementClient (init)", _clients)
    if clients is None:
        return None, None, None
    rm, net = clients
    groups = collector.guard(
        "resource.resource_groups.list",
        lambda: sorted(model_attr(g, "name") for g in rm.resource_groups.list()),
    )
    if groups is None:
        return None, None, None
    gateways, connections, local_gateways = [], [], []
    owner_ids: dict = {}
    for rg in groups:
        gateways += collector.guard(
            f"network.virtual_network_gateways.list({rg})",
            lambda: [gateway_record(project_gateway(g)) for g in net.virtual_network_gateways.list(rg)],
            default=[],
        )
        connections += collector.guard(
            f"network.virtual_network_gateway_connections.list({rg})",
            lambda: [record_connection(c, owner_ids) for c in net.virtual_network_gateway_connections.list(rg)],
            default=[],
        )
        local_gateways += collector.guard(
            f"network.local_network_gateways.list({rg})",
            lambda: [project_local_gateway(g) for g in net.local_network_gateways.list(rg)],
            default=[],
        )

    if exclusions:
        gateways, out_gateways = exclusions.split(gateways, "virtual_network_gateway")
        local_gateways, out_local = exclusions.split(local_gateways, "local_network_gateway")
        connections, out_connections = split_connections(connections, owner_ids, out_gateways, exclusions)
        if excluded is not None:
            excluded += out_gateways + out_connections + out_local

    for conn in connections:
        # connection_status is only populated on a per-connection GET, never on list.
        conn["connection_status"] = collector.guard(
            f"network.virtual_network_gateway_connections.get({conn['resource_group']}/{conn['name']})",
            lambda: model_attr(
                net.virtual_network_gateway_connections.get(conn["resource_group"], conn["name"]),
                "connection_status",
            ),
        )

    def by_id(records):
        return sorted(records, key=lambda r: r.get("id") or "")

    return by_id(gateways), by_id(connections), by_id(local_gateways)


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    logging.getLogger("azure").setLevel(logging.WARNING)
    load_dotenv()

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    collector = Collector(logger)

    if not read_scope_ok(collector):
        return bad_read_scope_exit(collector, output_dir, "azure_vpn_gateway_configuration")
    sub = resolve_subscription(collector)
    subscription_id = sub["subscription_id"]
    cred = collector.guard("azure.identity.DefaultAzureCredential", credential)

    gateways = connections = local_gateways = None
    registration = REGISTRATION_UNKNOWN
    excluded: list = []
    exclusions = ResourceExclusions.from_env()
    exclusions.record_invalid(collector)
    if subscription_id and cred is not None:
        registration = provider_registration_status(
            collector, subscription_id, cred, "Microsoft.Network"
        )
        if registration == NOT_REGISTERED:
            logger.warning("Microsoft.Network is not registered on subscription %s", subscription_id)
        gateways, connections, local_gateways = collect(subscription_id, cred, collector, exclusions, excluded)
    elif not subscription_id:
        collector.record(
            "resolve_subscription",
            RuntimeError(
                "no subscription id (set AZURE_SUBSCRIPTION_ID or configure an "
                "ambient Azure credential that can list subscriptions)"
            ),
        )

    if gateways is None or any(f["operation"].startswith(GROUP_LIST_OPERATIONS) for f in collector.failures):
        exclusions.mark_unread()
    exclusions.warn_unmatched(logger)
    listed = gateways is not None
    gateways, connections, local_gateways = gateways or [], connections or [], local_gateways or []
    evidence = build_payload(
        subscription_id=subscription_id,
        subscription_source=sub["subscription_source"],
        collector=collector,
        results={
            "virtual_network_gateways": gateways,
            "connections": connections,
            "local_network_gateways": local_gateways,
            "provider_registration_status": registration,
            "excluded": excluded,
        },
        summary={
            **summarize(gateways, connections, local_gateways),
            "provider_registration_status": registration,
            **exclusions.summary(excluded, ("virtual_network_gateway", "connection", "local_network_gateway"), {
                "virtual_network_gateways": len(gateways) if listed else None,
                "connections": len(connections) if listed else None,
                "local_network_gateways": len(local_gateways) if listed else None}),
        },
    )
    filename = (
        f"azure_vpn_gateway_configuration_{sanitize_for_filename(subscription_id or 'unknown')}.json"
    )
    path = write_evidence(output_dir, filename, evidence)

    if not collector.ok:
        report_failure(
            failure_reason(collector.failures), classify_failure_code(collector.failures)
        )
        return 1
    logger.info("Evidence saved to %s", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
