#!/usr/bin/env python3
"""
GCP VPC Firewall Rules

Every VPC firewall rule in one project with the fields that decide network
exposure: direction, allowed and denied protocol/port ranges, source and
destination ranges, target tags and service accounts, priority, disabled state
and rule logging — the evidence for "is SSH, RDP or anything else open to
0.0.0.0/0". Only `allowed` rules can expose a port, so the exposure fields
derive from those alone; `denied` entries are reported as segmentation context.

Since 0.2.0 it also reads the rules that live outside the VPC firewall: network
firewall policies of the project (global and regional) and, through each network's
effective firewalls, the hierarchical (organization or folder) policies that reach
it. Those rules are normalized the same way and kept in their own list, so "no
firewall policy applies" is a stated answer and an allow rule held in a policy is
no longer invisible.

Ported from Prowler's GCP compute service (Apache-2.0). The firewall policy part is
not in Prowler; its fields come from the Compute Engine v1 resources directly.
"""

import ipaddress
import logging
import os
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

logger = logging.getLogger("gcp_firewall_rules")

# Compute lists no method under cloud-platform.read-only; compute.readonly is its read scope.
SCOPES = ["https://www.googleapis.com/auth/compute.readonly"]

# "The whole internet". Prowler matches only the IPv4 any-address; a dual-stack
# VPC with ::/0 is equally exposed.
INTERNET_RANGES = frozenset({"0.0.0.0/0", "::/0"})

# Ports whose exposure to the internet is the finding, and the service name
# reported for each. 22 (SSH) and 3389 (RDP) are Prowler's two firewall checks;
# the rest are the remote-administration and datastore ports that should never
# answer from 0.0.0.0/0. Deliberately a fixed, documented table rather than a
# config knob: the evidence has to mean the same thing across every project.
SENSITIVE_PORTS = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    135: "msrpc",
    445: "smb",
    1433: "mssql",
    1521: "oracle",
    2375: "docker_api",
    2379: "etcd",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    5900: "vnc",
    6379: "redis",
    9200: "elasticsearch",
    11211: "memcached",
    27017: "mongodb",
}

# Protocols a port number is meaningful for; `all` is handled separately. Every
# SENSITIVE_PORTS entry is TCP, matching Prowler's tcp-only port matching. The API
# takes a protocol by name "or the IP protocol number", so TCP is also "6".
_PORT_PROTOCOLS = ("tcp", "6")


# --- pure transforms ---

def port_spec_covers(spec, port: int) -> bool:
    """True when a Compute `ports` entry covers `port`.

    Entries are a single port ("22") or an inclusive range ("3000-3100"), per
    Prowler's expansion. An unparseable entry counts as no match rather than
    raising: a malformed rule must not take down the collection.
    """
    text = str(spec).strip()
    if "-" in text:
        low, _, high = text.partition("-")
        try:
            return int(low) <= port <= int(high)
        except ValueError:
            return False
    try:
        return int(text) == port
    except ValueError:
        return False


def protocol_rule(entry: dict) -> dict:
    """Normalize one `allowed` / `denied` entry.

    The protocol key is `I_p_protocol` from a GAPIC `to_dict()` (verified against
    google-cloud-compute) and `IPProtocol` over REST, hence the spelling list. No
    `ports` means every port of that protocol — the exposure Prowler flags — so
    `all_ports` states it rather than leaving an empty list to interpret.
    """
    ports = [str(p) for p in (first(entry, "ports") or [])]
    protocol = first(entry, "I_p_protocol", "IPProtocol", "ip_protocol", "i_p_protocol")
    return {
        "protocol": protocol,
        "ports": ports,
        "all_ports": not ports,
    }


def rules_cover_port(rules: list[dict], port: int) -> bool:
    """True when any normalized rule opens `port`."""
    for rule in rules:
        protocol = str(rule.get("protocol") or "").lower()
        if protocol == "all":
            return True
        if protocol not in _PORT_PROTOCOLS:
            continue
        specs = rule.get("ports") or []
        if not specs:
            return True
        if any(port_spec_covers(spec, port) for spec in specs):
            return True
    return False


def rules_cover_every_port(rules: list[dict]) -> bool:
    """True when any rule opens every port of its protocol (or every protocol)."""
    return any(
        str(rule.get("protocol") or "").lower() == "all" or not (rule.get("ports") or [])
        for rule in rules
    )


def firewall_record(firewall: dict) -> dict:
    """Normalize one firewall rule into an evidence record."""
    allowed = [protocol_rule(r) for r in (first(firewall, "allowed") or [])]
    denied = [protocol_rule(r) for r in (first(firewall, "denied") or [])]
    source_ranges = sorted(first(firewall, "sourceRanges", "source_ranges") or [])
    destination_ranges = sorted(
        first(firewall, "destinationRanges", "destination_ranges") or []
    )
    source_tags = sorted(first(firewall, "sourceTags", "source_tags") or [])
    source_service_accounts = sorted(
        first(firewall, "sourceServiceAccounts", "source_service_accounts") or []
    )
    target_tags = sorted(first(firewall, "targetTags", "target_tags") or [])
    target_service_accounts = sorted(
        first(firewall, "targetServiceAccounts", "target_service_accounts") or []
    )
    log_config = first(firewall, "logConfig", "log_config") or {}
    direction = first(firewall, "direction")
    disabled = bool(first(firewall, "disabled"))

    ingress = str(direction or "").upper() == "INGRESS"
    from_internet = bool(INTERNET_RANGES & set(source_ranges))
    # Egress, deny and disabled rules expose nothing; all three are still reported.
    exposing = ingress and from_internet and not disabled and bool(allowed)

    return {
        "name": first(firewall, "name"),
        "id": first(firewall, "id"),
        "description": first(firewall, "description"),
        "network": basename(first(firewall, "network")),
        "direction": direction,
        "priority": first(firewall, "priority"),
        "disabled": disabled,
        "enforced": not disabled,
        # A rule carries either `allowed` or `denied`, never both.
        "action": "allow" if allowed else ("deny" if denied else None),
        "allowed": allowed,
        "denied": denied,
        "source_ranges": source_ranges,
        "destination_ranges": destination_ranges,
        "source_tags": source_tags,
        "source_service_accounts": source_service_accounts,
        "target_tags": target_tags,
        "target_service_accounts": target_service_accounts,
        # No target selector means the rule hits every instance in the network.
        "applies_to_all_instances": not target_tags and not target_service_accounts,
        "source_includes_internet": from_internet,
        "open_to_internet": exposing,
        "exposes_all_ports": exposing and rules_cover_every_port(allowed),
        "internet_exposed_sensitive_services": sorted(
            {
                service
                for port, service in SENSITIVE_PORTS.items()
                if rules_cover_port(allowed, port)
            }
        )
        if exposing
        else [],
        "logging_enabled": bool(first(log_config, "enable")),
        "log_metadata": first(log_config, "metadata"),
        "creation_timestamp": first(firewall, "creationTimestamp", "creation_timestamp"),
    }


# --- pure transforms added in 0.2.0: firewall policies ---
#
# A firewall policy is a second place rules live, beside the VPC rules above: a network
# firewall policy (global or regional) belongs to the project and is associated with
# networks; a hierarchical policy belongs to the organization or a folder and reaches
# the project's networks from above. Their rules are kept in their own list so that
# `firewall_rules` and every 0.1.0 summary field mean exactly what they meant.

# NetworksGetEffectiveFirewallsResponse.firewallPolicys[].type -> the kind reported.
_EFFECTIVE_POLICY_KINDS = {
    "HIERARCHY": "hierarchical",
    "NETWORK": "global_network",
    "SYSTEM": "system",
}
# Kinds a customer or their organization writes. A system policy is Google's own.
_CUSTOMER_POLICY_KINDS = frozenset({"hierarchical", "global_network", "regional_network"})

# srcNetworkType values that keep a rule to traffic that does not come from the
# internet, whatever its IP ranges say (Google ANDs the network type with the other
# source parameters). A value this code does not know is not treated as a limit.
_NON_INTERNET_NETWORK_TYPES = frozenset({"NON_INTERNET", "INTRA_VPC", "VPC_NETWORKS"})

SOURCE_EFFECTIVE = "effective_firewalls"
SOURCE_POLICY_LIST = "policy_list"


def layer4_config(entry: dict) -> dict:
    """Normalize one `match.layer4Configs` entry into the shape `protocol_rule` gives.

    The key is `ipProtocol` over REST and `ip_protocol` from a GAPIC `to_dict()`: not
    the `IPProtocol` / `I_p_protocol` of a VPC rule's `allowed` entry.
    """
    ports = [str(p) for p in (first(entry, "ports") or [])]
    return {
        "protocol": first(entry, "ipProtocol", "ip_protocol"),
        "ports": ports,
        "all_ports": not ports,
    }


def is_any_address(cidr) -> bool:
    """True for a range that holds every address: 0.0.0.0/0, ::/0, or another spelling of either."""
    text = str(cidr or "").strip()
    if text in INTERNET_RANGES:
        return True
    try:
        return ipaddress.ip_network(text, strict=False).prefixlen == 0
    except ValueError:
        return False


# Actions that hand a packet on or drop it. Every other action lets the connection in:
# "allow", and "apply_security_profile_group", which sends it through layer 7 inspection
# and then delivers it. An action this code does not know is not assumed to be harmless.
_NON_ADMITTING_ACTIONS = frozenset({"deny", "goto_next"})

# What a rule with no layer 4 configuration matches: every protocol and every port.
_ALL_PROTOCOLS = {"protocol": "all", "ports": [], "all_ports": True}


def _secure_tags(tags) -> list[str]:
    return sorted(str(first(t, "name")) for t in (tags or []) if first(t, "name"))


def policy_rule_record(
    rule: dict,
    *,
    policy: str | None,
    policy_kind: str,
    policy_short_name: str | None = None,
    policy_scope: str | None = None,
    network: str | None = None,
    source: str = SOURCE_POLICY_LIST,
) -> dict:
    """Normalize one firewall policy rule, in the VPC rule's shape where the meaning is the same.

    `network` is the network of this project the rule reaches; None for a rule of a
    policy that is associated with no network, which enforces nothing.

    The exposure fields are computed as for a VPC rule: an enabled INGRESS rule that
    lets connections in and whose source IP ranges hold 0.0.0.0/0 or ::/0. Three
    things differ, because the API differs. "goto_next" lets nothing in: every policy
    ends in goto_next rules from 0.0.0.0/0 that only hand the packet on. Every action
    other than "deny" and "goto_next" does let the connection in, so
    "apply_security_profile_group" (layer 7 inspection, then delivery) counts like
    "allow". A source network type of NON_INTERNET, INTRA_VPC or VPC_NETWORKS keeps the
    rule off the internet even with an any-address range. And a rule with no layer 4
    configuration matches every protocol and port (Google: "If you omit Layer 4
    configuration information, the firewall policy rule applies to all protocols and
    all destination ports"), so it is judged as protocol "all".
    """
    match = first(rule, "match") or {}
    layer4 = [layer4_config(c) for c in (first(match, "layer4Configs", "layer4_configs") or [])]
    # What the port verdicts are computed from; `layer4_configs` keeps the list as returned.
    effective_layer4 = layer4 or [_ALL_PROTOCOLS]
    source_ranges = sorted(first(match, "srcIpRanges", "src_ip_ranges") or [])
    destination_ranges = sorted(first(match, "destIpRanges", "dest_ip_ranges") or [])
    source_network_type = first(
        match, "srcNetworkType", "src_network_type", "srcNetworkContext", "src_network_context"
    )
    destination_network_type = first(
        match, "destNetworkType", "dest_network_type", "destNetworkContext", "dest_network_context"
    )
    source_address_groups = sorted(first(match, "srcAddressGroups", "src_address_groups") or [])
    source_fqdns = sorted(first(match, "srcFqdns", "src_fqdns") or [])
    source_region_codes = sorted(first(match, "srcRegionCodes", "src_region_codes") or [])
    source_threat_lists = sorted(
        first(match, "srcThreatIntelligences", "src_threat_intelligences") or []
    )
    target_secure_tags = _secure_tags(first(rule, "targetSecureTags", "target_secure_tags"))
    target_service_accounts = sorted(
        first(rule, "targetServiceAccounts", "target_service_accounts") or []
    )
    target_type = first(rule, "targetType", "target_type")
    target_forwarding_rules = sorted(
        basename(r) for r in (first(rule, "targetForwardingRules", "target_forwarding_rules") or [])
    )
    direction = first(rule, "direction")
    action = first(rule, "action")
    disabled = bool(first(rule, "disabled"))
    applies = network is not None

    ingress = str(direction or "").upper() == "INGRESS"
    admits = str(action or "").lower() not in _NON_ADMITTING_ACTIONS
    from_internet = any(is_any_address(r) for r in source_ranges) and (
        str(source_network_type or "").upper() not in _NON_INTERNET_NETWORK_TYPES
    )
    exposing = ingress and admits and from_internet and not disabled and applies

    return {
        # --- where the rule comes from ---
        "policy": policy,
        "policy_short_name": policy_short_name,
        "policy_kind": policy_kind,
        "policy_scope": policy_scope,
        "network": network,
        "applies_to_network": applies,
        "source": source,
        # --- the rule ---
        "rule_name": first(rule, "ruleName", "rule_name"),
        "description": first(rule, "description"),
        "direction": direction,
        "priority": first(rule, "priority"),
        "disabled": disabled,
        "enforced": applies and not disabled,
        "action": action,
        "layer4_configs": layer4,
        # True when the rule is not limited by protocol or port: no layer 4
        # configuration at all, or one whose protocol is "all".
        "all_protocols_and_ports": any(
            str(c["protocol"] or "").lower() == "all" for c in effective_layer4
        ),
        "source_ranges": source_ranges,
        "destination_ranges": destination_ranges,
        "source_secure_tags": _secure_tags(first(match, "srcSecureTags", "src_secure_tags")),
        "source_network_type": source_network_type,
        "source_networks": sorted(basename(n) for n in (first(match, "srcNetworks", "src_networks") or [])),
        "source_address_groups": source_address_groups,
        "source_fqdns": source_fqdns,
        "source_region_codes": source_region_codes,
        "source_threat_intelligences": source_threat_lists,
        "destination_network_type": destination_network_type,
        "destination_address_groups": sorted(
            first(match, "destAddressGroups", "dest_address_groups") or []
        ),
        "destination_fqdns": sorted(first(match, "destFqdns", "dest_fqdns") or []),
        "destination_region_codes": sorted(first(match, "destRegionCodes", "dest_region_codes") or []),
        "destination_threat_intelligences": sorted(
            first(match, "destThreatIntelligences", "dest_threat_intelligences") or []
        ),
        "target_secure_tags": target_secure_tags,
        "target_service_accounts": target_service_accounts,
        # A hierarchical rule can be limited to named networks; empty means all of them.
        "target_resources": sorted(first(rule, "targetResources", "target_resources") or []),
        # INSTANCES (the default when absent) or INTERNAL_MANAGED_LB: the proxies of
        # internal load balancers, narrowed by target_forwarding_rules when given.
        "target_type": target_type,
        "target_forwarding_rules": target_forwarding_rules,
        "applies_to_all_instances": (
            not target_secure_tags
            and not target_service_accounts
            and not target_forwarding_rules
            and str(target_type or "INSTANCES").upper() == "INSTANCES"
        ),
        "source_includes_internet": from_internet,
        # Sources named some other way than by IP range. The any-address test above
        # cannot see these, and a country list or an FQDN can still be most of the internet.
        "source_named_other_than_by_range": bool(
            source_address_groups or source_fqdns or source_region_codes or source_threat_lists
            or str(source_network_type or "").upper() == "INTERNET"
        ),
        "open_to_internet": exposing,
        "exposes_all_ports": exposing and rules_cover_every_port(effective_layer4),
        "internet_exposed_sensitive_services": sorted(
            {
                service
                for port, service in SENSITIVE_PORTS.items()
                if rules_cover_port(effective_layer4, port)
            }
        )
        if exposing
        else [],
        "logging_enabled": bool(first(rule, "enableLogging", "enable_logging")),
        "security_profile_group": basename(
            first(rule, "securityProfileGroup", "security_profile_group")
        ) or None,
        "tls_inspect": bool(first(rule, "tlsInspect", "tls_inspect")),
    }


def policy_scope_of(policy: dict) -> str:
    """"global" or the region name, from the policy's own `region` field."""
    region = first(policy, "region")
    return basename(region) if region else "global"


def network_firewall_policy_record(policy: dict) -> dict:
    """Normalize one network firewall policy of this project (its rules go to their own list)."""
    scope = policy_scope_of(policy)
    associations = [
        {
            "name": first(a, "name"),
            "network": basename(first(a, "attachmentTarget", "attachment_target")),
            "attachment_target": first(a, "attachmentTarget", "attachment_target"),
            "priority": first(a, "priority"),
        }
        for a in (first(policy, "associations") or [])
    ]
    associations.sort(key=lambda a: (a["network"] or "", a["name"] or ""))
    networks = sorted({a["network"] for a in associations if a["network"]})
    return {
        "name": first(policy, "name"),
        "id": first(policy, "id"),
        "scope": scope,
        "kind": "global_network" if scope == "global" else "regional_network",
        "description": first(policy, "description"),
        "policy_type": first(policy, "policyType", "policy_type"),
        # SYSTEM marks a policy a Google service (such as GKE) manages.
        "policy_source": first(policy, "policySource", "policy_source"),
        "rule_count": len(first(policy, "rules") or []),
        "packet_mirroring_rule_count": len(
            first(policy, "packetMirroringRules", "packet_mirroring_rules") or []
        ),
        "rule_tuple_count": first(policy, "ruleTupleCount", "rule_tuple_count"),
        "associations": associations,
        "associated_networks": networks,
        "associated": bool(networks),
        "creation_timestamp": first(policy, "creationTimestamp", "creation_timestamp"),
    }


def effective_policy_kind(policy_type) -> str:
    return _EFFECTIVE_POLICY_KINDS.get(str(policy_type or "").upper(), "unspecified")


def network_effective_firewall_record(network: dict, effective: dict) -> dict:
    """What `networks.getEffectiveFirewalls` says applies to one network.

    The policies are kept in the order the API returned them. `type` is `type_` in a
    GAPIC `to_dict()`, and the list is spelled `firewallPolicys` / `firewall_policys`.
    """
    policies = []
    for position, policy in enumerate(first(effective, "firewallPolicys", "firewall_policys") or []):
        policy_type = first(policy, "type", "type_")
        policies.append(
            {
                "policy": first(policy, "name"),
                "policy_short_name": first(policy, "shortName", "short_name", "displayName", "display_name"),
                "policy_kind": effective_policy_kind(policy_type),
                "policy_type": policy_type,
                "association_priority": first(policy, "priority"),
                "position": position,
                "rule_count": len(first(policy, "rules") or []),
                "packet_mirroring_rule_count": len(
                    first(policy, "packetMirroringRules", "packet_mirroring_rules") or []
                ),
            }
        )
    kinds = [p["policy_kind"] for p in policies]
    return {
        "network": first(network, "name"),
        "enforcement_order": first(
            network, "networkFirewallPolicyEnforcementOrder", "network_firewall_policy_enforcement_order"
        ),
        "associated_firewall_policy": basename(first(network, "firewallPolicy", "firewall_policy")) or None,
        "effective_policies": policies,
        "hierarchical_policy_count": kinds.count("hierarchical"),
        "global_network_policy_count": kinds.count("global_network"),
        "system_policy_count": kinds.count("system"),
        # The VPC rules the same call reports for this network; they are the
        # `firewall_rules` records, so only the count is kept as a cross-check.
        "effective_vpc_firewall_rule_count": len(first(effective, "firewalls") or []),
    }


def effective_policy_rules(network_name: str, effective: dict) -> list[dict]:
    """Every rule of every policy that `getEffectiveFirewalls` returned for one network."""
    out = []
    for policy in first(effective, "firewallPolicys", "firewall_policys") or []:
        kind = effective_policy_kind(first(policy, "type", "type_"))
        for rule in first(policy, "rules") or []:
            out.append(
                policy_rule_record(
                    rule,
                    policy=first(policy, "name"),
                    policy_kind=kind,
                    policy_short_name=first(policy, "shortName", "short_name", "displayName", "display_name"),
                    policy_scope="global" if kind == "global_network" else None,
                    network=network_name,
                    source=SOURCE_EFFECTIVE,
                )
            )
    return out


def listed_policy_rules(policy: dict, effective_by_network: dict[str, set]) -> list[dict]:
    """The rules of one network firewall policy from the project's own list, placed on the networks it reaches.

    `effective_by_network` maps a network to the names of the global network policies
    `getEffectiveFirewalls` already returned for it. A global policy found there is not
    repeated. A regional policy is never in that answer, so it is always taken from
    here. A policy with no association is still listed, once, with `network: null`.
    """
    record = network_firewall_policy_record(policy)
    rules = first(policy, "rules") or []
    targets: list[str | None] = list(record["associated_networks"]) or [None]
    out = []
    for network in targets:
        if (
            record["kind"] == "global_network"
            and network is not None
            and record["name"] in effective_by_network.get(network, set())
        ):
            continue
        for rule in rules:
            out.append(
                policy_rule_record(
                    rule,
                    policy=record["name"],
                    policy_kind=record["kind"],
                    policy_scope=record["scope"],
                    network=network,
                    source=SOURCE_POLICY_LIST,
                )
            )
    return out


def assemble_policy_evidence(
    listed_policies: list[dict] | None, effective: list[tuple[dict, dict]] | None
) -> dict:
    """Records from the two raw reads: the project's policy list and each network's effective firewalls.

    `effective` is a list of (network, getEffectiveFirewalls response); either input
    is None when it could not be read. Returns the three result lists.
    """
    networks = []
    rules: list[dict] = []
    effective_by_network: dict[str, set] = {}
    for network, response in effective or []:
        record = network_effective_firewall_record(network, response)
        networks.append(record)
        effective_by_network[record["network"]] = {
            p["policy"] for p in record["effective_policies"] if p["policy_kind"] == "global_network"
        }
        rules.extend(effective_policy_rules(record["network"], response))
    policies = []
    for policy in listed_policies or []:
        policies.append(network_firewall_policy_record(policy))
        if effective is None:
            # Without the effective answer nothing is known to be covered already.
            rules.extend(listed_policy_rules(policy, {}))
        else:
            rules.extend(listed_policy_rules(policy, effective_by_network))
    return {
        "network_firewall_policies": sorted(policies, key=lambda p: (p["scope"] or "", p["name"] or "")),
        "network_effective_firewalls": sorted(networks, key=lambda n: n["network"] or ""),
        "firewall_policy_rules": sorted(rules, key=_policy_rule_sort_key),
    }


def _policy_rule_sort_key(rule: dict):
    priority = rule["priority"] if isinstance(rule["priority"], int) else -1
    return (
        rule["network"] or "", rule["policy_kind"] or "", rule["policy_scope"] or "", rule["policy"] or "",
        rule["direction"] or "", priority, rule["rule_name"] or "",
    )


def summarize_policies(
    vpc_rules: list[dict],
    policies: list[dict],
    networks: list[dict],
    policy_rules: list[dict],
    *,
    policies_readable: bool,
    effective_readable: bool,
) -> dict:
    """The firewall policy half of the summary. Only rules that reach a network are judged.

    A rule is one record per network it reaches, so a hierarchical rule that reaches two
    networks counts twice in every count below.
    """
    applying = [r for r in policy_rules if r["applies_to_network"]]
    exposing = [r for r in applying if r["internet_exposed_sensitive_services"]]
    services = sorted({s for r in exposing for s in r["internet_exposed_sensitive_services"]})
    vpc_services = {s for r in vpc_rules for s in r["internet_exposed_sensitive_services"]}
    open_policy_rules = sum(1 for r in applying if r["open_to_internet"])

    def kind_count(kind: str) -> int:
        return sum(1 for r in applying if r["policy_kind"] == kind)

    def action_count(action: str) -> int:
        return sum(1 for r in applying if str(r["action"] or "").lower() == action)

    known_actions = ("allow", "deny", "goto_next")
    hierarchical = sorted(
        {
            str(p["policy_short_name"] or p["policy"])
            for n in networks
            for p in n["effective_policies"]
            if p["policy_kind"] == "hierarchical"
        }
    )
    system = sorted(
        {
            str(p["policy_short_name"] or p["policy"])
            for n in networks
            for p in n["effective_policies"]
            if p["policy_kind"] == "system"
        }
    )
    # Decided from the policies themselves, not their rules: which networks a
    # hierarchical or global network policy was returned for, and which networks the
    # project's own policies are associated with.
    reached = {
        n["network"]
        for n in networks
        if any(p["policy_kind"] in _CUSTOMER_POLICY_KINDS for p in n["effective_policies"])
    }
    reached |= {network for p in policies for network in p["associated_networks"]}
    reached.discard(None)
    if reached:
        any_applies: bool | None = True
    else:
        # "None found" is only an answer when both reads worked; otherwise it is unknown.
        any_applies = False if (policies_readable and effective_readable) else None
    return {
        # False when the project's policy list could not be read.
        "firewall_policies_readable": policies_readable,
        # False when the networks or any network's effective firewalls could not be
        # read: hierarchical policies are then unknown, not absent.
        "effective_firewalls_readable": effective_readable,
        "networks_checked_for_effective_firewalls": sorted(n["network"] for n in networks if n["network"]),
        # --- which policies exist and which apply ---
        "network_firewall_policies": len(policies),
        "global_network_firewall_policies": sum(1 for p in policies if p["kind"] == "global_network"),
        "regional_network_firewall_policies": sum(1 for p in policies if p["kind"] == "regional_network"),
        "network_firewall_policies_not_associated": sorted(
            f"{p['scope']}/{p['name']}" for p in policies if not p["associated"]
        ),
        # A tripwire, expected empty: Google adds goto_next rules to every policy that
        # cannot be removed, so a policy listed with no rule at all means the list
        # answer did not carry the rules and they are missing from this evidence.
        "network_firewall_policies_listed_without_rules": sorted(
            f"{p['scope']}/{p['name']}" for p in policies if p["rule_count"] == 0
        ),
        "hierarchical_firewall_policies_applying": hierarchical,
        "system_firewall_policies_applying": system,
        "networks_with_firewall_policies": sorted(reached),
        # True when a hierarchical, global network or regional network firewall policy
        # reaches at least one network of this project. System policies do not count.
        # Null when none was found but a read failed, so "none" cannot be claimed.
        "any_firewall_policy_applies": any_applies,
        # --- the rules that apply ---
        "total_firewall_policy_rules": len(policy_rules),
        "firewall_policy_rules_applying": len(applying),
        "hierarchical_policy_rules": kind_count("hierarchical"),
        "global_network_policy_rules": kind_count("global_network"),
        "regional_network_policy_rules": kind_count("regional_network"),
        "system_policy_rules": kind_count("system"),
        "policy_allow_rules": action_count("allow"),
        "policy_deny_rules": action_count("deny"),
        "policy_goto_next_rules": action_count("goto_next"),
        "policy_other_action_rules": sum(
            1 for r in applying if str(r["action"] or "").lower() not in known_actions
        ),
        "policy_disabled_rules": sum(1 for r in applying if r["disabled"]),
        # --- internet exposure, computed as for VPC rules ---
        "policy_rules_open_to_internet": open_policy_rules,
        "policy_rules_exposing_sensitive_ports_to_internet": len(exposing),
        "policy_internet_exposed_sensitive_services": services,
        "policy_ssh_open_to_internet": "ssh" in services,
        "policy_rdp_open_to_internet": "rdp" in services,
        "policy_rules_exposing_all_ports_to_internet": sum(1 for r in applying if r["exposes_all_ports"]),
        "policy_internet_open_rules_applying_to_all_instances": sum(
            1 for r in applying if r["open_to_internet"] and r["applies_to_all_instances"]
        ),
        # Enabled ingress rules that let connections in (any action but deny and
        # goto_next) and name a source by country, FQDN, address group, threat list or
        # the INTERNET network type: exposure the range test cannot see.
        "policy_ingress_allow_rules_with_sources_not_named_by_range": sum(
            1
            for r in applying
            if r["enforced"]
            and str(r["direction"] or "").upper() == "INGRESS"
            and str(r["action"] or "").lower() not in _NON_ADMITTING_ACTIONS
            and r["source_named_other_than_by_range"]
        ),
        "policy_rules_with_logging_enabled": sum(1 for r in applying if r["logging_enabled"]),
        # --- VPC rules and policy rules together ---
        # A sum of the two counts, not an evaluation of which rule wins: like
        # rules_open_to_internet it ignores priority and any deny that shadows an allow.
        "open_to_internet_rules_including_policies": (
            sum(1 for r in vpc_rules if r["open_to_internet"]) + open_policy_rules
        ),
        "ssh_open_to_internet_including_policies": "ssh" in vpc_services or "ssh" in services,
        "rdp_open_to_internet_including_policies": "rdp" in vpc_services or "rdp" in services,
    }


def summarize(rules: list[dict], *, api_readable: bool = True) -> dict:
    exposing = [r for r in rules if r["internet_exposed_sensitive_services"]]
    services = sorted({s for r in exposing for s in r["internet_exposed_sensitive_services"]})
    logging_enabled = sum(1 for r in rules if r["logging_enabled"])
    return {
        # False when compute.googleapis.com is not enabled (recorded in
        # metadata.skipped_calls) or the list call failed — not "no rules".
        "compute_api_readable": api_readable,
        "total_rules": len(rules),
        "ingress_rules": sum(1 for r in rules if str(r["direction"] or "").upper() == "INGRESS"),
        "egress_rules": sum(1 for r in rules if str(r["direction"] or "").upper() == "EGRESS"),
        "allow_rules": sum(1 for r in rules if r["action"] == "allow"),
        "deny_rules": sum(1 for r in rules if r["action"] == "deny"),
        "disabled_rules": sum(1 for r in rules if r["disabled"]),
        "rules_open_to_internet": sum(1 for r in rules if r["open_to_internet"]),
        # Enforced ingress allow rules reaching a SENSITIVE_PORTS service.
        "rules_exposing_sensitive_ports_to_internet": len(exposing),
        "internet_exposed_sensitive_services": services,
        "ssh_open_to_internet": "ssh" in services,
        "rdp_open_to_internet": "rdp" in services,
        "rules_exposing_all_ports_to_internet": sum(1 for r in rules if r["exposes_all_ports"]),
        "internet_open_rules_applying_to_all_instances": sum(
            1 for r in rules if r["open_to_internet"] and r["applies_to_all_instances"]
        ),
        "rules_with_logging_enabled": logging_enabled,
        "logging_enabled_percentage": coverage_percentage(logging_enabled, len(rules)),
        "networks_with_rules": sorted({r["network"] for r in rules if r["network"]}),
    }


# --- collection ---

def collect_firewall_rules(project, creds, collector: Collector) -> list[dict] | None:
    """Every firewall rule in the project, or None when Compute could not be listed."""
    from google.cloud import compute_v1

    def _list():
        client = compute_v1.FirewallsClient(credentials=creds)
        # Firewall rules are a global resource — no per-region walk.
        return [
            firewall_record(compute_v1.Firewall.to_dict(f))
            for f in client.list(project=project)
        ]

    records = collector.guard("compute.firewalls.list", _list, tolerate=service_disabled)
    if records is None:
        return None
    return sorted(records, key=lambda r: (r.get("network") or "", r.get("name") or ""))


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


def collect_network_firewall_policies(project, creds, collector: Collector) -> list[dict] | None:
    """Every network firewall policy of the project, global and regional, as raw dicts with their rules.

    One aggregatedList, which Google documents as covering the global and regional
    scopes. None when it failed or Compute is not enabled.
    """
    from google.cloud import compute_v1

    def _list():
        client = compute_v1.NetworkFirewallPoliciesClient(credentials=creds)
        out = []
        for scope, scoped in client.aggregated_list(project=project):
            refuse_partial_scope(scope, scoped)
            # Plain attribute access: a wrong field name must raise, not read as "none".
            for policy in scoped.firewall_policies:
                out.append(compute_v1.FirewallPolicy.to_dict(policy))
        return out

    return collector.guard(
        "compute.networkFirewallPolicies.aggregatedList", _list, tolerate=service_disabled
    )


def collect_effective_firewalls(project, creds, collector: Collector) -> list[tuple[dict, dict]] | None:
    """(network, effective firewalls) for every network of the project, or None.

    `networks.getEffectiveFirewalls` is how a project-scoped reader sees hierarchical
    policy rules: it needs compute.networks.getEffectiveFirewalls on the network and
    nothing on the organization. All networks are read inside one guard, so one
    failure leaves no partial answer that could read as "no policy applies".
    """
    from google.cloud import compute_v1

    def _networks():
        client = compute_v1.NetworksClient(credentials=creds)
        return [compute_v1.Network.to_dict(n) for n in client.list(project=project)]

    networks = collector.guard("compute.networks.list", _networks, tolerate=service_disabled)
    if networks is None:
        return None

    def _effective():
        client = compute_v1.NetworksClient(credentials=creds)
        out = []
        for network in networks:
            response = client.get_effective_firewalls(project=project, network=first(network, "name"))
            out.append(
                (network, compute_v1.NetworksGetEffectiveFirewallsResponse.to_dict(response))
            )
        return out

    return collector.guard(
        "compute.networks.getEffectiveFirewalls", _effective, tolerate=service_disabled
    )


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

    rules: list[dict] | None = None
    listed_policies = effective = None
    if project and creds is not None:
        rules = collect_firewall_rules(project, creds, collector)
        listed_policies = collect_network_firewall_policies(project, creds, collector)
        effective = collect_effective_firewalls(project, creds, collector)
    elif not project:
        collector.record(
            "resolve_project",
            RuntimeError("no project id (set GOOGLE_CLOUD_PROJECT or configure ADC)"),
        )

    policy_evidence = assemble_policy_evidence(listed_policies, effective)
    summary = summarize(rules or [], api_readable=rules is not None)
    summary.update(
        summarize_policies(
            rules or [],
            policy_evidence["network_firewall_policies"],
            policy_evidence["network_effective_firewalls"],
            policy_evidence["firewall_policy_rules"],
            policies_readable=listed_policies is not None,
            effective_readable=effective is not None,
        )
    )
    evidence = build_payload(
        project=project,
        project_source=proj["project_source"],
        collector=collector,
        # The three policy lists were added in 0.2.0, beside `firewall_rules`, never in it.
        results={"firewall_rules": rules or [], **policy_evidence},
        summary=summary,
    )

    filename = f"gcp_firewall_rules_{sanitize_for_filename(project or 'unknown')}.json"
    path = write_evidence(output_dir, filename, evidence)

    if not collector.ok:
        reason, code = collector.failure_report()
        report_failure(reason, code)
        return 1
    logger.info("Evidence saved to %s", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
