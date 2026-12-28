"""gcp_firewall_rules 0.2.0: network firewall policies, and hierarchical policies through each network's effective firewalls.

The fixtures are REST-shaped (camelCase). Each is checked against Google's API description, then turned into the
GAPIC message and back through `to_dict()`, so the record functions are proven on both spellings.
"""

from __future__ import annotations

import json

import pytest

from tests.gcp_compute_fake import (
    aggregated,
    compute_fake_fixture,  # noqa: F401
    listed,
)
from tests.gcp_fake import (
    load_fetcher,
    permission_denied,
    service_disabled,
    unknown_fields,
)

fetcher = load_fetcher("firewall_rules")

API = "https://www.googleapis.com/compute/v1/projects/proj-a"
VPC = f"{API}/global/networks/vpc"


def rule(priority, direction, action, *, src=None, dst=None, l4=None, **extra):
    match = {"layer4Configs": l4 if l4 is not None else [{"ipProtocol": "all"}]}
    if src is not None:
        match["srcIpRanges"] = src
    if dst is not None:
        match["destIpRanges"] = dst
    match.update(extra.pop("match", {}))
    return {"priority": priority, "direction": direction, "action": action, "match": match, **extra}


# What every policy ends with (the API adds them and they cannot be removed).
PREDEFINED = [
    rule(2147483644, "EGRESS", "goto_next", dst=["::/0"]),
    rule(2147483645, "INGRESS", "goto_next", src=["::/0"]),
    rule(2147483646, "EGRESS", "goto_next", dst=["0.0.0.0/0"]),
    rule(2147483647, "INGRESS", "goto_next", src=["0.0.0.0/0"]),
]

ORG_ALLOW_SSH = rule(100, "INGRESS", "allow", src=["0.0.0.0/0"], l4=[{"ipProtocol": "tcp", "ports": ["22"]}],
                     ruleName="org-allow-ssh", enableLogging=True, description="break glass")
ORG_DENY_EGRESS = rule(200, "EGRESS", "deny", dst=["0.0.0.0/0"], ruleName="org-deny-egress",
                       targetResources=[VPC])
NET_ALLOW_IAP = rule(1000, "INGRESS", "allow", src=["35.235.240.0/20"], l4=[{"ipProtocol": "tcp", "ports": ["22", "3389"]}],
                     ruleName="allow-iap", targetSecureTags=[{"name": "tagValues/281480", "state": "EFFECTIVE"}])
NET_ALLOW_ALL_V6 = rule(1100, "INGRESS", "allow", src=["::/0"], ruleName="allow-all-v6")
NET_DISABLED_OPEN = rule(1200, "INGRESS", "allow", src=["0.0.0.0/0"], disabled=True)
NET_GEO_ALLOW = rule(1300, "INGRESS", "allow", l4=[{"ipProtocol": "tcp", "ports": ["443"]}],
                     match={"srcRegionCodes": ["US"], "srcNetworkType": "INTERNET"},
                     targetServiceAccounts=["web@proj-a.iam.gserviceaccount.com"])
NET_INSPECT = rule(1400, "INGRESS", "apply_security_profile_group", src=["0.0.0.0/0"], tlsInspect=True,
                   securityProfileGroup="//networksecurity.googleapis.com/organizations/1/locations/global/securityProfileGroups/ips")
REGIONAL_ALLOW_DB = rule(500, "INGRESS", "allow", src=["0.0.0.0/0"], l4=[{"ipProtocol": "tcp", "ports": ["5000-6000"]}],
                         match={"srcSecureTags": [{"name": "tagValues/99"}]})
INTERNAL_ANY = rule(600, "INGRESS", "allow", src=["0.0.0.0/0"], match={"srcNetworkType": "VPC_NETWORKS",
                                                                        "srcNetworks": [VPC]})

GLOBAL_POLICY = {
    "name": "app-policy", "id": "9001", "description": "application rules", "policyType": "VPC_POLICY",
    "ruleTupleCount": 42, "creationTimestamp": "2026-05-01T00:00:00.000-07:00",
    "rules": [NET_ALLOW_IAP, NET_ALLOW_ALL_V6, NET_DISABLED_OPEN, NET_GEO_ALLOW, NET_INSPECT, *PREDEFINED],
    "associations": [{"name": "vpc-assoc", "attachmentTarget": VPC, "firewallPolicyId": "9001"}],
}
REGIONAL_POLICY = {
    "name": "east-policy", "id": "9002", "region": f"{API}/regions/us-east4",
    "rules": [REGIONAL_ALLOW_DB, INTERNAL_ANY, *PREDEFINED],
    "associations": [{"name": "east-vpc", "attachmentTarget": VPC},
                     {"name": "east-dmz", "attachmentTarget": f"{API}/global/networks/dmz"}],
}
UNUSED_POLICY = {"name": "draft-policy", "id": "9003",
                 "rules": [rule(10, "INGRESS", "allow", src=["0.0.0.0/0"]), *PREDEFINED]}

NETWORK_VPC = {"name": "vpc", "id": "1", "firewallPolicy": f"{API}/global/firewallPolicies/app-policy",
               "networkFirewallPolicyEnforcementOrder": "AFTER_CLASSIC_FIREWALL"}
NETWORK_DMZ = {"name": "dmz", "id": "2"}

EFFECTIVE_VPC = {
    "firewalls": [{"name": "allow-iap-ssh", "direction": "INGRESS", "network": VPC}],
    "firewallPolicys": [
        {"name": "123456789012", "shortName": "org-baseline", "displayName": "org-baseline", "type": "HIERARCHY",
         "rules": [ORG_ALLOW_SSH, ORG_DENY_EGRESS, *PREDEFINED]},
        {"name": "app-policy", "type": "NETWORK", "priority": 1000, "rules": GLOBAL_POLICY["rules"]},
    ],
}
EFFECTIVE_DMZ = {"firewallPolicys": [
    {"name": "123456789012", "shortName": "org-baseline", "type": "HIERARCHY", "rules": [ORG_ALLOW_SSH, *PREDEFINED]},
    {"name": "gke-system", "type": "SYSTEM", "rules": [rule(1, "INGRESS", "allow", src=["10.0.0.0/8"])]},
]}
EFFECTIVE_NONE: dict = {}

VPC_RULE_OPEN_RDP = {"name": "open-rdp", "network": VPC, "direction": "INGRESS", "sourceRanges": ["0.0.0.0/0"],
                     "allowed": [{"IPProtocol": "tcp", "ports": ["3389"]}]}
VPC_RULE_IAP = {"name": "allow-iap-ssh", "network": VPC, "direction": "INGRESS", "sourceRanges": ["35.235.240.0/20"],
                "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}], "targetTags": ["bastion"]}

FIREWALL_RULE_KEYS_0_1_0 = {
    "name", "id", "description", "network", "direction", "priority", "disabled", "enforced", "action", "allowed",
    "denied", "source_ranges", "destination_ranges", "source_tags", "source_service_accounts", "target_tags",
    "target_service_accounts", "applies_to_all_instances", "source_includes_internet", "open_to_internet",
    "exposes_all_ports", "internet_exposed_sensitive_services", "logging_enabled", "log_metadata", "creation_timestamp",
}
SUMMARY_KEYS_0_1_0 = {
    "compute_api_readable", "total_rules", "ingress_rules", "egress_rules", "allow_rules", "deny_rules",
    "disabled_rules", "rules_open_to_internet", "rules_exposing_sensitive_ports_to_internet",
    "internet_exposed_sensitive_services", "ssh_open_to_internet", "rdp_open_to_internet",
    "rules_exposing_all_ports_to_internet", "internet_open_rules_applying_to_all_instances",
    "rules_with_logging_enabled", "logging_enabled_percentage", "networks_with_rules",
}


def on_network(raw, **context):
    context.setdefault("policy", "p")
    context.setdefault("policy_kind", "global_network")
    context.setdefault("network", "vpc")
    return fetcher.policy_rule_record(raw, **context)


def full_evidence():
    listed = [GLOBAL_POLICY, REGIONAL_POLICY, UNUSED_POLICY]
    effective = [(NETWORK_VPC, EFFECTIVE_VPC), (NETWORK_DMZ, EFFECTIVE_DMZ)]
    return fetcher.assemble_policy_evidence(listed, effective)


def full_summary(vpc_rules=()):
    evidence = full_evidence()
    return fetcher.summarize_policies(
        list(vpc_rules), evidence["network_firewall_policies"], evidence["network_effective_firewalls"],
        evidence["firewall_policy_rules"], policies_readable=True, effective_readable=True)


# --- one policy rule ---

def test_an_allow_from_anywhere_is_open_and_names_the_service_it_exposes():
    record = on_network(ORG_ALLOW_SSH, policy="123456789012", policy_kind="hierarchical", policy_short_name="org-baseline")
    assert (record["policy"], record["policy_short_name"], record["policy_kind"], record["network"]) == (
        "123456789012", "org-baseline", "hierarchical", "vpc")
    assert (record["rule_name"], record["direction"], record["priority"], record["action"]) == ("org-allow-ssh", "INGRESS", 100, "allow")
    assert record["layer4_configs"] == [{"protocol": "tcp", "ports": ["22"], "all_ports": False}]
    assert record["source_ranges"] == ["0.0.0.0/0"] and record["source_includes_internet"] is True
    assert record["open_to_internet"] is True and record["exposes_all_ports"] is False
    assert record["internet_exposed_sensitive_services"] == ["ssh"]
    assert (record["disabled"], record["enforced"], record["logging_enabled"]) == (False, True, True)
    assert record["applies_to_all_instances"] is True and record["description"] == "break glass"


@pytest.mark.parametrize("raw", PREDEFINED)
def test_the_goto_next_rules_every_policy_ends_with_expose_nothing(raw):
    record = on_network(raw)
    assert record["action"] == "goto_next"
    assert record["open_to_internet"] is False and record["exposes_all_ports"] is False
    assert record["internet_exposed_sensitive_services"] == []
    # The any-address source is still stated; it is the action that keeps it from being an exposure.
    assert record["source_includes_internet"] is (raw["direction"] == "INGRESS")


@pytest.mark.parametrize("raw, why", [
    (rule(1, "INGRESS", "deny", src=["0.0.0.0/0"]), "a deny"),
    (rule(1, "EGRESS", "allow", dst=["0.0.0.0/0"]), "egress"),
    (NET_DISABLED_OPEN, "disabled"),
    (NET_ALLOW_IAP, "a narrow source range"),
    (INTERNAL_ANY, "an any-address range limited to VPC networks"),
    (rule(1, "INGRESS", "allow", src=["0.0.0.0/0"], match={"srcNetworkType": "NON_INTERNET"}), "non-internet only"),
    (rule(1, "INGRESS", "allow", src=["0.0.0.0/0"], match={"srcNetworkType": "INTRA_VPC"}), "intra-VPC only"),
])
def test_rules_that_do_not_open_the_network_to_the_internet(raw, why):
    assert on_network(raw)["open_to_internet"] is False, why


def test_the_network_type_limits_come_from_the_values_the_api_defines(gcp_enums):
    values = set(gcp_enums("FirewallPolicyRuleMatcher", "srcNetworkType"))
    assert fetcher._NON_INTERNET_NETWORK_TYPES < values
    assert values - fetcher._NON_INTERNET_NETWORK_TYPES == {"INTERNET", "UNSPECIFIED"}
    for value in ("INTERNET", "UNSPECIFIED", "SOMETHING_NEW"):  # none of these may hide an any-address range
        raw = rule(1, "INGRESS", "allow", src=["0.0.0.0/0"], match={"srcNetworkType": value})
        assert on_network(raw)["open_to_internet"] is True


def test_an_ipv6_any_address_allow_of_every_protocol_exposes_all_ports():
    record = on_network(NET_ALLOW_ALL_V6)
    assert record["open_to_internet"] is True and record["exposes_all_ports"] is True
    assert "ssh" in record["internet_exposed_sensitive_services"] and "rdp" in record["internet_exposed_sensitive_services"]


def test_a_port_range_is_expanded_the_same_way_as_for_vpc_rules():
    record = on_network(REGIONAL_ALLOW_DB)
    assert record["internet_exposed_sensitive_services"] == ["postgresql", "vnc"]
    assert record["source_secure_tags"] == ["tagValues/99"]


def test_a_rule_with_no_layer4_config_matches_every_protocol_and_port():
    """Google: "If you omit Layer 4 configuration information, the firewall policy rule applies to all protocols and
    all destination ports." An empty list must not read as "no port is exposed"."""
    raw = {"priority": 10, "direction": "INGRESS", "action": "allow", "match": {"srcIpRanges": ["0.0.0.0/0"]}}
    record = on_network(raw)
    assert record["layer4_configs"] == [] and record["all_protocols_and_ports"] is True
    assert record["open_to_internet"] is True and record["exposes_all_ports"] is True
    assert {"ssh", "rdp"} <= set(record["internet_exposed_sensitive_services"])
    # The same rule with a layer 4 config that names one port is narrower.
    narrow = on_network(rule(10, "INGRESS", "allow", src=["0.0.0.0/0"], l4=[{"ipProtocol": "tcp", "ports": ["443"]}]))
    assert narrow["all_protocols_and_ports"] is False and narrow["exposes_all_ports"] is False
    assert narrow["internet_exposed_sensitive_services"] == []
    evidence = fetcher.assemble_policy_evidence(
        [{"name": "p", "rules": [raw, *PREDEFINED], "associations": [{"name": "a", "attachmentTarget": VPC}]}], [])
    summary = fetcher.summarize_policies([], evidence["network_firewall_policies"], [], evidence["firewall_policy_rules"],
                                         policies_readable=True, effective_readable=True)
    assert summary["policy_ssh_open_to_internet"] is True and summary["policy_rdp_open_to_internet"] is True
    assert summary["policy_rules_exposing_all_ports_to_internet"] == 1


@pytest.mark.parametrize("protocol, ports, expected", [
    ("6", ["22"], ["ssh"]),          # 6 is TCP
    ("6", [], None),                 # TCP with no port list: every port
    ("17", ["22"], []),              # UDP: the sensitive ports are TCP services
    ("TCP", ["3389"], ["rdp"]),
])
def test_a_protocol_given_by_its_number_is_judged_like_its_name(protocol, ports, expected):
    """Google's description of ipProtocol / IPProtocol: one of the well known strings "or the IP protocol number"."""
    everything = sorted(set(fetcher.SENSITIVE_PORTS.values()))
    l4 = {"ipProtocol": protocol, **({"ports": ports} if ports else {})}
    policy_rule = on_network(rule(10, "INGRESS", "allow", src=["0.0.0.0/0"], l4=[l4]))
    assert policy_rule["internet_exposed_sensitive_services"] == (everything if expected is None else expected)
    vpc_rule = fetcher.firewall_record({
        "name": "by-number", "direction": "INGRESS", "sourceRanges": ["0.0.0.0/0"],
        "allowed": [{"IPProtocol": protocol, **({"ports": ports} if ports else {})}]})
    assert vpc_rule["internet_exposed_sensitive_services"] == (everything if expected is None else expected)
    # The raw protocol is kept as the API gave it.
    assert vpc_rule["allowed"][0]["protocol"] == protocol and policy_rule["layer4_configs"][0]["protocol"] == protocol


def test_a_rule_that_sends_any_address_to_inspection_still_lets_it_in():
    """apply_security_profile_group intercepts the connection for layer 7 inspection and then delivers it unless a
    threat is found. From 0.0.0.0/0 that is an open rule; only deny and goto_next expose nothing."""
    record = on_network(NET_INSPECT)
    assert record["action"] == "apply_security_profile_group"
    assert record["open_to_internet"] is True and record["exposes_all_ports"] is True
    # An action this code has never seen is not assumed to be harmless either.
    assert on_network(rule(1, "INGRESS", "something_new", src=["0.0.0.0/0"]))["open_to_internet"] is True
    assert on_network(rule(1, "INGRESS", "DENY", src=["0.0.0.0/0"]))["open_to_internet"] is False
    assert on_network(rule(1, "INGRESS", "GOTO_NEXT", src=["0.0.0.0/0"]))["open_to_internet"] is False


def test_an_inspection_rule_with_sources_named_by_country_is_counted_with_the_unjudged_rules():
    geo_inspect = rule(5, "INGRESS", "apply_security_profile_group", match={"srcRegionCodes": ["US", "CA"]})
    evidence = fetcher.assemble_policy_evidence(
        [{"name": "p", "rules": [geo_inspect, *PREDEFINED], "associations": [{"name": "a", "attachmentTarget": VPC}]}], [])
    summary = fetcher.summarize_policies([], evidence["network_firewall_policies"], [], evidence["firewall_policy_rules"],
                                         policies_readable=True, effective_readable=True)
    assert summary["policy_rules_open_to_internet"] == 0
    assert summary["policy_ingress_allow_rules_with_sources_not_named_by_range"] == 1


@pytest.mark.parametrize("ranges, expected", [
    (["0.0.0.0/0"], True), (["::/0"], True), (["0::0/0"], True), (["10.0.0.0/8", " 0.0.0.0/0 "], True),
    (["0.0.0.0/1"], False), (["not-a-range"], False), ([], False),
])
def test_the_any_address_range_is_recognized_however_it_is_spelled(ranges, expected):
    assert on_network(rule(1, "INGRESS", "allow", src=ranges))["source_includes_internet"] is expected


def test_a_rule_that_targets_a_load_balancer_does_not_apply_to_all_instances():
    raw = rule(10, "INGRESS", "allow", src=["0.0.0.0/0"], targetType="INTERNAL_MANAGED_LB",
               targetForwardingRules=[f"{API}/regions/us-east4/forwardingRules/ilb"])
    record = on_network(raw)
    assert record["target_type"] == "INTERNAL_MANAGED_LB" and record["target_forwarding_rules"] == ["ilb"]
    assert record["applies_to_all_instances"] is False
    assert on_network(rule(10, "INGRESS", "allow", src=["0.0.0.0/0"], targetType="INSTANCES"))["applies_to_all_instances"] is True


def test_a_rule_of_a_policy_that_reaches_no_network_enforces_nothing():
    record = on_network(rule(10, "INGRESS", "allow", src=["0.0.0.0/0"]), network=None)
    assert (record["network"], record["applies_to_network"], record["enforced"]) == (None, False, False)
    assert record["source_includes_internet"] is True and record["open_to_internet"] is False
    assert record["internet_exposed_sensitive_services"] == []


def test_targets_and_sources_named_without_a_range_are_recorded():
    tagged = on_network(NET_ALLOW_IAP)
    assert tagged["target_secure_tags"] == ["tagValues/281480"] and tagged["applies_to_all_instances"] is False
    assert tagged["source_named_other_than_by_range"] is False
    geo = on_network(NET_GEO_ALLOW)
    assert (geo["source_region_codes"], geo["source_network_type"], geo["source_ranges"]) == (["US"], "INTERNET", [])
    assert geo["target_service_accounts"] == ["web@proj-a.iam.gserviceaccount.com"]
    assert geo["source_named_other_than_by_range"] is True
    # No IP range, so the any-address test does not fire; the summary counts it separately.
    assert geo["open_to_internet"] is False
    inspect = on_network(NET_INSPECT)
    assert (inspect["action"], inspect["tls_inspect"], inspect["security_profile_group"]) == (
        "apply_security_profile_group", True, "ips")
    scoped = on_network(ORG_DENY_EGRESS)
    assert scoped["target_resources"] == [VPC] and scoped["destination_ranges"] == ["0.0.0.0/0"]
    assert on_network(INTERNAL_ANY)["source_networks"] == ["vpc"]


# --- policies and networks ---

def test_a_network_firewall_policy_record_names_its_scope_and_associations():
    regional = fetcher.network_firewall_policy_record(REGIONAL_POLICY)
    assert (regional["name"], regional["scope"], regional["kind"]) == ("east-policy", "us-east4", "regional_network")
    assert regional["associated_networks"] == ["dmz", "vpc"] and regional["associated"] is True
    assert regional["associations"][0] == {"name": "east-dmz", "network": "dmz", "priority": None,
                                           "attachment_target": f"{API}/global/networks/dmz"}
    assert regional["rule_count"] == 6
    global_ = fetcher.network_firewall_policy_record(GLOBAL_POLICY)
    assert (global_["scope"], global_["kind"], global_["rule_tuple_count"], global_["policy_type"]) == (
        "global", "global_network", 42, "VPC_POLICY")
    unused = fetcher.network_firewall_policy_record(UNUSED_POLICY)
    assert unused["associated"] is False and unused["associations"] == []


def test_effective_firewalls_give_the_policies_in_order_with_their_kind():
    record = fetcher.network_effective_firewall_record(NETWORK_VPC, EFFECTIVE_VPC)
    assert (record["network"], record["enforcement_order"], record["associated_firewall_policy"]) == (
        "vpc", "AFTER_CLASSIC_FIREWALL", "app-policy")
    assert record["effective_policies"] == [
        {"policy": "123456789012", "policy_short_name": "org-baseline", "policy_kind": "hierarchical",
         "policy_type": "HIERARCHY", "association_priority": None, "position": 0, "rule_count": 6,
         "packet_mirroring_rule_count": 0},
        {"policy": "app-policy", "policy_short_name": None, "policy_kind": "global_network", "policy_type": "NETWORK",
         "association_priority": 1000, "position": 1, "rule_count": 9, "packet_mirroring_rule_count": 0},
    ]
    assert (record["hierarchical_policy_count"], record["global_network_policy_count"], record["system_policy_count"]) == (1, 1, 0)
    assert record["effective_vpc_firewall_rule_count"] == 1


def test_a_network_with_no_policy_is_a_clean_record():
    record = fetcher.network_effective_firewall_record(NETWORK_DMZ, EFFECTIVE_NONE)
    assert record == {
        "network": "dmz", "enforcement_order": None, "associated_firewall_policy": None, "effective_policies": [],
        "hierarchical_policy_count": 0, "global_network_policy_count": 0, "system_policy_count": 0,
        "effective_vpc_firewall_rule_count": 0,
    }


def test_the_effective_policy_types_are_the_ones_the_api_defines(gcp_enums):
    values = set(gcp_enums("NetworksGetEffectiveFirewallsResponseEffectiveFirewallPolicy", "type"))
    assert values == {"HIERARCHY", "NETWORK", "SYSTEM", "UNSPECIFIED"}
    assert {v: fetcher.effective_policy_kind(v) for v in sorted(values)} == {
        "HIERARCHY": "hierarchical", "NETWORK": "global_network", "SYSTEM": "system", "UNSPECIFIED": "unspecified"}
    assert fetcher.effective_policy_kind(None) == "unspecified"


def test_every_applying_rule_is_listed_once_per_network_it_reaches():
    rules = full_evidence()["firewall_policy_rules"]
    placed = sorted({(r["network"], r["policy_kind"], r["policy"], r["source"]) for r in rules}, key=str)
    assert placed == sorted([
        ("vpc", "hierarchical", "123456789012", "effective_firewalls"),
        ("vpc", "global_network", "app-policy", "effective_firewalls"),   # not repeated from the policy list
        ("vpc", "regional_network", "east-policy", "policy_list"),
        ("dmz", "hierarchical", "123456789012", "effective_firewalls"),
        ("dmz", "system", "gke-system", "effective_firewalls"),
        ("dmz", "regional_network", "east-policy", "policy_list"),
        (None, "global_network", "draft-policy", "policy_list"),          # associated with nothing
    ], key=str)
    assert len([r for r in rules if r["policy"] == "app-policy"]) == len(GLOBAL_POLICY["rules"])
    assert [r["network"] for r in rules] == sorted((r["network"] for r in rules), key=lambda n: n or "")


def test_a_global_policy_the_effective_answer_left_out_is_taken_from_the_policy_list():
    """If Google's answer for a network ever lacks a policy the project says is associated, nothing is hidden."""
    effective = [(NETWORK_VPC, {"firewallPolicys": []})]
    evidence = fetcher.assemble_policy_evidence([GLOBAL_POLICY], effective)
    assert {(r["network"], r["source"]) for r in evidence["firewall_policy_rules"]} == {("vpc", "policy_list")}
    summary = fetcher.summarize_policies(
        [], evidence["network_firewall_policies"], evidence["network_effective_firewalls"],
        evidence["firewall_policy_rules"], policies_readable=True, effective_readable=True)
    assert summary["any_firewall_policy_applies"] is True and summary["networks_with_firewall_policies"] == ["vpc"]
    assert summary["policy_rules_open_to_internet"] == 2  # allow-all-v6 and the inspection rule


def test_without_the_effective_answer_the_listed_rules_are_all_kept():
    evidence = fetcher.assemble_policy_evidence([GLOBAL_POLICY, REGIONAL_POLICY], None)
    assert evidence["network_effective_firewalls"] == []
    assert {(r["network"], r["policy"]) for r in evidence["firewall_policy_rules"]} == {
        ("vpc", "app-policy"), ("vpc", "east-policy"), ("dmz", "east-policy")}


# --- summary ---

def test_the_policy_summary_answers_each_question_directly():
    vpc_rules = [fetcher.firewall_record(VPC_RULE_OPEN_RDP), fetcher.firewall_record(VPC_RULE_IAP)]
    assert full_summary(vpc_rules) == {
        "firewall_policies_readable": True,
        "effective_firewalls_readable": True,
        "networks_checked_for_effective_firewalls": ["dmz", "vpc"],
        "network_firewall_policies": 3,
        "global_network_firewall_policies": 2,
        "regional_network_firewall_policies": 1,
        "network_firewall_policies_not_associated": ["global/draft-policy"],
        "network_firewall_policies_listed_without_rules": [],
        "hierarchical_firewall_policies_applying": ["org-baseline"],
        "system_firewall_policies_applying": ["gke-system"],
        "networks_with_firewall_policies": ["dmz", "vpc"],
        "any_firewall_policy_applies": True,
        "total_firewall_policy_rules": 38,
        "firewall_policy_rules_applying": 33,
        "hierarchical_policy_rules": 11,
        "global_network_policy_rules": 9,
        "regional_network_policy_rules": 12,
        "system_policy_rules": 1,
        "policy_allow_rules": 11,
        "policy_deny_rules": 1,
        "policy_goto_next_rules": 20,
        "policy_other_action_rules": 1,
        "policy_disabled_rules": 1,
        # org-allow-ssh on two networks, allow-all-v6 on one, the regional 5000-6000 rule on two.
        # ... and the inspection rule (apply_security_profile_group from 0.0.0.0/0) on one.
        "policy_rules_open_to_internet": 6,
        "policy_rules_exposing_sensitive_ports_to_internet": 6,
        "policy_internet_exposed_sensitive_services": sorted(set(fetcher.SENSITIVE_PORTS.values())),
        "policy_ssh_open_to_internet": True,
        "policy_rdp_open_to_internet": True,
        "policy_rules_exposing_all_ports_to_internet": 2,
        "policy_internet_open_rules_applying_to_all_instances": 6,
        "policy_ingress_allow_rules_with_sources_not_named_by_range": 1,
        "policy_rules_with_logging_enabled": 2,
        "open_to_internet_rules_including_policies": 7,
        "ssh_open_to_internet_including_policies": True,
        "rdp_open_to_internet_including_policies": True,
    }


def test_a_project_that_uses_no_firewall_policy_is_clean_evidence():
    effective = [(NETWORK_VPC | {"firewallPolicy": None}, EFFECTIVE_NONE), (NETWORK_DMZ, {"firewalls": []})]
    evidence = fetcher.assemble_policy_evidence([], effective)
    assert evidence["network_firewall_policies"] == [] and evidence["firewall_policy_rules"] == []
    assert [n["effective_policies"] for n in evidence["network_effective_firewalls"]] == [[], []]
    vpc_rules = [fetcher.firewall_record(VPC_RULE_IAP)]
    summary = fetcher.summarize_policies(vpc_rules, [], evidence["network_effective_firewalls"], [],
                                         policies_readable=True, effective_readable=True)
    assert summary["any_firewall_policy_applies"] is False
    assert summary["networks_checked_for_effective_firewalls"] == ["dmz", "vpc"]
    assert summary["networks_with_firewall_policies"] == [] and summary["hierarchical_firewall_policies_applying"] == []
    assert (summary["network_firewall_policies"], summary["total_firewall_policy_rules"]) == (0, 0)
    assert summary["policy_rules_open_to_internet"] == 0 and summary["open_to_internet_rules_including_policies"] == 0
    assert summary["policy_ssh_open_to_internet"] is False and summary["ssh_open_to_internet_including_policies"] is False


def test_a_policy_listed_without_its_rules_trips_the_wire():
    """Every policy carries Google's goto_next rules, so none at all means the list answer left the rules out."""
    stripped = {k: v for k, v in REGIONAL_POLICY.items() if k != "rules"}
    evidence = fetcher.assemble_policy_evidence([stripped, GLOBAL_POLICY], [])
    summary = fetcher.summarize_policies([], evidence["network_firewall_policies"], [], evidence["firewall_policy_rules"],
                                         policies_readable=True, effective_readable=True)
    assert summary["network_firewall_policies_listed_without_rules"] == ["us-east4/east-policy"]
    assert summary["any_firewall_policy_applies"] is True  # the association is still seen


def test_only_a_system_policy_does_not_count_as_a_firewall_policy_of_the_customer():
    evidence = fetcher.assemble_policy_evidence([], [(NETWORK_DMZ, {"firewallPolicys": [EFFECTIVE_DMZ["firewallPolicys"][1]]})])
    summary = fetcher.summarize_policies([], [], evidence["network_effective_firewalls"],
                                         evidence["firewall_policy_rules"], policies_readable=True, effective_readable=True)
    assert summary["any_firewall_policy_applies"] is False and summary["system_firewall_policies_applying"] == ["gke-system"]
    assert (summary["system_policy_rules"], summary["firewall_policy_rules_applying"]) == (1, 1)


@pytest.mark.parametrize("policies_readable, effective_readable", [(False, True), (True, False), (False, False)])
def test_none_found_is_unknown_when_a_read_failed(policies_readable, effective_readable):
    summary = fetcher.summarize_policies([], [], [], [], policies_readable=policies_readable,
                                         effective_readable=effective_readable)
    assert summary["any_firewall_policy_applies"] is None
    assert summary["firewall_policies_readable"] is policies_readable
    assert summary["effective_firewalls_readable"] is effective_readable


def test_the_combined_count_is_the_sum_of_vpc_and_policy_rules_and_changes_no_old_field():
    vpc_rules = [fetcher.firewall_record(VPC_RULE_OPEN_RDP), fetcher.firewall_record(VPC_RULE_IAP)]
    old = fetcher.summarize(vpc_rules)
    assert set(old) == SUMMARY_KEYS_0_1_0
    assert (old["rules_open_to_internet"], old["rdp_open_to_internet"], old["ssh_open_to_internet"]) == (1, True, False)
    assert old["total_rules"] == 2 and old["networks_with_rules"] == ["vpc"]
    new = full_summary(vpc_rules)
    assert not set(old) & set(new), "a policy summary field must not reuse a 0.1.0 name"
    assert new["open_to_internet_rules_including_policies"] == old["rules_open_to_internet"] + new["policy_rules_open_to_internet"]
    assert set(fetcher.firewall_record(VPC_RULE_OPEN_RDP)) == FIREWALL_RULE_KEYS_0_1_0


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


def test_fixtures_use_fields_the_api_defines():
    pytest.importorskip("googleapiclient", reason="needs the gcp extra: pip install -e '.[gcp]'")
    for policy in (GLOBAL_POLICY, REGIONAL_POLICY, UNUSED_POLICY):
        assert unknown_fields("compute", "v1", "FirewallPolicy", policy) == []
    for response in (EFFECTIVE_VPC, EFFECTIVE_DMZ, EFFECTIVE_NONE):
        assert unknown_fields("compute", "v1", "NetworksGetEffectiveFirewallsResponse", response) == []
    for network in (NETWORK_VPC, NETWORK_DMZ):
        assert unknown_fields("compute", "v1", "Network", network) == []
    for vpc_rule in (VPC_RULE_OPEN_RDP, VPC_RULE_IAP):
        assert unknown_fields("compute", "v1", "Firewall", vpc_rule) == []


def gapic_dict(compute_v1, message: str, rest: dict) -> dict:
    cls = getattr(compute_v1, message)
    return cls.to_dict(cls.from_json(json.dumps(rest)))


def test_gapic_to_dict_spells_the_fields_the_way_the_record_functions_read_them(compute_v1):
    effective = gapic_dict(compute_v1, "NetworksGetEffectiveFirewallsResponse", EFFECTIVE_VPC)
    assert "firewall_policys" in effective and "firewallPolicys" not in effective
    policy = effective["firewall_policys"][0]
    assert (policy["type_"], policy["short_name"]) == ("HIERARCHY", "org-baseline")
    first_rule = policy["rules"][0]
    assert first_rule["match"]["layer4_configs"] == [{"ip_protocol": "tcp", "ports": ["22"]}]
    assert (first_rule["rule_name"], first_rule["enable_logging"], first_rule["match"]["src_ip_ranges"]) == (
        "org-allow-ssh", True, ["0.0.0.0/0"])
    # Not the VPC rule's spelling: reading I_p_protocol here would lose the protocol.
    assert fetcher.layer4_config({"ip_protocol": "tcp", "ports": ["22"]})["protocol"] == "tcp"
    assert fetcher.layer4_config({"ipProtocol": "udp"}) == {"protocol": "udp", "ports": [], "all_ports": True}
    vpc_rule = gapic_dict(compute_v1, "Firewall", VPC_RULE_OPEN_RDP)
    assert vpc_rule["allowed"][0]["I_p_protocol"] == "tcp"
    # `disabled` was never set on this rule: absent, so it reads as enabled.
    assert "disabled" not in first_rule


def test_policy_evidence_is_the_same_from_the_rest_shape_and_from_gapic_to_dict(compute_v1):
    listed = [GLOBAL_POLICY, REGIONAL_POLICY, UNUSED_POLICY]
    effective = [(NETWORK_VPC, EFFECTIVE_VPC), (NETWORK_DMZ, EFFECTIVE_DMZ), ({"name": "bare"}, EFFECTIVE_NONE)]
    from_rest = fetcher.assemble_policy_evidence(listed, effective)
    from_gapic = fetcher.assemble_policy_evidence(
        [gapic_dict(compute_v1, "FirewallPolicy", p) for p in listed],
        [(gapic_dict(compute_v1, "Network", n), gapic_dict(compute_v1, "NetworksGetEffectiveFirewallsResponse", e))
         for n, e in effective],
    )
    # int64 ids arrive as strings either way; nothing else may differ.
    assert from_gapic == from_rest
    assert len(from_rest["firewall_policy_rules"]) == 38


# --- main() through the real Compute clients, with canned HTTP answers (needs the gcp extra) ---

def route(fake, *, policies=(GLOBAL_POLICY, REGIONAL_POLICY, UNUSED_POLICY), networks=(NETWORK_VPC, NETWORK_DMZ),
          effective=None, replace=None):
    """One answer per call the fetcher makes. `replace` swaps an answer by its key: firewalls, policy_list,
    network_list, or effective_<network>. A tuple of answers is served in order (pages, or a page then an error)."""
    effective = {"vpc": EFFECTIVE_VPC, "dmz": EFFECTIVE_DMZ} if effective is None else effective
    answers = {
        "firewalls": listed([VPC_RULE_OPEN_RDP, VPC_RULE_IAP]),
        "policy_list": aggregated("FirewallPoliciesScopedList", list(policies)),
        "network_list": listed(list(networks)),
        **{f"effective_{name}": answer for name, answer in effective.items()},
    }
    answers.update(replace or {})
    patterns = {"firewalls": r"/global/firewalls(\?|$)", "policy_list": r"/aggregated/firewallPolicies(\?|$)",
                "network_list": r"/global/networks(\?|$)"}
    for key, answer in answers.items():
        pattern = patterns.get(key) or rf"/global/networks/{key.removeprefix('effective_')}/getEffectiveFirewalls$"
        fake.on(pattern, *(answer if isinstance(answer, tuple) else (answer,)))
    return fake


def test_main_reads_policies_and_each_networks_effective_firewalls(compute_fake, monkeypatch, tmp_path):
    route(compute_fake, replace={"network_list": (listed([NETWORK_VPC], next_page_token="page2"), listed([NETWORK_DMZ]))})
    code, evidence, status = compute_fake.run_main(fetcher, monkeypatch, tmp_path, environment="prod")
    assert (code, status) == (0, None)
    assert compute_fake.method_ids == [
        "compute.firewalls.list", "compute.networkFirewallPolicies.aggregatedList",
        "compute.networks.list", "compute.networks.list",
        "compute.networks.getEffectiveFirewalls", "compute.networks.getEffectiveFirewalls",
    ]
    assert compute_fake.calls[3] == "projects/proj-a/global/networks?pageToken=page2"
    assert compute_fake.calls[4:] == ["projects/proj-a/global/networks/vpc/getEffectiveFirewalls",
                                      "projects/proj-a/global/networks/dmz/getEffectiveFirewalls"]
    results, summary = evidence["results"], evidence["summary"]
    assert set(results) == {"firewall_rules", "network_firewall_policies", "network_effective_firewalls", "firewall_policy_rules"}
    # The 0.1.0 list holds VPC rules only, exactly as before.
    assert [r["name"] for r in results["firewall_rules"]] == ["allow-iap-ssh", "open-rdp"]
    assert set(results["firewall_rules"][0]) == FIREWALL_RULE_KEYS_0_1_0
    assert [(p["scope"], p["name"]) for p in results["network_firewall_policies"]] == [
        ("global", "app-policy"), ("global", "draft-policy"), ("us-east4", "east-policy")]
    assert [n["network"] for n in results["network_effective_firewalls"]] == ["dmz", "vpc"]
    vpc = results["network_effective_firewalls"][1]
    assert [(p["policy_kind"], p["policy"], p["policy_short_name"]) for p in vpc["effective_policies"]] == [
        ("hierarchical", "123456789012", "org-baseline"), ("global_network", "app-policy", None)]
    assert (vpc["associated_firewall_policy"], vpc["enforcement_order"]) == ("app-policy", "AFTER_CLASSIC_FIREWALL")
    rules = results["firewall_policy_rules"]
    assert len(rules) == 38
    org_ssh = [r for r in rules if r["rule_name"] == "org-allow-ssh" and r["network"] == "vpc"][0]
    assert org_ssh["layer4_configs"] == [{"protocol": "tcp", "ports": ["22"], "all_ports": False}]
    assert (org_ssh["policy_kind"], org_ssh["open_to_internet"], org_ssh["logging_enabled"]) == ("hierarchical", True, True)
    assert SUMMARY_KEYS_0_1_0 <= set(summary)
    assert (summary["total_rules"], summary["rules_open_to_internet"], summary["rdp_open_to_internet"]) == (2, 1, True)
    assert summary["any_firewall_policy_applies"] is True and summary["policy_rules_open_to_internet"] == 6
    assert summary["open_to_internet_rules_including_policies"] == 7
    assert summary["hierarchical_firewall_policies_applying"] == ["org-baseline"]
    metadata = evidence["metadata"]
    assert (metadata["project"], metadata["environment"]) == ("proj-a", "prod")
    assert metadata["partial_failure"] is False and metadata["api_failures"] == []
    assert "skipped_calls" not in metadata
    assert (tmp_path / "evidence" / "gcp_firewall_rules_proj-a.json").exists()
    compute_fake.assert_clean()


def test_main_with_no_policies_anywhere_says_none_apply(compute_fake, monkeypatch, tmp_path):
    # What Google answers for a network no policy reaches: the VPC rules and no firewallPolicys key at all.
    route(compute_fake, policies=(), effective={"vpc": {"firewalls": [VPC_RULE_IAP]}, "dmz": {}})
    code, evidence, _status = compute_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 0
    summary = evidence["summary"]
    assert summary["firewall_policies_readable"] is True and summary["effective_firewalls_readable"] is True
    assert summary["any_firewall_policy_applies"] is False and summary["network_firewall_policies"] == 0
    assert summary["networks_checked_for_effective_firewalls"] == ["dmz", "vpc"]
    assert evidence["results"]["firewall_policy_rules"] == [] and evidence["results"]["network_firewall_policies"] == []
    assert [n["effective_vpc_firewall_rule_count"] for n in evidence["results"]["network_effective_firewalls"]] == [0, 1]
    compute_fake.assert_clean()


def test_a_project_with_no_network_makes_no_effective_firewalls_call(compute_fake, monkeypatch, tmp_path):
    route(compute_fake, policies=(), networks=(), effective={})
    code, evidence, _status = compute_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 0
    assert "compute.networks.getEffectiveFirewalls" not in compute_fake.method_ids
    assert evidence["summary"]["effective_firewalls_readable"] is True
    assert evidence["summary"]["any_firewall_policy_applies"] is False
    assert evidence["summary"]["networks_checked_for_effective_firewalls"] == []


def test_an_api_that_was_never_enabled_is_evidence_not_a_failure(compute_fake, monkeypatch, tmp_path):
    compute_fake.on(r".", service_disabled("compute.googleapis.com"))
    code, evidence, status = compute_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    summary = evidence["summary"]
    assert summary["compute_api_readable"] is False and summary["firewall_policies_readable"] is False
    assert summary["effective_firewalls_readable"] is False and summary["any_firewall_policy_applies"] is None
    assert evidence["metadata"]["partial_failure"] is False
    assert [s["operation"] for s in evidence["metadata"]["skipped_calls"]] == [
        "compute.firewalls.list", "compute.networkFirewallPolicies.aggregatedList", "compute.networks.list"]


def test_a_denied_effective_firewalls_read_fails_the_run_and_claims_nothing(compute_fake, monkeypatch, tmp_path):
    route(compute_fake, policies=(), replace={"effective_dmz": permission_denied(
        "compute.networks.getEffectiveFirewalls", "projects/proj-a/global/networks/dmz")})
    code, evidence, status = compute_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert status["code"] == "not_authorized" and "compute.networks.getEffectiveFirewalls" in status["error"]
    assert evidence["metadata"]["partial_failure"] is True
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == ["compute.networks.getEffectiveFirewalls"]
    # vpc was read before dmz failed, but one network's answer must not stand in for all of them.
    assert evidence["results"]["network_effective_firewalls"] == []
    assert evidence["results"]["firewall_policy_rules"] == []
    summary = evidence["summary"]
    assert summary["effective_firewalls_readable"] is False and summary["any_firewall_policy_applies"] is None
    assert summary["compute_api_readable"] is True and summary["total_rules"] == 2


def test_a_denied_policy_list_still_reports_what_the_effective_firewalls_show(compute_fake, monkeypatch, tmp_path):
    route(compute_fake, replace={"policy_list": permission_denied("compute.firewallPolicies.list")})
    code, evidence, status = compute_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "not_authorized"
    summary = evidence["summary"]
    assert summary["firewall_policies_readable"] is False and summary["effective_firewalls_readable"] is True
    assert summary["any_firewall_policy_applies"] is True  # the hierarchical policy was still seen
    assert summary["regional_network_policy_rules"] == 0 and evidence["results"]["network_firewall_policies"] == []


def test_a_region_compute_could_not_reach_fails_the_policy_list(compute_fake, monkeypatch, tmp_path):
    """An aggregated list can answer 200 with a region marked UNREACHABLE: its regional policies are then unknown."""
    partial = aggregated("FirewallPoliciesScopedList", [GLOBAL_POLICY])
    partial["items"]["regions/us-west9"] = {"warning": {"code": "UNREACHABLE", "message": "Scope 'regions/us-west9' is unreachable."}}
    route(compute_fake, replace={"policy_list": partial})
    code, evidence, status = compute_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and "compute.networkFirewallPolicies.aggregatedList" in status["error"]
    assert evidence["summary"]["firewall_policies_readable"] is False
    assert evidence["results"]["network_firewall_policies"] == []


def test_a_role_with_only_the_0_1_0_permission_fails_and_keeps_the_0_1_0_evidence(compute_fake, monkeypatch, tmp_path):
    route(compute_fake, replace={"policy_list": permission_denied("compute.firewallPolicies.list"),
                                 "network_list": permission_denied("compute.networks.list")})
    code, evidence, status = compute_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "not_authorized"
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == [
        "compute.networkFirewallPolicies.aggregatedList", "compute.networks.list"]
    summary = evidence["summary"]
    assert summary["compute_api_readable"] is True and (summary["total_rules"], summary["rules_open_to_internet"]) == (2, 1)
    assert summary["any_firewall_policy_applies"] is None and summary["effective_firewalls_readable"] is False
    assert [r["name"] for r in evidence["results"]["firewall_rules"]] == ["allow-iap-ssh", "open-rdp"]
