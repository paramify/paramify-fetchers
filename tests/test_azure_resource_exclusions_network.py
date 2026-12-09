"""resource_exclusions in the Azure network fetchers: excluded resources leave every count and stay listed under excluded."""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from types import ModuleType
from types import SimpleNamespace as NS

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
AZURE = REPO_ROOT / "fetchers" / "azure"
sys.path.insert(0, str(AZURE / "_shared"))

import resource_graph  # noqa: E402
from resource_exclusions import ENV  # noqa: E402

SUB = "/subscriptions/s1"
IN_RG = f"{SUB}/resourceGroups/rg-in"
OUT_RG = f"{SUB}/resourceGroups/rg-out"
NET_IN = f"{IN_RG}/providers/Microsoft.Network"
NET_OUT = f"{OUT_RG}/providers/Microsoft.Network"
EXCLUSION_FIELDS = ("resource_exclusion_patterns", "resource_exclusion_patterns_unmatched")


def _load(name):
    spec = importlib.util.spec_from_file_location(f"azure_{name}_exclusions_under_test", AZURE / name / "fetcher.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


nsg = _load("network_security_groups")
pe = _load("private_endpoint_configuration")
dns = _load("private_dns_zone_configuration")
egress = _load("vnet_egress_routing")
resolver = _load("dns_resolver_policy")


def _run(m, monkeypatch, tmp_path, patterns, filename):
    monkeypatch.setattr(m, "load_dotenv", lambda: None)
    monkeypatch.setattr(m, "resolve_subscription", lambda c: {"subscription_id": "s1", "subscription_source": "env"})
    monkeypatch.setattr(m, "credential", lambda: object())
    monkeypatch.setattr(m, "provider_registration_status", lambda *a: "registered")
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    if patterns is None:
        monkeypatch.delenv(ENV, raising=False)
    else:
        monkeypatch.setenv(ENV, patterns)
    code = m.main()
    return code, json.loads((tmp_path / f"{filename}_s1.json").read_text())


def _added_fields(kinds: dict) -> dict:
    """The fields a run without patterns adds to the summary: kind -> in-scope total."""
    return {
        "resource_exclusion_patterns": [],
        "resource_exclusion_patterns_unmatched": [],
        **{f"excluded_{kind}s": 0 for kind in kinds},
        **{f"in_scope_{kind}s": total for kind, total in kinds.items()},
    }


def _excluded(evidence) -> list:
    return sorted((e["kind"], e["name"], e["pattern"], e["reason"]) for e in evidence["results"]["excluded"])


# --- network_security_groups ---

def _nsg_records():
    groups = [
        nsg.security_group_record({"id": f"{NET_IN}/networkSecurityGroups/nsg-in", "name": "nsg-in",
                                   "location": "regionwest", "security_rules": [], "default_security_rules": []}),
        nsg.security_group_record({"id": f"{NET_OUT}/networkSecurityGroups/nsg-out", "name": "nsg-out",
                                   "location": "regionwest", "security_rules": [], "default_security_rules": []}),
        nsg.security_group_record({"id": f"{NET_IN}/networkSecurityGroups/nsg-east", "name": "nsg-east",
                                   "location": "regioneast", "security_rules": [], "default_security_rules": []}),
    ]
    vnets = [
        nsg.virtual_network_record({"id": f"{NET_IN}/virtualNetworks/vnet-in", "name": "vnet-in", "location": "regionwest",
                                    "subnets": [
                                        # An in-scope subnet filtered by an excluded NSG.
                                        {"id": f"{NET_IN}/virtualNetworks/vnet-in/subnets/app", "name": "app",
                                         "nsg_id": groups[1]["id"], "address_prefixes": ["10.0.1.0/24"]},
                                        {"id": f"{NET_IN}/virtualNetworks/vnet-in/subnets/data", "name": "data",
                                         "nsg_id": None, "address_prefixes": ["10.0.2.0/24"]},
                                    ]}),
        nsg.virtual_network_record({"id": f"{NET_OUT}/virtualNetworks/vnet-out", "name": "vnet-out",
                                    "location": "regionwest", "subnets": [
                                        {"id": f"{NET_OUT}/virtualNetworks/vnet-out/subnets/x", "name": "x",
                                         "nsg_id": None, "address_prefixes": ["10.9.0.0/24"]}]}),
    ]

    def nic(rg_net, name, subnet_id):
        return {"id": f"{rg_net}/networkInterfaces/{name}", "name": name, "location": "regionwest", "nsg_id": None,
                "virtual_machine_id": None, "ip_configurations": [{"subnet_id": subnet_id}]}

    index = nsg.subnet_nsg_index(vnets)
    nics = [nsg.network_interface_record(n, index) for n in (
        nic(NET_IN, "nic-in", vnets[0]["subnets"][0]["id"]),
        nic(NET_IN, "nic-follow", vnets[1]["subnets"][0]["id"]),
        nic(NET_OUT, "nic-out", vnets[0]["subnets"][1]["id"]),
    )]
    return groups, nsg.with_east_west(vnets, groups), nics


def run_nsg(monkeypatch, tmp_path, patterns):
    monkeypatch.setattr(nsg, "collect_network", lambda sub, cred, collector: _nsg_records())
    return _run(nsg, monkeypatch, tmp_path, patterns, "azure_network_security_groups")


def test_nsg_without_patterns_adds_only_empty_exclusion_fields(monkeypatch, tmp_path, assert_summary_documented):
    code, evidence = run_nsg(monkeypatch, tmp_path, None)
    assert code == 0 and evidence["results"]["excluded"] == []
    assert_summary_documented("azure/network_security_groups", evidence["summary"])
    assert evidence["summary"] == {
        **nsg.summarize(*_nsg_records()), "provider_registration_status": "registered",
        **_added_fields({"network_security_group": 3, "virtual_network": 2, "network_interface": 3}),
    }


def test_nsg_exclude_by_group_and_region_and_nics_follow_their_virtual_network(monkeypatch, tmp_path):
    code, evidence = run_nsg(monkeypatch, tmp_path, "rg:rg-out, location:regioneast, rg:typo")
    summary, results = evidence["summary"], evidence["results"]
    assert code == 0
    assert _excluded(evidence) == [
        ("network_interface", "nic-follow", "rg:rg-out", "virtual_network_matched"),
        ("network_interface", "nic-out", "rg:rg-out", "resource_matched"),
        ("network_security_group", "nsg-east", "location:regioneast", "resource_matched"),
        ("network_security_group", "nsg-out", "rg:rg-out", "resource_matched"),
        ("virtual_network", "vnet-out", "rg:rg-out", "resource_matched"),
    ]
    follow = next(e for e in results["excluded"] if e["name"] == "nic-follow")
    assert follow["matched_id"] == f"{NET_OUT}/virtualNetworks/vnet-out" and follow["id"].endswith("/nic-follow")
    assert [g["name"] for g in results["network_security_groups"]] == ["nsg-in"]
    assert [v["name"] for v in results["virtual_networks"]] == ["vnet-in"]
    assert [n["name"] for n in results["network_interfaces"]] == ["nic-in"]
    # The excluded NSG still filters the in-scope subnet and NIC, and decides the subnet's east-west verdict.
    app = results["virtual_networks"][0]["subnets"][0]
    assert app["east_west_segmentation"] == "unsegmented"
    assert results["network_interfaces"][0]["nsg_protection_source"] == "subnet"
    assert (summary["total_network_security_groups"], summary["in_scope_network_security_groups"],
            summary["excluded_network_security_groups"]) == (1, 1, 2)
    assert (summary["total_virtual_networks"], summary["total_subnets"], summary["subnets_with_nsg"]) == (1, 2, 1)
    assert (summary["total_network_interfaces"], summary["excluded_network_interfaces"]) == (1, 2)
    assert summary["nic_nsg_coverage_percentage"] == 100
    assert summary["resource_exclusion_patterns_unmatched"] == ["rg:typo"]


def test_nsg_nic_leaves_with_a_subnet_an_id_pattern_names(monkeypatch, tmp_path):
    app = f"{NET_IN}/virtualNetworks/vnet-in/subnets/app"
    code, evidence = run_nsg(monkeypatch, tmp_path, f"id:{app}")
    summary, results = evidence["summary"], evidence["results"]
    assert code == 0
    assert _excluded(evidence) == [("network_interface", "nic-in", f"id:{app}", "subnet_matched")]
    assert results["excluded"][0]["matched_id"] == app
    assert [n["name"] for n in results["network_interfaces"]] == ["nic-follow", "nic-out"]
    # Subnets are not taken out on their own here: the named one still counts with its virtual network.
    assert (summary["total_subnets"], summary["total_network_interfaces"], summary["excluded_network_interfaces"]) == (3, 2, 1)
    assert summary["resource_exclusion_patterns_unmatched"] == []


def test_nsg_bare_pattern_fails_the_run(monkeypatch, tmp_path):
    code, evidence = run_nsg(monkeypatch, tmp_path, "rg-out")
    assert code == 1
    assert evidence["summary"]["total_network_security_groups"] == 3


# --- private_endpoint_configuration ---

STORAGE_IN = f"{IN_RG}/providers/Microsoft.Storage/storageAccounts/stin"
STORAGE_OUT = f"{OUT_RG}/providers/Microsoft.Storage/storageAccounts/stout"
PUBLIC_ACCESS = {STORAGE_IN.lower(): "Enabled", STORAGE_OUT.lower(): "Disabled"}
PE_OUT_VNET = f"{NET_OUT}/virtualNetworks/vnet"
PE_SPECS = (
    # An in-scope endpoint to a resource in the excluded group.
    (NET_IN, "pe-in", "regionwest", STORAGE_OUT),
    (NET_OUT, "pe-out", "regionwest", STORAGE_IN),
    (NET_IN, "pe-east", "regioneast", STORAGE_IN),
)


def _pe_model(rg_net, name, location, target):
    state = NS(status="Approved", description=None, actions_required=None)
    conn = NS(name=name, private_link_service_id=target, group_ids=["blob"], provisioning_state="Succeeded",
              private_link_service_connection_state=state)
    return NS(id=f"{rg_net}/privateEndpoints/{name}", name=name, location=location, tags={}, provisioning_state="Succeeded",
              subnet=NS(id=f"{rg_net}/virtualNetworks/vnet/subnets/pe"), private_link_service_connections=[conn])


def _pe_records():
    lookups = {k: {"public_network_access": v} for k, v in PUBLIC_ACCESS.items()}
    records = [pe.endpoint_record(pe.project_endpoint(_pe_model(*spec)), [], lookups, set(), {}, set(), None)
               for spec in PE_SPECS]
    return sorted(records, key=lambda r: r["id"])


def _fake_pe_sdk(monkeypatch, reads: list, fail: set):
    """The network client and Resource Graph over PE_SPECS. Each zone-group list and each id looked up is appended to
    `reads`; a read naming an endpoint or a lower-cased id in `fail` raises."""

    def zone_groups(name, rg):
        reads.append(("zone_groups", name))
        if name in fail:
            raise RuntimeError("forbidden")
        return []

    def query_all(graph, scope, query):
        ids = re.findall(r"@'([^']*)'", query)
        reads.extend(("graph", i) for i in ids)
        if fail & set(ids):
            raise RuntimeError("forbidden")
        if "mv-expand" in query:
            return {"rows": []}
        return {"rows": [{"id": i, "public_network_access": PUBLIC_ACCESS[i]} for i in ids if i in PUBLIC_ACCESS]}

    network = ModuleType("azure.mgmt.network")
    network.NetworkManagementClient = lambda **kw: NS(
        private_endpoints=NS(list_by_subscription=lambda: [_pe_model(*spec) for spec in PE_SPECS]),
        private_dns_zone_groups=NS(list=zone_groups),
    )
    monkeypatch.setitem(sys.modules, "azure.mgmt.network", network)
    monkeypatch.setattr(resource_graph, "query_all", query_all)
    monkeypatch.setattr(pe, "resource_graph_client", lambda cred: object())
    monkeypatch.setattr(pe, "readable_scopes", lambda cred, collector: None)


def run_pe(monkeypatch, tmp_path, patterns, reads=None, fail=()):
    _fake_pe_sdk(monkeypatch, [] if reads is None else reads, set(fail))
    return _run(pe, monkeypatch, tmp_path, patterns, "azure_private_endpoint_configuration")


def test_private_endpoints_without_patterns_add_only_empty_exclusion_fields(monkeypatch, tmp_path, assert_summary_documented):
    code, evidence = run_pe(monkeypatch, tmp_path, None)
    assert code == 0 and evidence["results"]["excluded"] == []
    assert_summary_documented("azure/private_endpoint_configuration", evidence["summary"])
    assert evidence["results"]["private_endpoints"] == _pe_records()
    assert evidence["summary"] == {
        **pe.summarize(_pe_records()), "provider_registration_status": "registered",
        **_added_fields({"private_endpoint": 3}),
    }


def test_private_endpoints_exclude_by_group_and_region_but_keep_a_target_in_an_excluded_group(monkeypatch, tmp_path):
    code, evidence = run_pe(monkeypatch, tmp_path, "rg:rg-out, location:regioneast, location:nowhere")
    summary, results = evidence["summary"], evidence["results"]
    assert code == 0
    assert _excluded(evidence) == [
        ("private_endpoint", "pe-east", "location:regioneast", "resource_matched"),
        ("private_endpoint", "pe-out", "rg:rg-out", "resource_matched"),
    ]
    [kept] = results["private_endpoints"]
    assert kept["name"] == "pe-in" and kept["connections"][0]["target_public_network_access_state"] == "disabled"
    assert (summary["total_private_endpoints"], summary["in_scope_private_endpoints"],
            summary["excluded_private_endpoints"]) == (1, 1, 2)
    # Only the in-scope endpoint's target counts, though it sits in the excluded group.
    assert (summary["total_target_resources"], summary["target_resources_public_access_disabled"],
            summary["target_resources_public_access_enabled"]) == (1, 1, 0)
    assert summary["resource_exclusion_patterns_unmatched"] == ["location:nowhere"]


def test_private_endpoints_bare_pattern_fails_the_run(monkeypatch, tmp_path):
    code, evidence = run_pe(monkeypatch, tmp_path, "rg-out")
    assert code == 1
    assert evidence["summary"]["total_private_endpoints"] == 3


def test_excluded_private_endpoints_get_no_per_endpoint_reads(monkeypatch, tmp_path):
    reads: list = []
    code, evidence = run_pe(monkeypatch, tmp_path, "rg:rg-out", reads)
    assert code == 0
    assert _excluded(evidence) == [("private_endpoint", "pe-out", "rg:rg-out", "resource_matched")]
    assert sorted(n for kind, n in reads if kind == "zone_groups") == ["pe-east", "pe-in"]
    graph_ids = {i for kind, i in reads if kind == "graph"}
    assert PE_OUT_VNET.lower() not in graph_ids and f"{NET_IN}/virtualNetworks/vnet".lower() in graph_ids
    # The excluded endpoint's target is still read, because an in-scope endpoint connects to it too.
    assert STORAGE_IN.lower() in graph_ids


def test_a_failing_read_of_an_excluded_private_endpoint_does_not_fail_the_run(monkeypatch, tmp_path):
    fail = {"pe-out", PE_OUT_VNET.lower()}
    code, evidence = run_pe(monkeypatch, tmp_path, None, fail=fail)
    assert code == 1 and len(evidence["metadata"]["api_failures"]) == 2
    code, evidence = run_pe(monkeypatch, tmp_path, "rg:rg-out", fail=fail)
    assert code == 0 and evidence["metadata"]["api_failures"] == []
    assert [e["name"] for e in evidence["results"]["private_endpoints"]] == ["pe-east", "pe-in"]
    assert evidence["summary"]["endpoints_private_dns_zone_group_unknown"] == 0


# --- private_dns_zone_configuration ---

BLOB_ZONE = "privatelink.blob.core.windows.net"


def _zone(rg_net, name, links=()):
    zone = {"id": f"{rg_net}/privateDnsZones/{name}", "name": name, "tags": {}, "provisioning_state": "Succeeded",
            "number_of_record_sets": 1, "max_number_of_record_sets": 25000, "number_of_virtual_network_links": len(links)}
    link_records = [{"id": f"{zone['id']}/virtualNetworkLinks/{v}", "name": v, "virtual_network_id": f"{rg_net}/virtualNetworks/{v}",
                     "virtual_network_name": v, "registration_enabled": False, "resolution_policy": None,
                     "virtual_network_link_state": "Completed", "provisioning_state": "Succeeded"} for v in links]
    return dns.zone_record(zone, link_records, [], {}, {}, None)


def _dns_records():
    # The same zone name in the in-scope and the excluded group: a duplicate either way.
    zones = [_zone(NET_IN, BLOB_ZONE), _zone(NET_OUT, BLOB_ZONE, ["vnet-out"]), _zone(NET_IN, "corp.example", ["vnet-in"])]
    return zones, dns.duplicate_zone_names(zones, None, None), "target_subscription"


def run_dns(monkeypatch, tmp_path, patterns):
    monkeypatch.setattr(dns, "collect_zones", lambda sub, cred, collector: _dns_records())
    return _run(dns, monkeypatch, tmp_path, patterns, "azure_private_dns_zone_configuration")


def test_private_dns_without_patterns_adds_only_empty_exclusion_fields(monkeypatch, tmp_path, assert_summary_documented):
    code, evidence = run_dns(monkeypatch, tmp_path, None)
    assert code == 0 and evidence["results"]["excluded"] == []
    assert_summary_documented("azure/private_dns_zone_configuration", evidence["summary"])
    assert evidence["summary"] == {
        **dns.summarize(*_dns_records()), "provider_registration_status": "registered",
        **_added_fields({"private_dns_zone": 3}),
    }


def test_private_dns_zones_leave_by_group_or_id_never_by_region(monkeypatch, tmp_path):
    code, evidence = run_dns(monkeypatch, tmp_path, "rg:rg-out, location:regionwest, id:*/privateDnsZones/corp.example")
    summary, results = evidence["summary"], evidence["results"]
    assert code == 0
    assert _excluded(evidence) == [
        ("private_dns_zone", "corp.example", "id:*/privateDnsZones/corp.example", "resource_matched"),
        ("private_dns_zone", BLOB_ZONE, "rg:rg-out", "resource_matched"),
    ]
    assert all(e["location"] is None for e in results["excluded"])
    assert [z["id"] for z in results["private_zones"]] == [f"{NET_IN}/privateDnsZones/{BLOB_ZONE}"]
    assert (summary["total_zones"], summary["in_scope_private_dns_zones"], summary["excluded_private_dns_zones"]) == (1, 1, 2)
    # The excluded zones' links leave with them.
    assert (summary["total_virtual_network_links"], summary["zones_without_virtual_network_links"]) == (0, 1)
    # The in-scope zone's name is still a duplicate of the excluded copy.
    assert [(d["name"], len(d["zone_ids"])) for d in summary["duplicate_zone_names"]] == [(BLOB_ZONE, 2)]
    assert summary["resource_exclusion_patterns_unmatched"] == ["location:regionwest"]


def test_private_dns_duplicates_of_excluded_zones_only_are_not_listed(monkeypatch, tmp_path):
    code, evidence = run_dns(monkeypatch, tmp_path, f"rg:rg-out, id:{NET_IN}/privateDnsZones/{BLOB_ZONE}")
    assert code == 0
    assert evidence["summary"]["duplicate_zone_names"] == []
    assert [z["name"] for z in evidence["results"]["private_zones"]] == ["corp.example"]


def test_private_dns_bare_pattern_fails_the_run(monkeypatch, tmp_path):
    code, evidence = run_dns(monkeypatch, tmp_path, "rg-out")
    assert code == 1
    assert evidence["summary"]["total_zones"] == 3


# --- vnet_egress_routing ---

VNET_IN = f"{NET_IN}/virtualNetworks/vnet-in"
VNET_OUT = f"{NET_OUT}/virtualNetworks/vnet-out"
VNET_EAST = f"{NET_IN}/virtualNetworks/vnet-east"
ROUTE_TABLE_OUT = f"{NET_OUT}/routeTables/rt-out"
FIREWALL = f"{NET_IN}/azureFirewalls/fw-in"


def _subnet(vnet_id, name, routed=False):
    return {"id": f"{vnet_id}/subnets/{name}", "name": name, "address_prefixes": [], "route_table_id": ROUTE_TABLE_OUT if routed else None,
            "nat_gateway_id": None, "default_outbound_access": None, "service_endpoints": [], "delegations": []}


def _vnet(vnet_id, location, prefix, *subnets):
    return {"id": vnet_id, "name": vnet_id.rsplit("/", 1)[1], "location": location, "address_prefixes": [prefix],
            "default_public_nat_gateway_id": None, "subnets": list(subnets)}


def _egress_raw():
    vnets = [
        _vnet(VNET_IN, "regionwest", "10.0.0.0/16", _subnet(VNET_IN, "app", routed=True), _subnet(VNET_IN, "AzureFirewallSubnet")),
        _vnet(VNET_OUT, "regionwest", "10.1.0.0/16", _subnet(VNET_OUT, "x", routed=True)),
        _vnet(VNET_EAST, "regioneast", "10.2.0.0/16", _subnet(VNET_EAST, "y")),
    ]
    peers = {VNET_OUT.lower(): [{"name": "to-in", "peering_state": "Connected", "remote_virtual_network_id": VNET_IN,
                                 "remote_address_prefixes": ["10.0.0.0/16"]}]}
    # The in-scope subnet's route table is in the excluded group, and sends it to the in-scope firewall.
    tables = [{"id": ROUTE_TABLE_OUT, "name": "rt-out", "location": "regionwest", "disable_bgp_route_propagation": False,
               "routes": [{"name": "default", "address_prefix": "0.0.0.0/0", "next_hop_type": "VirtualAppliance",
                           "next_hop_ip_addresses": ["10.0.0.4"]}],
               "subnet_ids": [f"{VNET_IN}/subnets/app", f"{VNET_OUT}/subnets/x"]}]
    nics = [{"id": f"{NET_IN}/networkInterfaces/{name}", "name": name, "location": "regionwest", "virtual_machine_id": None,
             "enable_ip_forwarding": False, "default_outbound_connectivity_enabled": None,
             "ip_configurations": [{"subnet_id": subnet, "private_ip_address": "10.0.1.4", "public_ip_address_id": None}]}
            for name, subnet in (("nic-in", f"{VNET_IN}/subnets/app"), ("nic-follow", f"{VNET_OUT}/subnets/x"))]
    firewalls = [{"id": FIREWALL, "name": "fw-in", "location": "regionwest", "sku_name": "AZFW_VNet", "sku_tier": "Standard",
                  "threat_intel_mode": "Deny", "firewall_policy_id": None, "virtual_hub_id": None, "hub_private_ip_address": None,
                  "ip_configurations": [{"subnet_id": f"{VNET_IN}/subnets/AzureFirewallSubnet", "private_ip_address": "10.0.0.4"}]}]
    return vnets, peers, tables, nics, firewalls, [], []


def run_egress(monkeypatch, tmp_path, patterns):
    monkeypatch.setattr(egress, "collect", lambda sub, cred, collector: (_egress_raw(), egress.new_hub_search()))
    return _run(egress, monkeypatch, tmp_path, patterns, "azure_vnet_egress_routing")


def test_egress_without_patterns_adds_only_empty_exclusion_fields(monkeypatch, tmp_path, assert_summary_documented):
    code, evidence = run_egress(monkeypatch, tmp_path, None)
    assert code == 0 and evidence["results"]["excluded"] == []
    assert_summary_documented("azure/vnet_egress_routing", evidence["summary"])
    assert evidence["summary"] == {
        **egress.summarize(*egress.build_records(*_egress_raw())), "provider_registration_status": "registered",
        **_added_fields({"virtual_network": 3, "subnet": 4, "route_table": 1, "network_interface": 2,
                         "azure_firewall": 1, "virtual_hub": 0}),
    }


def test_egress_exclude_by_group_and_region_but_keep_routing_through_excluded_records(monkeypatch, tmp_path):
    code, evidence = run_egress(monkeypatch, tmp_path, "rg:rg-out, location:regioneast, rg:typo")
    summary, results = evidence["summary"], evidence["results"]
    assert code == 0
    assert _excluded(evidence) == [
        ("network_interface", "nic-follow", "rg:rg-out", "subnet_matched"),
        ("route_table", "rt-out", "rg:rg-out", "resource_matched"),
        ("subnet", "x", "rg:rg-out", "resource_matched"),
        ("subnet", "y", "location:regioneast", "resource_matched"),
        ("virtual_network", "vnet-east", "location:regioneast", "resource_matched"),
        ("virtual_network", "vnet-out", "rg:rg-out", "resource_matched"),
    ]
    follow = next(e for e in results["excluded"] if e["name"] == "nic-follow")
    assert follow["matched_id"] == f"{VNET_OUT}/subnets/x"
    # The in-scope subnet keeps the path its excluded route table gives it; the firewall counts only that subnet.
    app = next(s for s in results["subnets"] if s["name"] == "app")
    assert (app["egress_path"], app["appliance_owner"], app["appliance_firewall_ids"]) == ("appliance", "azure_firewall", [FIREWALL])
    assert results["azure_firewalls"][0]["routed_workload_subnets"] == 1
    assert [n["name"] for n in results["network_interfaces"]] == ["nic-in"]
    assert (summary["total_virtual_networks"], summary["in_scope_virtual_networks"], summary["excluded_virtual_networks"]) == (1, 1, 2)
    assert (summary["total_subnets"], summary["workload_subnets"], summary["excluded_subnets"]) == (2, 1, 2)
    assert summary["workload_subnets_by_egress_path"]["appliance"] == 1
    assert (summary["total_route_tables"], summary["excluded_route_tables"]) == (0, 1)
    assert (summary["total_network_interfaces"], summary["excluded_network_interfaces"]) == (1, 1)
    assert (summary["total_azure_firewalls"], summary["azure_firewalls_with_no_routed_subnet"]) == (1, 0)
    assert (summary["in_scope_virtual_hubs"], summary["excluded_virtual_hubs"]) == (0, 0)
    assert summary["resource_exclusion_patterns_unmatched"] == ["rg:typo"]


def test_egress_firewall_routing_only_excluded_subnets_has_no_routed_subnet(monkeypatch, tmp_path):
    code, evidence = run_egress(monkeypatch, tmp_path, f"rg:rg-out, id:{VNET_IN}/subnets/app")
    summary, results = evidence["summary"], evidence["results"]
    assert code == 0
    [firewall] = results["azure_firewalls"]
    assert firewall["routed_workload_subnets"] == 0
    assert (summary["total_azure_firewalls"], summary["azure_firewalls_with_no_routed_subnet"]) == (1, 1)


def test_egress_route_table_attached_only_to_excluded_subnets_is_unassociated(monkeypatch, tmp_path):
    code, evidence = run_egress(monkeypatch, tmp_path, f"id:{VNET_IN}/subnets/app, id:{VNET_OUT}")
    summary, results = evidence["summary"], evidence["results"]
    assert code == 0
    [table] = results["route_tables"]
    assert table["name"] == "rt-out" and table["associated"] is False
    assert table["subnet_ids"] == sorted([f"{VNET_IN}/subnets/app", f"{VNET_OUT}/subnets/x"])
    assert (summary["total_route_tables"], summary["unassociated_route_tables"]) == (1, 1)
    # A subnet excluded by id: leaves its in-scope virtual network's subnet_count.
    vnet_in = next(v for v in results["virtual_networks"] if v["name"] == "vnet-in")
    assert vnet_in["subnet_count"] == 1
    assert ("subnet", "app", f"id:{VNET_IN}/subnets/app", "resource_matched") in _excluded(evidence)


def test_egress_bare_pattern_fails_the_run(monkeypatch, tmp_path):
    code, evidence = run_egress(monkeypatch, tmp_path, "rg-out")
    assert code == 1
    assert evidence["summary"]["total_virtual_networks"] == 3


# --- a list that was not read leaves the unmatched patterns null ---

def _fail_then(m, name, operation, records, caplog):
    def collect(*args, **kwargs):
        args[-1 if name != "egress" else 2].record(operation, RuntimeError("403"))
        return records() if name != "egress" else (_egress_raw(), egress.new_hub_search())
    return collect


def test_nsg_unread_list_leaves_unmatched_null(monkeypatch, tmp_path, caplog):
    monkeypatch.setattr(nsg, "collect_network", _fail_then(nsg, "nsg", "network.virtual_networks.list_all", _nsg_records, caplog))
    code, evidence = _run(nsg, monkeypatch, tmp_path, "rg:typo", "azure_network_security_groups")
    assert code == 1 and evidence["summary"]["resource_exclusion_patterns_unmatched"] is None
    assert "matched nothing" not in caplog.text


NSG_LISTS = ("network_security_groups", "virtual_networks", "network_interfaces")


def _nsg_main(monkeypatch, tmp_path, refuse=(), sign_in=True, rows=None):
    """The real collect_network over an SDK listing `rows` (empty by default), a list in `refuse` raising."""
    network = ModuleType("azure.mgmt.network")

    def lister(name):
        def list_all():
            if name in refuse:
                raise RuntimeError("403")
            return (rows or {}).get(name, [])
        return NS(list_all=list_all)

    network.NetworkManagementClient = lambda **kw: NS(**{name: lister(name) for name in NSG_LISTS})
    monkeypatch.setitem(sys.modules, "azure.mgmt.network", network)
    monkeypatch.setattr(nsg, "provider_registration_status", lambda *a: "registered")
    monkeypatch.setattr(nsg, "load_dotenv", lambda: None)
    monkeypatch.setattr(nsg, "resolve_subscription", lambda c: {"subscription_id": "s1", "subscription_source": "env"})

    def credential():
        if not sign_in:
            raise RuntimeError("sign-in failed")
        return object()

    monkeypatch.setattr(nsg, "credential", credential)
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setenv(ENV, "rg:rg-out")
    code = nsg.main()
    return code, json.loads((tmp_path / "azure_network_security_groups_s1.json").read_text())


def _run_nsg_reads(monkeypatch, tmp_path, refuse=(), sign_in=True):
    code, evidence = _nsg_main(monkeypatch, tmp_path, refuse, sign_in)
    summary = evidence["summary"]
    return code, {name: (summary[f"in_scope_{name}"], summary[f"excluded_{name}"]) for name in NSG_LISTS}


def test_nsg_in_scope_counts_are_null_when_sign_in_fails(monkeypatch, tmp_path):
    code, counts = _run_nsg_reads(monkeypatch, tmp_path, sign_in=False)
    assert code == 1 and counts == dict.fromkeys(NSG_LISTS, (None, None))


def test_nsg_in_scope_count_is_null_only_for_the_list_that_failed(monkeypatch, tmp_path):
    code, counts = _run_nsg_reads(monkeypatch, tmp_path, refuse={"virtual_networks"})
    assert code == 1
    assert counts == {"network_security_groups": (0, 0), "virtual_networks": (None, None), "network_interfaces": (0, 0)}


def test_nsg_in_scope_counts_are_zero_when_the_lists_are_read_and_empty(monkeypatch, tmp_path):
    code, counts = _run_nsg_reads(monkeypatch, tmp_path)
    assert code == 0 and counts == dict.fromkeys(NSG_LISTS, (0, 0))


def _nsg_models():
    """SDK models: one group opening SSH, a VNet whose app subnet has it, and NICs covered by their own, the subnet's or no group."""
    nsg_id = f"{NET_IN}/networkSecurityGroups/nsg-app"
    vnet_id = f"{NET_IN}/virtualNetworks/vnet-in"
    ssh = NS(id=f"{nsg_id}/securityRules/ssh", name="ssh", destination_port_range="22", protocol="Tcp",
             source_address_prefix="Internet", access="Allow", direction="Inbound", priority=100)
    group = NS(id=nsg_id, name="nsg-app", location="regionwest", security_rules=[ssh], default_security_rules=[])
    subnets = [NS(id=f"{vnet_id}/subnets/app", name="app", network_security_group=NS(id=nsg_id), address_prefix="10.0.1.0/24"),
               NS(id=f"{vnet_id}/subnets/data", name="data", network_security_group=None, address_prefix="10.0.2.0/24")]
    vnet = NS(id=vnet_id, name="vnet-in", location="regionwest", subnets=subnets)

    def nic(name, subnet, own_nsg=None):
        return NS(id=f"{NET_IN}/networkInterfaces/{name}", name=name, location="regionwest",
                  network_security_group=own_nsg and NS(id=own_nsg), ip_configurations=[NS(name="ip", subnet=NS(id=subnet.id))])

    nics = [nic("nic-own", subnets[1], nsg_id), nic("nic-subnet", subnets[0]), nic("nic-none", subnets[1])]
    return {"network_security_groups": [group], "virtual_networks": [vnet], "network_interfaces": nics}


def _fields(*lists):
    return {f for names, fields in nsg.FIELDS_BY_LISTS if set(names) & set(lists) for f in fields}


def test_nsg_every_summary_count_names_the_lists_it_is_built_from():
    listed = [f for _, fields in nsg.FIELDS_BY_LISTS for f in fields]
    assert sorted(listed) == sorted(nsg.summarize([], [], [])) and len(listed) == len(set(listed))
    assert set(nsg.summarize(None, None, None).values()) == {None}


def test_nsg_refused_group_list_nulls_group_counts_and_east_west_but_not_vnet_or_nic(monkeypatch, tmp_path):
    code, evidence = _nsg_main(monkeypatch, tmp_path, refuse={"network_security_groups"}, rows=_nsg_models())
    summary, results = evidence["summary"], evidence["results"]
    assert code == 1 and summary["resource_exclusion_patterns_unmatched"] is None
    unread = _fields("network_security_groups")
    assert unread >= {"total_network_security_groups", "total_security_rules", "ssh_open_to_internet_groups",
                      "workload_subnets_by_east_west_segmentation", "open_east_west_subnet_pairs"}
    assert {k: summary[k] for k in unread} == dict.fromkeys(unread)
    assert (summary["total_virtual_networks"], summary["total_subnets"], summary["subnets_with_nsg"],
            summary["subnet_nsg_coverage_percentage"]) == (1, 2, 1, 50)
    assert (summary["total_network_interfaces"], summary["nics_with_nic_nsg"], summary["nics_protected_by_subnet_nsg_only"],
            summary["nics_without_any_nsg"], summary["nic_nsg_coverage_percentage"]) == (3, 1, 1, 1, 66)
    for subnet in results["virtual_networks"][0]["subnets"]:
        assert {k: subnet[k] for k in nsg.NO_EAST_WEST} == dict.fromkeys(nsg.NO_EAST_WEST)


def test_nsg_refused_vnet_list_nulls_subnet_nic_coverage_and_east_west(monkeypatch, tmp_path):
    code, evidence = _nsg_main(monkeypatch, tmp_path, refuse={"virtual_networks"}, rows=_nsg_models())
    summary, results = evidence["summary"], evidence["results"]
    assert code == 1 and results["virtual_networks"] == []
    unread = _fields("virtual_networks")
    assert unread >= {"total_subnets", "nics_without_any_nsg", "nic_nsg_coverage_percentage", "east_west_subnet_pairs"}
    assert {k: summary[k] for k in unread} == dict.fromkeys(unread)
    assert (summary["total_network_security_groups"], summary["total_security_rules"], summary["ssh_open_to_internet_groups"],
            summary["unrestricted_internet_outbound_groups"]) == (1, 1, 1, 0)
    assert (summary["total_network_interfaces"], summary["nics_with_nic_nsg"]) == (3, 1)
    nics = {n["name"]: n for n in results["network_interfaces"]}
    assert [(nics[n]["protected_by_nsg"], nics[n]["nsg_protection_source"], nics[n]["subnet_nsg_ids"])
            for n in ("nic-own", "nic-subnet", "nic-none")] == [(True, None, None), (None, None, None), (None, None, None)]


@pytest.mark.parametrize("refuse", [{"network_interfaces"}, {"network_security_groups", "virtual_networks"}],
                         ids=["nic_list", "group_and_vnet_lists"])
def test_nsg_refused_lists_null_exactly_the_counts_built_from_them(monkeypatch, tmp_path, refuse):
    code, evidence = _nsg_main(monkeypatch, tmp_path, refuse=refuse, rows=_nsg_models())
    summary = evidence["summary"]
    unread = _fields(*refuse)
    assert code == 1 and {k: summary[k] for k in unread} == dict.fromkeys(unread)
    assert all(summary[k] is not None for k in _fields(*NSG_LISTS) - unread)


def test_nsg_all_lists_read_give_numbers(monkeypatch, tmp_path):
    code, evidence = _nsg_main(monkeypatch, tmp_path, rows=_nsg_models())
    summary = evidence["summary"]
    assert code == 0 and all(summary[k] is not None for k in _fields(*NSG_LISTS))
    assert (summary["total_network_security_groups"], summary["nics_without_any_nsg"], summary["east_west_subnet_pairs"],
            summary["open_east_west_subnet_pairs"]) == (1, 1, 2, 2)
    assert summary["workload_subnets_by_east_west_segmentation"] == {
        "segmented": 0, "partial": 0, "unsegmented": 2, "undetermined": 0, "no_peer_subnets": 0}


def _run_pe_list(monkeypatch, tmp_path, list_by_subscription):
    network = ModuleType("azure.mgmt.network")
    network.NetworkManagementClient = lambda **kw: NS(private_endpoints=NS(list_by_subscription=list_by_subscription))
    monkeypatch.setitem(sys.modules, "azure.mgmt.network", network)
    monkeypatch.setattr(pe, "resource_graph_client", lambda cred: object())
    monkeypatch.setattr(pe, "readable_scopes", lambda cred, collector: None)
    return _run(pe, monkeypatch, tmp_path, "rg:typo", "azure_private_endpoint_configuration")


def test_private_endpoints_unread_list_leaves_unmatched_null(monkeypatch, tmp_path, caplog):
    def refuse():
        raise RuntimeError("403")

    code, evidence = _run_pe_list(monkeypatch, tmp_path, refuse)
    summary = evidence["summary"]
    assert code == 1 and summary["resource_exclusion_patterns_unmatched"] is None
    assert "matched nothing" not in caplog.text
    assert (summary["in_scope_private_endpoints"], summary["excluded_private_endpoints"]) == (None, None)


def test_private_endpoints_empty_list_reads_zero_in_scope(monkeypatch, tmp_path):
    code, evidence = _run_pe_list(monkeypatch, tmp_path, lambda: [])
    assert code == 0
    assert (evidence["summary"]["in_scope_private_endpoints"], evidence["summary"]["excluded_private_endpoints"]) == (0, 0)


def test_private_dns_unread_list_leaves_unmatched_null(monkeypatch, tmp_path, caplog):
    monkeypatch.setattr(dns, "collect_zones", _fail_then(dns, "dns", "privatedns.private_zones.list", _dns_records, caplog))
    code, evidence = _run(dns, monkeypatch, tmp_path, "rg:typo", "azure_private_dns_zone_configuration")
    assert code == 1 and evidence["summary"]["resource_exclusion_patterns_unmatched"] is None
    assert "matched nothing" not in caplog.text
    assert (evidence["summary"]["in_scope_private_dns_zones"], evidence["summary"]["excluded_private_dns_zones"]) == (None, None)


def test_private_dns_empty_zone_list_reads_zero_in_scope(monkeypatch, tmp_path):
    monkeypatch.setattr(dns, "collect_zones", lambda sub, cred, collector: ([], [], "target_subscription"))
    code, evidence = _run(dns, monkeypatch, tmp_path, "rg:typo", "azure_private_dns_zone_configuration")
    assert code == 0
    assert (evidence["summary"]["in_scope_private_dns_zones"], evidence["summary"]["excluded_private_dns_zones"]) == (0, 0)


def test_egress_unread_list_leaves_unmatched_null_but_a_peering_failure_does_not(monkeypatch, tmp_path, caplog):
    monkeypatch.setattr(egress, "collect", _fail_then(egress, "egress", "network.route_tables.list_all", None, caplog))
    code, evidence = _run(egress, monkeypatch, tmp_path, "rg:typo", "azure_vnet_egress_routing")
    assert code == 1 and evidence["summary"]["resource_exclusion_patterns_unmatched"] is None
    assert "matched nothing" not in caplog.text
    monkeypatch.setattr(egress, "collect", _fail_then(egress, "egress", "network.virtual_network_peerings.list(v)", None, caplog))
    _, evidence = _run(egress, monkeypatch, tmp_path, "rg:typo", "azure_vnet_egress_routing")
    assert evidence["summary"]["resource_exclusion_patterns_unmatched"] == ["rg:typo"]


# --- dns_resolver_policy ---

POLICY_IN, POLICY_OUT = f"{NET_IN}/dnsResolverPolicies/policy-in", f"{NET_OUT}/dnsResolverPolicies/policy-out"
RESOLVER_VNET_IN, RESOLVER_VNET_OUT = f"{NET_IN}/virtualNetworks/vnet-in", f"{NET_OUT}/virtualNetworks/vnet-out"


def _resolver_reads():
    def resource(rid, **properties):
        return {"id": rid, "name": rid.rsplit("/", 1)[1], "location": "regionwest",
                "properties": {"provisioningState": "Succeeded", **properties}}

    def link(policy, vnet):
        return resource(f"{policy}/virtualNetworkLinks/{vnet.rsplit('/', 1)[1]}", virtualNetwork={"id": vnet})

    block = resource(f"{NET_IN}/dnsResolverDomainLists/blocked", domains=["bad.example."])
    rule = resource(f"{{}}/dnsSecurityRules/block", priority=100, dnsSecurityRuleState="Enabled",
                    action={"actionType": "Block"}, dnsResolverDomainLists=[{"id": block["id"]}])
    return {
        f"{SUB}/providers/Microsoft.Network/dnsResolverPolicies": [resource(POLICY_IN), resource(POLICY_OUT)],
        f"{SUB}/providers/Microsoft.Network/dnsResolverDomainLists": [block],
        f"{SUB}/providers/Microsoft.Network/virtualNetworks": [resource(RESOLVER_VNET_IN), resource(RESOLVER_VNET_OUT)],
        **{f"{p}/dnsSecurityRules": [{**rule, "id": rule["id"].format(p)}] for p in (POLICY_IN, POLICY_OUT)},
        f"{POLICY_IN}/virtualNetworkLinks": [link(POLICY_IN, RESOLVER_VNET_IN)],
        f"{POLICY_OUT}/virtualNetworkLinks": [link(POLICY_OUT, RESOLVER_VNET_OUT)],
    }


def run_dns_resolver_policy(monkeypatch, tmp_path, patterns):
    reads = _resolver_reads()
    monkeypatch.setattr(resolver, "arm_rest_client", lambda cred: object())
    monkeypatch.setattr(resolver, "list_all", lambda client, path, api: {"items": json.loads(json.dumps(reads[path])), "pages": 1})
    monkeypatch.setattr(resolver, "get_json", lambda client, url: {"value": []})
    return _run(resolver, monkeypatch, tmp_path, patterns, "azure_dns_resolver_policy")


def test_dns_resolver_policies_and_networks_leave_by_group(monkeypatch, tmp_path):
    code, evidence = run_dns_resolver_policy(monkeypatch, tmp_path, "rg:rg-out")
    summary = evidence["summary"]
    assert code == 0
    assert _excluded(evidence) == [("dns_resolver_policy", "policy-out", "rg:rg-out", "resource_matched"),
                                   ("virtual_network", "vnet-out", "rg:rg-out", "resource_matched")]
    assert (summary["in_scope_dns_resolver_policies"], summary["in_scope_virtual_networks"]) == (1, 1)

