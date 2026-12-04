"""azure_dns_resolver_policy over ARM REST responses shaped like the documented Microsoft.Network dnsResolverPolicies,
dnsSecurityRules, virtualNetworkLinks and dnsResolverDomainLists resources: no SDK, no credentials, no network.

The subscription holds two policies. policy-core blocks Azure's threat-intelligence list, allows an internal domain
list, is linked to the hub and app networks and sends its query logs to a workspace. policy-dev only alerts, is linked
to the dev network and sends no logs. A fourth network has no policy at all.
"""

import importlib.util
import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
AZURE = REPO_ROOT / "fetchers" / "azure"
sys.path.insert(0, str(REPO_ROOT / "fetchers" / "_lib"))
sys.path.insert(0, str(AZURE / "_shared"))
spec = importlib.util.spec_from_file_location("azure_dns_resolver_policy_under_test", AZURE / "dns_resolver_policy" / "fetcher.py")
fx = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fx)

SUB = "/subscriptions/s1"
NET = f"{SUB}/resourceGroups/rg-net/providers/Microsoft.Network"
CORE, DEV = f"{NET}/dnsResolverPolicies/policy-core", f"{NET}/dnsResolverPolicies/policy-dev"
VNETS = {n: f"{SUB}/resourceGroups/rg-{n}/providers/Microsoft.Network/virtualNetworks/vnet-{n}" for n in ("hub", "app", "dev", "isolated")}
LIST_BLOCK, LIST_ALLOW = f"{NET}/dnsResolverDomainLists/blocked-domains", f"{NET}/dnsResolverDomainLists/internal-domains"


def rule(name, priority, action, lists=(), managed=None, state="Enabled"):
    props = {"priority": priority, "action": {"actionType": action}, "dnsSecurityRuleState": state,
             "dnsResolverDomainLists": [{"id": i} for i in lists], "provisioningState": "Succeeded"}
    if managed is not None:
        props["managedDomainLists"] = managed
    return {"id": f"{CORE}/dnsSecurityRules/{name}", "name": name, "type": "Microsoft.Network/dnsResolverPolicies/dnsSecurityRules",
            "properties": props}


def link(policy, vnet, state="Succeeded"):
    return {"id": f"{policy}/virtualNetworkLinks/{vnet.rsplit('/', 1)[1]}",
            "properties": {"virtualNetwork": {"id": vnet}, "provisioningState": state}}


def policy(pid, location="eastus2"):
    return {"id": pid, "name": pid.rsplit("/", 1)[1], "location": location, "properties": {"provisioningState": "Succeeded"}}


PREVIEW = {
    f"{SUB}/providers/Microsoft.Network/dnsResolverPolicies": [policy(CORE), policy(DEV)],
    f"{CORE}/dnsSecurityRules": [rule("block-threat-intel", 100, "Block", [LIST_BLOCK], ["AzureDnsThreatIntel"]),
                                 rule("allow-internal", 200, "Allow", [LIST_ALLOW], [])],
    f"{DEV}/dnsSecurityRules": [rule("alert-only", 100, "Alert", [LIST_BLOCK], [])],
    f"{CORE}/virtualNetworkLinks": [link(CORE, VNETS["hub"]), link(CORE, VNETS["app"])],
    f"{DEV}/virtualNetworkLinks": [link(DEV, VNETS["dev"])],
    f"{SUB}/providers/Microsoft.Network/dnsResolverDomainLists": [
        {"id": LIST_BLOCK, "name": "blocked-domains", "location": "eastus2",
         "properties": {"domains": ["bad.example.", "worse.example.", "malware.example."]}},
        {"id": LIST_ALLOW, "name": "internal-domains", "location": "eastus2", "properties": {"domains": None}}],
    f"{SUB}/providers/Microsoft.Network/virtualNetworks": [{"id": v, "name": v.rsplit("/", 1)[1], "location": "eastus2"}
                                                           for v in VNETS.values()],
}
DIAGNOSTICS = {
    CORE: [{"id": f"{CORE}/providers/microsoft.insights/diagnosticSettings/to-workspace", "properties": {
        "workspaceId": f"{SUB}/resourceGroups/rg-logs/providers/Microsoft.OperationalInsights/workspaces/law",
        "logs": [{"category": "DnsResponse", "enabled": True}]}}],
    DEV: [],
}


class HttpError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status_code, self.message = status, message


class Arm:
    def __init__(self, preview_served=True, refused=(), overrides=None):
        self.preview_served, self.refused, self.calls = preview_served, set(refused), []
        self.data = {**PREVIEW, **(overrides or {})}

    def list_all(self, client, path, api_version):
        self.calls.append((path, api_version))
        if api_version == fx.PREVIEW_API and not self.preview_served:
            raise HttpError(400, "(InvalidApiVersionParameter) The api-version '2025-10-01-preview' is invalid.")
        if path in self.refused:
            raise HttpError(403, "(AuthorizationFailed) does not have authorization")
        items = json.loads(json.dumps(self.data[path]))
        if api_version != fx.PREVIEW_API:
            for i in items:
                (i.get("properties") or {}).pop("managedDomainLists", None)
        return {"items": items, "pages": 1}

    def get_json(self, client, url):
        pid = url.split("/providers/Microsoft.Insights")[0]
        if pid in self.refused:
            raise HttpError(403, "(AuthorizationFailed) does not have authorization")
        return {"value": DIAGNOSTICS[pid]}


@pytest.fixture
def run(monkeypatch, tmp_path):
    def go(**kwargs):
        arm = Arm(**kwargs)
        for name, value in (("load_dotenv", lambda *a, **k: None),
                            ("resolve_subscription", lambda c: {"subscription_id": "s1", "subscription_source": "target"}),
                            ("credential", lambda: object()), ("provider_registration_status", lambda *a: "registered"),
                            ("arm_rest_client", lambda cred: object()), ("list_all", arm.list_all), ("get_json", arm.get_json)):
            monkeypatch.setattr(fx, name, value)
        monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
        monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
        code = fx.main()
        return code, json.loads((tmp_path / "azure_dns_resolver_policy_s1.json").read_text()), arm
    monkeypatch.delenv("AZURE_RESOURCE_EXCLUSIONS", raising=False)
    monkeypatch.delenv("AZURE_RESOURCE_INCLUSIONS", raising=False)
    return go


def test_policies_rules_links_and_logs_give_coverage(run, assert_summary_documented):
    code, ev, _ = run()
    s = ev["summary"]
    assert code == 0 and (s["api_version"], s["threat_intel_visible"]) == (fx.PREVIEW_API, True)
    assert (s["security_rules"], s["security_rules_enabled"]) == (3, 3)
    assert s["enabled_rules_by_action"] == {"Allow": 1, "Alert": 1, "Block": 1}
    assert (s["policies_blocking"], s["policies_blocking_threat_intel"], s["domain_lists"]) == (1, 1, 2)
    # dev is linked only to an alerting policy; isolated to none.
    assert (s["virtual_networks_linked_to_policy"], s["virtual_networks_without_blocking_policy"],
            s["virtual_networks_without_threat_intel_block"]) == (3, 2, 2)
    assert (s["policies_with_query_logs_exported"], s["policies_without_query_logs_exported"]) == (1, 1)
    assert (s["in_scope_dns_resolver_policies"], s["in_scope_virtual_networks"]) == (2, 4)
    assert_summary_documented("azure/dns_resolver_policy", s)


def test_records_count_domains_without_copying_them(run):
    _, ev, _ = run()
    text = json.dumps(ev)
    assert "bad.example." not in text
    lists = {d["name"]: d["domain_count"] for d in ev["results"]["domain_lists"]}
    assert lists == {"blocked-domains": 3, "internal-domains": None}
    vnets = {v["name"]: v for v in ev["results"]["virtual_networks"]}
    assert vnets["vnet-hub"]["covered_by_threat_intel_block"] is True and vnets["vnet-dev"]["covered_by_blocking_policy"] is False


def test_without_the_preview_api_threat_intel_is_unknown_not_absent(run, assert_summary_documented):
    code, ev, arm = run(preview_served=False)
    s = ev["summary"]
    assert code == 0 and (s["api_version"], s["threat_intel_visible"]) == (fx.GA_API, False)
    assert (s["policies_blocking_threat_intel"], s["virtual_networks_without_threat_intel_block"]) == (None, None)
    # Blocking itself is still judged from the GA rules.
    assert (s["policies_blocking"], s["virtual_networks_without_blocking_policy"]) == (1, 2)
    assert any(v == fx.GA_API for _, v in arm.calls)
    assert_summary_documented("azure/dns_resolver_policy", s)


def test_an_unread_policy_link_leaves_coverage_unjudged(run):
    code, ev, _ = run(refused={f"{DEV}/virtualNetworkLinks"})
    s = ev["summary"]
    assert code == 1
    assert (s["virtual_networks_linked_to_policy"], s["virtual_networks_without_blocking_policy"]) == (None, None)
    vnets = {v["name"]: v for v in ev["results"]["virtual_networks"]}
    # A network the readable policy covers still shows as covered.
    assert vnets["vnet-hub"]["covered_by_blocking_policy"] is True and vnets["vnet-isolated"]["covered_by_blocking_policy"] is None


def test_unread_diagnostic_settings_leave_log_counts_null(run):
    code, ev, _ = run(refused={DEV})
    assert code == 1
    assert (ev["summary"]["policies_with_query_logs_exported"], ev["summary"]["policies_without_query_logs_exported"]) == (None, None)


def test_a_refused_policy_list_nulls_everything_it_feeds(run, assert_summary_documented):
    code, ev, _ = run(refused={f"{SUB}/providers/Microsoft.Network/dnsResolverPolicies"})
    s = ev["summary"]
    assert code == 1 and (s["api_version"], s["threat_intel_visible"]) == (None, None)
    for k in ("security_rules", "policies_blocking", "virtual_networks_without_blocking_policy",
              "policies_with_query_logs_exported", "in_scope_dns_resolver_policies"):
        assert s[k] is None, k
    assert s["in_scope_virtual_networks"] == 4
    assert_summary_documented("azure/dns_resolver_policy", s)


def test_an_excluded_network_leaves_the_counts(run, monkeypatch):
    monkeypatch.setenv("AZURE_RESOURCE_EXCLUSIONS", "rg:rg-isolated")
    code, ev, _ = run()
    s = ev["summary"]
    assert code == 0 and (s["excluded_virtual_networks"], s["in_scope_virtual_networks"]) == (1, 3)
    assert s["virtual_networks_without_blocking_policy"] == 1
    assert [e["name"] for e in ev["results"]["excluded"]] == ["vnet-isolated"]


def test_inclusions_keep_only_what_they_match(run, monkeypatch, assert_summary_documented):
    # The policies live in rg-net; of the networks only rg-hub and rg-app are included.
    monkeypatch.setenv("AZURE_RESOURCE_INCLUSIONS", "rg:rg-net, rg:rg-hub, rg:rg-app, rg:rg-nowhere")
    code, ev, _ = run()
    s = ev["summary"]
    assert code == 0
    assert (s["in_scope_dns_resolver_policies"], s["not_included_dns_resolver_policies"]) == (2, 0)
    assert (s["in_scope_virtual_networks"], s["not_included_virtual_networks"]) == (2, 2)
    assert s["resource_inclusion_patterns_unmatched"] == ["rg:rg-nowhere"]
    assert sorted((e["name"], e["reason"]) for e in ev["results"]["excluded"]) == [
        ("vnet-dev", "not_included"), ("vnet-isolated", "not_included")]
    # Coverage is still judged against every policy, so both included networks keep theirs.
    assert s["virtual_networks_without_blocking_policy"] == 0
    assert_summary_documented("azure/dns_resolver_policy", s)


# --- Review fixes: unread policies, provisioned links, Allow overriding Block ---

def test_an_unread_policy_list_leaves_each_network_unknown_not_uncovered(run):
    code, ev, _ = run(refused={f"{SUB}/providers/Microsoft.Network/dnsResolverPolicies"})
    assert code == 1
    for v in ev["results"]["virtual_networks"]:
        assert (v["covered_by_blocking_policy"], v["covered_by_threat_intel_block"], v["policy_ids"]) == (None, None, None)


def test_only_provisioned_links_count(run, assert_summary_documented):
    links = [link(CORE, VNETS["hub"]), link(CORE, VNETS["app"], state="Failed")]
    code, ev, _ = run(overrides={f"{CORE}/virtualNetworkLinks": links})
    s = ev["summary"]
    vnets = {v["name"]: v for v in ev["results"]["virtual_networks"]}
    assert code == 0 and vnets["vnet-app"]["covered_by_blocking_policy"] is False and vnets["vnet-app"]["policy_ids"] == []
    assert (s["links_not_provisioned"], s["virtual_networks_linked_to_policy"], s["virtual_networks_without_blocking_policy"]) == (1, 2, 3)
    core = next(p for p in ev["results"]["dns_resolver_policies"] if p["name"] == "policy-core")
    assert core["links_not_provisioned"] == [{"virtual_network_id": VNETS["app"], "provisioning_state": "Failed"}]
    assert_summary_documented("azure/dns_resolver_policy", s)


def _core_rules(allow_priority, allow_lists=(LIST_ALLOW,), allow_domains=None):
    lists = dict((d["id"], d) for d in json.loads(json.dumps(PREVIEW[f"{SUB}/providers/Microsoft.Network/dnsResolverDomainLists"])))
    if allow_domains is not None:
        lists[LIST_ALLOW]["properties"]["domains"] = allow_domains
    return {f"{CORE}/dnsSecurityRules": [rule("block-threat-intel", 100, "Block", [LIST_BLOCK], ["AzureDnsThreatIntel"]),
                                         rule("allow-internal", allow_priority, "Allow", list(allow_lists), [])],
            f"{SUB}/providers/Microsoft.Network/dnsResolverDomainLists": list(lists.values())}


def test_a_higher_priority_allow_that_reaches_the_block_makes_it_only_possible(run, assert_summary_documented):
    # The Allow rule now runs first (priority 50) on every domain: it overrides the Block rule.
    code, ev, _ = run(overrides=_core_rules(50, allow_domains=["."]))
    s = ev["summary"]
    core = next(p for p in ev["results"]["dns_resolver_policies"] if p["name"] == "policy-core")
    block = next(r for r in core["security_rules"] if r["action"] == "Block")
    assert code == 0 and (block["takes_effect"], block["possibly_overridden_by"]) == (None, ["allow-internal"])
    assert (core["blocks"], core["blocks_threat_intel"]) == (None, None)
    assert (s["policies_blocking"], s["policies_block_possibly_overridden"], s["virtual_networks_without_blocking_policy"]) == (
        None, 1, None)
    vnets = {v["name"]: v for v in ev["results"]["virtual_networks"]}
    assert vnets["vnet-hub"]["covered_by_blocking_policy"] is None and vnets["vnet-isolated"]["covered_by_blocking_policy"] is False
    assert_summary_documented("azure/dns_resolver_policy", s)


def test_a_higher_priority_allow_whose_domains_are_unseen_also_makes_it_only_possible(run):
    # internal-domains is a large list returned without its domains: what it allows can't be compared.
    code, ev, _ = run(overrides=_core_rules(50))
    core = next(p for p in ev["results"]["dns_resolver_policies"] if p["name"] == "policy-core")
    assert code == 0 and core["blocks"] is None


def _core(ev):
    return next(p for p in ev["results"]["dns_resolver_policies"] if p["name"] == "policy-core")


def _custom_rules(rules, **domains):
    """policy-core's rules replaced by `rules`, with the named domain lists (blocked, internal) holding `domains`."""
    lists = json.loads(json.dumps(PREVIEW[f"{SUB}/providers/Microsoft.Network/dnsResolverDomainLists"]))
    by_name = {"blocked": lists[0], "internal": lists[1]}
    for name, values in domains.items():
        by_name[name]["properties"]["domains"] = values
    return {f"{CORE}/dnsSecurityRules": rules, f"{SUB}/providers/Microsoft.Network/dnsResolverDomainLists": lists}


def test_a_known_allow_above_a_threat_intel_block_leaves_it_in_effect(run, assert_summary_documented):
    # allow-internal exempts corp.internal. only: named domains can't cover a managed list whose domains are unseen,
    # so the threat-intelligence Block still takes effect, with the Allow named as possibly exempting some of it.
    code, ev, _ = run(overrides=_custom_rules([rule("allow-internal", 100, "Allow", [LIST_ALLOW], []),
                                               rule("block-ti", 200, "Block", [], ["AzureDnsThreatIntel"])],
                                              internal=["corp.internal."]))
    core = _core(ev)
    block = next(r for r in core["security_rules"] if r["name"] == "block-ti")
    assert code == 0 and (block["takes_effect"], block["possibly_overridden_by"]) == (True, ["allow-internal"])
    assert (core["blocks"], core["blocks_threat_intel"]) == (True, True)
    s = ev["summary"]
    assert (s["policies_blocking"], s["policies_blocking_threat_intel"], s["policies_block_possibly_overridden"]) == (1, 1, 0)
    vnets = {v["name"]: v for v in ev["results"]["virtual_networks"]}
    assert vnets["vnet-hub"]["covered_by_threat_intel_block"] is True
    assert_summary_documented("azure/dns_resolver_policy", s)


def test_an_allow_whose_domains_are_unseen_above_a_threat_intel_block_is_never_sure(run):
    code, ev, _ = run(overrides=_custom_rules([rule("allow-internal", 100, "Allow", [LIST_ALLOW], []),
                                               rule("block-ti", 200, "Block", [], ["AzureDnsThreatIntel"])]))
    core = _core(ev)
    assert code == 0 and (core["blocks"], core["blocks_threat_intel"]) == (None, None)


def test_an_earlier_alert_on_the_same_domains_overrides_like_an_allow(run):
    # Alert lets the query through and logs it, so alert-bad answers bad.example. before block-bad can refuse it.
    code, ev, _ = run(overrides=_custom_rules([rule("alert-bad", 100, "Alert", [LIST_BLOCK], []),
                                               rule("block-bad", 200, "Block", [LIST_BLOCK], [])],
                                              blocked=["bad.example."]))
    core = _core(ev)
    block = next(r for r in core["security_rules"] if r["name"] == "block-bad")
    assert code == 0 and (block["takes_effect"], block["possibly_overridden_by"]) == (None, ["alert-bad"])
    assert core["blocks"] is None and ev["summary"]["policies_blocking"] is None


def test_an_earlier_allow_on_part_of_the_domains_is_named_but_the_block_takes_effect(run):
    code, ev, _ = run(overrides=_custom_rules([rule("allow-sub", 100, "Allow", [LIST_ALLOW], []),
                                               rule("block-bad", 200, "Block", [LIST_BLOCK], [])],
                                              internal=["sub.bad.example."], blocked=["bad.example."]))
    core = _core(ev)
    block = next(r for r in core["security_rules"] if r["name"] == "block-bad")
    assert code == 0 and (block["takes_effect"], block["possibly_overridden_by"]) == (True, ["allow-sub"])
    assert core["blocks"] is True and ev["summary"]["policies_blocking"] == 1


def test_earlier_allows_that_together_cover_every_blocked_domain_override(run):
    lists = _custom_rules([], internal=["bad.example."], blocked=["bad.example.", "worse.example."])
    other = f"{NET}/dnsResolverDomainLists/other"
    lists[f"{SUB}/providers/Microsoft.Network/dnsResolverDomainLists"].append(
        {"id": other, "name": "other", "location": "eastus2", "properties": {"domains": ["worse.example."]}})
    lists[f"{CORE}/dnsSecurityRules"] = [rule("allow-bad", 100, "Allow", [LIST_ALLOW], []),
                                         rule("alert-worse", 150, "Alert", [other], []),
                                         rule("block-both", 200, "Block", [LIST_BLOCK], [])]
    code, ev, _ = run(overrides=lists)
    block = next(r for r in _core(ev)["security_rules"] if r["name"] == "block-both")
    assert code == 0 and (block["takes_effect"], block["possibly_overridden_by"]) == (None, ["alert-worse", "allow-bad"])


def test_a_disabled_or_later_alert_never_overrides(run):
    code, ev, _ = run(overrides=_custom_rules([rule("alert-off", 100, "Alert", [LIST_BLOCK], [], state="Disabled"),
                                               rule("block-bad", 200, "Block", [LIST_BLOCK], []),
                                               rule("alert-later", 300, "Alert", [LIST_BLOCK], [])]))
    block = next(r for r in _core(ev)["security_rules"] if r["name"] == "block-bad")
    assert code == 0 and (block["takes_effect"], block["possibly_overridden_by"]) == (True, [])


def test_an_earlier_allow_on_unrelated_domains_leaves_a_custom_block_in_effect(run):
    rules = {f"{CORE}/dnsSecurityRules": [rule("block-custom", 100, "Block", [LIST_BLOCK], []),
                                          rule("allow-internal", 50, "Allow", [LIST_ALLOW], [])]}
    lists = json.loads(json.dumps(PREVIEW[f"{SUB}/providers/Microsoft.Network/dnsResolverDomainLists"]))
    lists[1]["properties"]["domains"] = ["corp.example.", "internal.example."]
    rules[f"{SUB}/providers/Microsoft.Network/dnsResolverDomainLists"] = lists
    code, ev, _ = run(overrides=rules)
    core = next(p for p in ev["results"]["dns_resolver_policies"] if p["name"] == "policy-core")
    block = next(r for r in core["security_rules"] if r["action"] == "Block")
    assert code == 0 and (block["takes_effect"], core["blocks"]) == (True, True)
    assert "corp.example." not in json.dumps(ev)
    # An Allow on a parent of a blocked domain reaches it.
    lists[1]["properties"]["domains"] = ["example."]
    code, ev, _ = run(overrides=rules)
    assert next(p for p in ev["results"]["dns_resolver_policies"] if p["name"] == "policy-core")["blocks"] is None


def test_a_later_allow_never_overrides(run):
    code, ev, _ = run()
    core = next(p for p in ev["results"]["dns_resolver_policies"] if p["name"] == "policy-core")
    block = next(r for r in core["security_rules"] if r["action"] == "Block")
    assert code == 0 and (block["takes_effect"], block["possibly_overridden_by"], core["blocks"]) == (True, [], True)
