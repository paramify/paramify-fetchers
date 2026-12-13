"""azure_waf_ddos_activity: WAF resources and activity, WAF and DDoS alerts, DDoS unknowns, workspace reads. Synthetic, no network."""

from __future__ import annotations

import importlib.util
import logging
from datetime import datetime, timezone
import re
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
AZURE = REPO_ROOT / "fetchers" / "azure"
sys.path.insert(0, str(REPO_ROOT / "fetchers" / "_lib"))
sys.path.insert(0, str(AZURE / "_shared"))

_spec = importlib.util.spec_from_file_location("azure_waf_ddos_activity_under_test", AZURE / "waf_ddos_activity" / "fetcher.py")
wda = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(wda)
azure_rest = sys.modules["azure_rest"]
Collector = sys.modules["azure_common"].Collector

SUB_ID = "00000000-0000-0000-0000-000000000001"
SUB = f"/subscriptions/{SUB_ID}"
RG = f"{SUB}/resourceGroups/rg1"
LAW = f"{RG}/providers/Microsoft.OperationalInsights/workspaces/law"
LAW2 = f"{RG}/providers/Microsoft.OperationalInsights/workspaces/law2"
PROFILE = f"{RG}/providers/Microsoft.Cdn/profiles/fd1"
FD_POLICY = f"{RG}/providers/Microsoft.Network/frontDoorWebApplicationFirewallPolicies/wafpolicy1"
AGW = f"{RG}/providers/Microsoft.Network/applicationGateways/agw1"
AGW_POLICY = f"{RG}/providers/Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies/agwpolicy"
IP = f"{RG}/providers/Microsoft.Network/publicIPAddresses/ip1"
GROUP = f"{RG}/providers/microsoft.insights/actionGroups/ops"


def collector():
    return Collector(logging.getLogger("test"))


def setting(workspace=LAW, category=None, group=None, enabled=True, dedicated=False):
    props = {"workspaceId": workspace, "logs": [{"category": category, "categoryGroup": group, "enabled": enabled}]}
    if dedicated:
        props["logAnalyticsDestinationType"] = "Dedicated"
    return {"name": "s", "properties": props}


# --- pure transforms ---

def test_exported_categories_by_name_and_all_logs():
    settings = [setting(category="DDoSProtectionNotifications"), setting(workspace=LAW2, group="allLogs"),
                setting(category="DDoSMitigationReports", enabled=False), setting(workspace=None, group="allLogs")]
    out = wda.exported_categories(settings, wda.DDOS_CATEGORIES)
    assert out == {"DDoSProtectionNotifications": [LAW, LAW2], "DDoSMitigationFlowLogs": [LAW2], "DDoSMitigationReports": [LAW2]}
    assert wda.exported_categories(None, ["x"]) == {"x": []}


def test_dedicated_destination():
    settings = [setting(group="allLogs", dedicated=True), setting(workspace=LAW2, group="allLogs")]
    assert wda.dedicated(settings, LAW.upper()) is True
    assert wda.dedicated(settings, LAW2) is False


@pytest.mark.parametrize("value, expected", [
    ("wafpolicy1", "wafpolicy1"),
    (AGW_POLICY, "agwpolicy"),
    ("<script>alert(1)</script>", None),
    ("a b", None),
    ("", None),
])
def test_policy_name(value, expected):
    assert wda.policy_name(value) == expected


@pytest.mark.parametrize("props, expected", [
    ({"sku": {"tier": "Standard_v2", "name": "Standard_v2"}}, None),
    ({"sku": {"tier": "WAF_v2", "name": "WAF_v2"}}, None),
    ({"sku": {"tier": "WAF_v2", "name": "WAF_v2"}, "firewallPolicy": {"id": AGW_POLICY}}, ([AGW_POLICY], None)),
    ({"sku": {"tier": "WAF", "name": "WAF_Medium"}, "webApplicationFirewallConfiguration": {"enabled": True, "firewallMode": "Detection"}},
     ([], "Detection")),
])
def test_gateway_waf_resource(props, expected):
    record = wda.gateway_waf_resource({"id": AGW, "name": "agw1", "properties": props})
    assert (record if record is None else (record["waf_policy_ids"], record["legacy_waf_mode"])) == expected


LISTENER_POLICY = f"{AGW_POLICY}-site"
PATH_POLICY = f"{AGW_POLICY}-path"


def test_a_gateway_with_only_listener_and_path_policies_is_a_waf():
    props = {"sku": {"tier": "WAF_v2", "name": "WAF_v2"},
             "httpListeners": [{"properties": {"firewallPolicy": {"id": LISTENER_POLICY}}}, {"properties": {}}],
             "urlPathMaps": [{"properties": {"pathRules": [{"properties": {"firewallPolicy": {"id": PATH_POLICY}}},
                                                           {"properties": {"firewallPolicy": {"id": LISTENER_POLICY.upper()}}}]}}]}
    gateway = wda.gateway_waf_resource({"id": AGW, "name": "agw1", "properties": props})
    assert gateway is not None and gateway["waf_policy_ids"] == [PATH_POLICY, LISTENER_POLICY]
    assert gateway["waf_policy_scopes"] == {PATH_POLICY.lower(): ["path_rule"], LISTENER_POLICY.lower(): ["listener", "path_rule"]}
    policies = {LISTENER_POLICY.lower(): {"id": LISTENER_POLICY, "name": "agwpolicy-site", "mode": "Detection", "enabled": True},
                PATH_POLICY.lower(): {"id": PATH_POLICY, "name": "agwpolicy-path", "mode": "Prevention", "enabled": True}}
    rec = wda.waf_activity(gateway, [], {}, policies, [], sample=5)
    assert rec["detection_mode"] is True
    assert [(p["name"], p["attached_to"]) for p in rec["waf_policies"]] == [
        ("agwpolicy-path", ["path_rule"]), ("agwpolicy-site", ["listener", "path_rule"])]
    with_gateway = wda.gateway_waf_resource({"id": AGW, "name": "agw1", "properties": {
        **props, "firewallPolicy": {"id": AGW_POLICY}, "webApplicationFirewallConfiguration": {"enabled": True}}})
    assert with_gateway["waf_policy_scopes"][AGW_POLICY.lower()] == ["gateway"] and with_gateway["legacy_waf_mode"] is None


def test_front_door_waf_resource_reads_attached_policies():
    sps = [{"properties": {"parameters": {"wafPolicy": {"id": FD_POLICY}}}}, {"properties": {"parameters": {}}}]
    assert wda.front_door_waf_resource({"id": PROFILE, "name": "fd1"}, sps)["waf_policy_ids"] == [FD_POLICY]
    assert wda.front_door_waf_resource({"id": PROFILE, "name": "fd1"}, None)["waf_policy_ids"] is None


def metric_alert(metric, scopes=(PROFILE,), enabled=True, groups=(GROUP,)):
    return {"id": f"{RG}/providers/Microsoft.Insights/metricAlerts/m-{metric}", "name": f"m-{metric}",
            "properties": {"enabled": enabled, "scopes": list(scopes),
                           "criteria": {"allOf": [{"metricName": metric}]},
                           "actions": [{"actionGroupId": g} for g in groups]}}


def log_alert(query, scopes=(LAW,), kind="LogAlert", enabled=True):
    return {"id": f"{RG}/providers/Microsoft.Insights/scheduledQueryRules/q", "name": "q", "kind": kind,
            "properties": {"enabled": enabled, "scopes": list(scopes), "criteria": {"allOf": [{"query": query}]},
                           "actions": {"actionGroups": [GROUP]}}}


@pytest.mark.parametrize("rule_type, raw, waf, ddos, enabled", [
    ("metric", metric_alert("WebApplicationFirewallRequestCount"), True, False, True),
    ("metric", metric_alert("AzwafSecRule"), True, False, True),
    ("metric", metric_alert("IfUnderDDoSAttack"), False, True, True),
    ("metric", metric_alert("Percentage4XX"), False, False, True),
    ("log_search", log_alert("AzureDiagnostics | where Category == 'FrontDoorWebApplicationFirewallLog'"), True, False, True),
    ("log_search", log_alert("AGWFirewallLogs | where Action == 'Blocked'"), True, False, True),
    ("log_search", log_alert("AzureDiagnostics | where Category == 'DDoSProtectionNotifications'"), False, True, True),
    ("log_search", log_alert("AzureDiagnostics | where Category == 'FrontDoorWebApplicationFirewallLog'", kind="LogToMetric"),
     True, False, False),
])
def test_alert_rule_record(rule_type, raw, waf, ddos, enabled):
    record = wda.alert_rule_record(rule_type, raw)
    assert (record["watches_waf"], record["watches_ddos_attack"], record["enabled"]) == (waf, ddos, enabled)



def test_waf_route_ignores_processing_rule_for_another_alert_on_its_workspace():
    waf = wda.alert_rule_record("log_search", log_alert("AGWFirewallLogs | where Action == 'Blocked'"))
    sentinel = f"{RG}/providers/Microsoft.Insights/scheduledQueryRules/sentinel"
    group = wda.action_group_record({
        "id": GROUP, "properties": {"enabled": True, "emailReceivers": [{"status": "Enabled"}]},
    })
    processing = wda.processing_rule_record({
        "id": f"{RG}/providers/Microsoft.AlertsManagement/actionRules/quiet-resolved",
        "properties": {
            "enabled": True, "scopes": [LAW],
            "conditions": [
                {"field": "AlertRuleId", "operator": "Equals", "values": [sentinel]},
                {"field": "MonitorCondition", "operator": "Equals", "values": ["Resolved"]},
            ],
            "actions": [{"actionType": "RemoveAllActionGroups"}],
        },
    }, datetime.now(timezone.utc))
    result = wda.routed(waf, {GROUP.lower(): group}, [processing])
    assert result["suppressed"] is False
    assert result["reaches_human"] is True


def rule(scopes, rule_type="metric", enabled=True, waf=True, reaches=True, waf_types=("front_door",)):
    return {"name": "r", "rule_type": rule_type, "enabled": enabled, "watches_waf": waf, "watches_ddos_attack": not waf,
            "waf_resource_types": list(waf_types) if waf else [], "_scopes": scopes,
            "routes_to_enabled_receiver": reaches, "reaches_human": reaches}


def test_covering_rules_by_scope_parent_and_workspace():
    rules = [rule([PROFILE.upper()]), rule([RG]), rule([LAW], rule_type="log_search"), rule([LAW]), rule([PROFILE], enabled=False),
             rule([f"{RG}2"])]
    covered = wda.covering_rules(rules, PROFILE, [LAW], "watches_waf")
    assert len(covered) == 3


def test_a_waf_metric_covers_only_its_own_waf_kind():
    rules = [rule([RG], waf_types=["application_gateway"]), rule([RG], waf_types=["front_door"])]
    assert len(wda.covering_rules(rules, PROFILE, [], "watches_waf", wda.FRONT_DOOR)) == 1
    assert len(wda.covering_rules(rules, AGW, [], "watches_waf", wda.APP_GATEWAY)) == 1
    assert wda.alert_rule_record("metric", metric_alert("WebApplicationFirewallRequestCount"))["waf_resource_types"] == [
        wda.FRONT_DOOR]
    assert wda.alert_rule_record("metric", metric_alert("AzwafSecRule"))["waf_resource_types"] == [wda.APP_GATEWAY]
    assert wda.alert_rule_record("log_search", log_alert("AGWFirewallLogs | take 1"))["waf_resource_types"] == [
        wda.APP_GATEWAY]
    assert wda.alert_rule_record("metric", metric_alert("IfUnderDDoSAttack"))["waf_resource_types"] == []


# --- WAF activity ---

def fd_resource(policy_ids=(FD_POLICY,)):
    return wda.front_door_waf_resource({"id": PROFILE, "name": "fd1", "sku": {"name": "Premium_AzureFrontDoor"}},
                                       [{"properties": {"parameters": {"wafPolicy": {"id": p}}}} for p in policy_ids])


def requests_row(rid=PROFILE, policy="wafpolicy1", mode="detection", events=10, requests=6, blocked=0, logged=6,
                 last="2026-01-09T00:00:00Z", would_block=0):
    return {"ResourceId": rid.lower(), "Policy": policy, "Mode": mode, "Events": events, "Requests": requests,
            "RequestsBlocked": blocked, "RequestsWouldBlock": would_block, "RequestsLoggedOnly": logged, "RequestsAllowed": 0,
            "RequestsChallenged": 0,
            "FirstEvent": "2026-01-01T00:00:00Z", "LastEvent": last}


POLICIES = {FD_POLICY.lower(): {"id": FD_POLICY, "name": "wafpolicy1", "mode": "Detection", "enabled": True}}


def test_waf_activity_from_the_fuller_copy():
    rid = PROFILE.lower()
    workspaces = {
        LAW.lower(): {"status": wda.WS_QUERIED, "read_tables": [wda.DIAG_TABLE],
                      "fd:requests": [requests_row()],
                      "fd:rules": [{"ResourceId": rid, "Rule": "Microsoft_DefaultRuleSet-2.1-SQLI-942100", "Events": 8, "Blocked": 0},
                                   {"ResourceId": rid, "Rule": "' or 1=1 --", "Events": 2, "Blocked": 0}]},
        LAW2.lower(): {"status": wda.WS_QUERIED, "read_tables": [wda.DIAG_TABLE], "fd:requests": [requests_row(events=3, requests=2)]},
    }
    alerts = [rule([PROFILE])]
    rec = wda.waf_activity(fd_resource(), [setting(category="FrontDoorWebApplicationFirewallLog"), setting(workspace=LAW2, group="allLogs")],
                           workspaces, POLICIES, alerts, sample=5)
    assert rec["waf_log_workspaces"] == [LAW, LAW2]
    assert (rec["waf_events"], rec["requests_matched"], rec["requests_blocked"], rec["requests_logged_only"]) == (10, 6, 0, 6)
    assert rec["detection_mode"] is True
    assert rec["waf_policies"] == [{"name": "wafpolicy1", "mode": "Detection", "enabled": True,
                                    "attached_to": ["security_policy"]}]
    assert rec["activity_by_policy"][0]["logged_modes"] == ["detection"]
    assert rec["top_rules"] == [{"rule": "Microsoft_DefaultRuleSet-2.1-SQLI-942100", "events": 8, "blocked_events": 0}]
    assert rec["waf_logs_arriving"] is True
    assert rec["waf_alert_rules"] == ["r"] and rec["waf_alert_reaches_person"] is True


@pytest.mark.parametrize("settings, workspaces, arriving, events", [
    ([], {}, None, None),
    (None, {}, None, None),
    ([setting(category="FrontDoorWebApplicationFirewallLog")],
     {LAW.lower(): {"status": wda.WS_QUERIED, "read_tables": [wda.DIAG_TABLE], "fd:requests": []}}, False, 0),
    ([setting(category="FrontDoorWebApplicationFirewallLog")],
     {LAW.lower(): {"status": wda.WS_NOT_AUTHORIZED, "read_tables": []}}, None, None),
    ([setting(category="FrontDoorWebApplicationFirewallLog")],
     {LAW.lower(): {"status": wda.WS_QUERIED, "read_tables": [], "skipped_tables": [wda.DIAG_TABLE]}}, None, None),
])
def test_waf_activity_unknown_unless_read(settings, workspaces, arriving, events):
    rec = wda.waf_activity(fd_resource(), settings, workspaces, POLICIES, [], sample=5)
    assert rec["waf_logs_arriving"] is arriving
    assert rec["waf_events"] == events
    assert rec["waf_alert_rules"] == [] and rec["waf_alert_reaches_person"] is False


def test_rules_from_a_log_that_failed_to_read_are_not_reported():
    workspaces = {LAW.lower(): {"status": wda.WS_ERROR, "read_tables": [], "failed_queries": ["fd:requests"],
                                "fd:rules": [{"ResourceId": PROFILE.lower(), "Rule": "DefaultRuleSet-1.0-SQLI-942100",
                                              "Events": 8, "Blocked": 0}]}}
    rec = wda.waf_activity(fd_resource(), [setting(category="FrontDoorWebApplicationFirewallLog")], workspaces, POLICIES, [],
                           sample=5)
    assert rec["waf_events"] is None and rec["top_rules"] is None


def test_requests_query_keeps_one_type_for_the_request_reference():
    assert "iff(isempty(Ref), tostring(new_guid()), Ref)" in wda.WAF_QUERIES["requests"]


@pytest.mark.parametrize("policy_ids, policies, expected", [
    ([FD_POLICY], {FD_POLICY.lower(): {"id": FD_POLICY, "name": "p", "mode": "Detection", "enabled": True}}, True),
    ([FD_POLICY], {FD_POLICY.lower(): {"id": FD_POLICY, "name": "p", "mode": "Prevention", "enabled": True}}, False),
    ([FD_POLICY], {}, None),
    (None, {}, None),
])
def test_detection_mode_is_unknown_when_a_mode_is_unread(policy_ids, policies, expected):
    resource = {**fd_resource(), "waf_policy_ids": policy_ids}
    rec = wda.waf_activity(resource, [], {}, policies, [], sample=5)
    assert rec["detection_mode"] is expected


def test_alerts_read_null_when_the_rule_lists_failed():
    rec = wda.waf_activity(fd_resource(), [], {}, POLICIES, None, sample=5)
    assert (rec["waf_alert_rules"], rec["waf_alert_reaches_person"]) == (None, None)
    ip = wda.ddos_record(public_ip("Enabled"), [], {}, None, None, {})
    assert (ip["attack_alert_rules"], ip["attack_alert_can_fire"]) == (None, None)
    summary = wda.summarize([rec], [ip], None, [], 30, 0, total_ips=1)
    assert summary["waf_alert_rules"] is None and summary["waf_resources_without_waf_alert"] is None
    assert summary["public_ips_with_attack_alert"] is None and summary["protected_ips_without_attack_alert"] is None


def test_policy_state_unset_reads_unknown():
    assert wda.policy_record({"id": "p", "properties": {"policySettings": {"mode": "Prevention"}}})["enabled"] is None


def test_redirect_counts_as_blocked():
    assert "redirect" in wda.BLOCK_ACTIONS


def test_detection_mode_block_rows_count_as_would_block():
    blocked = f"countif({wda._BLOCK} and Mode != 'detection')"
    would = f"countif(({wda._BLOCK} and Mode == 'detection') or Action == 'detected')"
    assert f"Blocked = {blocked} > 0" in wda.WAF_QUERIES["requests"]
    assert f"WouldBlock = {would} > 0" in wda.WAF_QUERIES["requests"]
    assert f"Blocked = {blocked} by ResourceId, Rule" in wda.WAF_QUERIES["rules"]
    rows = [requests_row(policy="detect", mode="detection", requests=5, blocked=0, would_block=3, logged=2),
            requests_row(policy="prevent", mode="prevention", requests=4, blocked=4, logged=0)]
    workspaces = {LAW.lower(): {"status": wda.WS_QUERIED, "read_tables": [wda.DIAG_TABLE], "fd:requests": rows}}
    rec = wda.waf_activity(fd_resource(), [setting(category="FrontDoorWebApplicationFirewallLog")], workspaces, POLICIES, [],
                           sample=5)
    assert (rec["requests_blocked"], rec["requests_would_block"], rec["requests_logged_only"]) == (4, 3, 2)
    by_policy = {p["policy"]: p for p in rec["activity_by_policy"]}
    assert (by_policy["detect"]["requests_blocked"], by_policy["detect"]["requests_would_block"]) == (0, 3)
    summary = wda.summarize([rec], [], [], [], 30, 0, total_ips=0)
    assert (summary["waf_requests_blocked"], summary["waf_requests_would_block"]) == (4, 3)

def test_a_gateway_detected_row_counts_as_would_block():
    # Detection mode: rule matches log Matched, the anomaly-score rule 949110 logs Detected on the same transaction.
    for base in ("agw", "agw_dedicated"):
        assert "Mode = iff(Action == 'detected', 'detection', '')" in wda.WAF_BASES[base][1]
    assert "detected" not in wda.LOG_ACTIONS and "Action == 'detected'" in wda._WOULD_BLOCK
    requests = wda.WAF_QUERIES["requests"]
    assert "Mode = take_anyif(Mode, isnotempty(Mode))" in requests
    assert "by ResourceId, Policy, Ref " in requests and "by ResourceId, Policy, Mode, Ref" not in requests
    gateway = wda.gateway_waf_resource({"id": AGW, "name": "agw1", "properties": {
        "sku": {"tier": "WAF_v2", "name": "WAF_v2"}, "firewallPolicy": {"id": AGW_POLICY}}})
    rows = [requests_row(rid=AGW, policy=AGW_POLICY, mode="detection", requests=3, would_block=3, logged=0),
            requests_row(rid=AGW, policy=AGW_POLICY, mode="", requests=2, logged=2)]
    workspaces = {LAW.lower(): {"status": wda.WS_QUERIED, "read_tables": [wda.DIAG_TABLE], "agw:requests": rows}}
    policies = {AGW_POLICY.lower(): {"id": AGW_POLICY, "name": "agwpolicy", "mode": "Detection", "enabled": True}}
    rec = wda.waf_activity(gateway, [setting(category="ApplicationGatewayFirewallLog")], workspaces, policies, [], sample=5)
    assert (rec["requests_matched"], rec["requests_would_block"], rec["requests_logged_only"]) == (5, 3, 2)
    assert rec["detection_mode"] is True
    assert rec["activity_by_policy"][0]["logged_modes"] == ["detection"]


def test_gateway_with_dedicated_tables_reads_agw_firewall_logs():
    gateway = wda.gateway_waf_resource({"id": AGW, "name": "agw1", "properties": {
        "sku": {"tier": "WAF_v2", "name": "WAF_v2"}, "firewallPolicy": {"id": AGW_POLICY}}})
    workspaces = {LAW.lower(): {"status": wda.WS_QUERIED, "read_tables": [wda.AGW_DEDICATED_TABLE],
                                "agw_dedicated:requests": [requests_row(rid=AGW, policy=AGW_POLICY, mode="", blocked=4, logged=2)],
                                "agw:requests": [requests_row(rid=AGW, events=99)]}}
    rec = wda.waf_activity(gateway, [setting(group="allLogs", dedicated=True)], workspaces, {}, [], sample=5)
    assert (rec["waf_events"], rec["requests_blocked"]) == (10, 4)
    assert rec["activity_by_policy"][0]["policy"] == "agwpolicy"
    assert rec["waf_policies"] == [{"name": "agwpolicy", "mode": None, "enabled": None, "attached_to": ["gateway"]}]


# --- DDoS ---

def public_ip(mode=None, attached=True):
    props = {"ipAddress": "203.0.113.10"}
    if mode:
        props["ddosSettings"] = {"protectionMode": mode}
    if attached:
        props["ipConfiguration"] = {"id": f"{RG}/providers/Microsoft.Network/applicationGateways/agw1/frontendIPConfigurations/f"}
    return {"id": IP, "name": "ip1", "properties": props}


@pytest.mark.parametrize("mode, expected", [
    ("Enabled", wda.IP_PROTECTION),
    ("Disabled", wda.DISABLED),
    ("VirtualNetworkInherited", wda.INHERITED),
    (None, wda.INHERITED),
])
def test_protection(mode, expected):
    assert wda.protection(public_ip(mode)) == expected


def test_internet_facing():
    assert wda.internet_facing(public_ip()) is True
    assert wda.internet_facing(public_ip(attached=False)) is False
    assert wda.internet_facing({"properties": {"natGateway": {"id": "x"}}}) is True


def test_attack_hours():
    metrics = [{"timeseries": [{"data": [{"maximum": 0}, {"maximum": 1}, {}, {"maximum": 1.0}]}]}]
    assert wda.attack_hours(metrics) == 2
    assert wda.attack_hours([]) == 0
    assert wda.attack_hours(None) is None


DDOS_SETTINGS = [setting(group="allLogs")]


def ddos_ws(rows=()):
    return {LAW.lower(): {"status": wda.WS_QUERIED, "read_tables": [wda.DIAG_TABLE], "ddos": list(rows)}}


def test_unprotected_ip_reads_unknown_not_zero():
    alerts = [rule([IP], waf=False)]
    rec = wda.ddos_record(public_ip("Disabled"), DDOS_SETTINGS, ddos_ws(), alerts, [], {LAW.lower(): True})
    assert rec["ddos_protection_known_on"] is None
    assert rec["ddos_logs_exported"] is True
    assert rec["attack_alert_rules"] == ["r"] and rec["attack_alert_reaches_person"] is True
    assert rec["attack_alert_can_fire"] is None
    assert rec["attack_hours"] is None
    assert rec["mitigations_started"] is None and rec["mitigation_reports"] is None


def test_records_found_count_even_without_known_protection():
    rows = [{"ResourceId": IP.lower(), "Notifications": 2, "MitigationsStarted": 1, "Reports": 3, "FlowLogRecords": 40,
             "LastEvent": "2026-01-05T00:00:00Z"}]
    metric = [{"timeseries": [{"data": [{"maximum": 1}]}]}]
    rec = wda.ddos_record(public_ip(), DDOS_SETTINGS, ddos_ws(rows), [], metric, {LAW.lower(): True})
    assert (rec["mitigations_started"], rec["mitigation_reports"], rec["attack_hours"]) == (1, 3, 1)
    assert rec["last_ddos_event"] == "2026-01-05T00:00:00Z"


def test_protected_ip_reads_zero_once_its_logs_are_read():
    rec = wda.ddos_record(public_ip("Enabled"), DDOS_SETTINGS, ddos_ws(), [], [], {LAW.lower(): True})
    assert rec["ddos_protection_known_on"] is True
    assert (rec["attack_hours"], rec["mitigations_started"]) == (0, 0)
    assert rec["attack_alert_can_fire"] is False
    unread = wda.ddos_record(public_ip("Enabled"), DDOS_SETTINGS, ddos_ws(), [], None, {LAW.lower(): False})
    assert (unread["attack_hours"], unread["mitigations_started"]) == (None, None)
    no_export = wda.ddos_record(public_ip("Enabled"), [], {}, [], [], {})
    assert no_export["ddos_logs_exported"] is False and no_export["mitigations_started"] is None


def test_summary_ddos_figures_are_null_without_protected_ips(assert_summary_documented):
    ip = wda.ddos_record(public_ip("Disabled"), DDOS_SETTINGS, ddos_ws(), [], [], {LAW.lower(): True})
    summary = wda.summarize([], [ip], [], [], 30, 0, total_ips=3)
    assert_summary_documented("azure/waf_ddos_activity", summary)
    assert (summary["public_ips"], summary["internet_facing_public_ips"]) == (3, 1)
    assert summary["public_ips_with_ip_protection"] == 0
    assert summary["protected_ips_without_attack_alert"] is None
    assert summary["protected_ips_with_attack_alert_reaching_receiver"] is None
    assert summary["public_ips_attacked"] is None
    assert summary["ddos_mitigations_started"] is None
    assert summary["public_ips_exporting_ddos_logs"] == 1


def test_public_ips_attacked_is_null_when_a_protected_ip_metric_is_unread():
    read = wda.ddos_record(public_ip("Enabled"), DDOS_SETTINGS, ddos_ws(), [], [], {LAW.lower(): True})
    unread = wda.ddos_record({**public_ip("Enabled"), "id": f"{IP}2"}, DDOS_SETTINGS, ddos_ws(), [], None, {LAW.lower(): True})
    assert wda.summarize([], [read], [], [], 30, 0, total_ips=1)["public_ips_attacked"] == 0
    assert wda.summarize([], [read, unread], [], [], 30, 0, total_ips=2)["public_ips_attacked"] is None


def test_figures_need_every_exporting_workspace():
    rows = [requests_row(events=10, requests=6)]
    workspaces = {LAW.lower(): {"status": wda.WS_QUERIED, "read_tables": [wda.DIAG_TABLE], "fd:requests": rows},
                  LAW2.lower(): {"status": wda.WS_NOT_AUTHORIZED, "read_tables": []}}
    settings = [setting(category="FrontDoorWebApplicationFirewallLog"), setting(workspace=LAW2, group="allLogs")]
    rec = wda.waf_activity(fd_resource(), settings, workspaces, POLICIES, [], sample=5)
    assert rec["waf_logs_arriving"] is True
    assert rec["waf_events"] is None and rec["requests_matched"] is None and rec["top_rules"] is None
    ddos = [{"ResourceId": IP.lower(), "Notifications": 2, "MitigationsStarted": 1, "Reports": 3, "FlowLogRecords": 4}]
    ip = wda.ddos_record(public_ip("Enabled"), [setting(group="allLogs"), setting(workspace=LAW2, group="allLogs")],
                         {**ddos_ws(ddos), LAW2.lower(): {"status": wda.WS_NOT_AUTHORIZED, "read_tables": []}}, [], [],
                         {LAW.lower(): True, LAW2.lower(): False})
    assert (ip["mitigations_started"], ip["mitigation_reports"]) == (None, None)


# --- Network Protection through the IP's virtual network ---

VNET = f"{RG}/providers/Microsoft.Network/virtualNetworks/vnet1"
PLAN = f"{RG}/providers/Microsoft.Network/ddosProtectionPlans/plan1"
NIC = f"{RG}/providers/Microsoft.Network/networkInterfaces/nic1"
LB = f"{RG}/providers/Microsoft.Network/loadBalancers/lb1"
AGW_FRONTEND = f"{AGW}/frontendIPConfigurations/f"


def vnet(plan=True, configs=(f"{AGW}/gatewayIPConfigurations/g",), nic_configs=()):
    subnet = {"id": f"{VNET}/subnets/s1", "properties": {
        "applicationGatewayIPConfigurations": [{"id": c} for c in configs],
        "ipConfigurations": [{"id": c} for c in nic_configs]}}
    props = {"subnets": [subnet], "enableDdosProtection": plan}
    if plan:
        props["ddosProtectionPlan"] = {"id": PLAN}
    return {"id": VNET, "name": "vnet1", "properties": props}


def ip_on(config_id=AGW_FRONTEND, mode=None, nat=False):
    props = {"ipAddress": "203.0.113.10"}
    if mode:
        props["ddosSettings"] = {"protectionMode": mode}
    if nat:
        props["natGateway"] = {"id": f"{RG}/providers/Microsoft.Network/natGateways/nat1"}
    else:
        props["ipConfiguration"] = {"id": config_id}
    return {"id": IP, "name": "ip1", "properties": props}


def index(vnets=(), nics=(), lbs=()):
    flat = [wda.rest_virtual_network(v) for v in vnets]
    resource_vnets = wda.vnet_by_resource(flat, [wda.rest_network_interface(n) for n in nics],
                                          [wda.rest_load_balancer(lb) for lb in lbs])
    return resource_vnets, {v["id"].lower(): v for v in flat}


LB_RAW = {"id": LB, "properties": {"backendAddressPools": [{"properties": {
    "backendIPConfigurations": [{"id": f"{NIC}/ipConfigurations/ipc1"}]}}]}}
NIC_RAW = {"id": NIC, "properties": {"ipConfigurations": [{"properties": {"subnet": {"id": f"{VNET}/subnets/s1"}}}]}}


@pytest.mark.parametrize("ip, networks, effective, vnet_id, plan_id", [
    (ip_on(), index([vnet()]), "network_protection", VNET, PLAN),
    (ip_on(mode="VirtualNetworkInherited"), index([vnet(plan=False)]), "none", VNET, None),
    (ip_on(), index(), "unknown", None, None),
    (ip_on(mode="Enabled"), index([vnet()]), "ip_protection", None, None),
    (ip_on(mode="Disabled"), index([vnet()]), "disabled", None, None),
    (ip_on(nat=True), index([vnet()]), "not_supported", None, None),
    (ip_on(nat=True, mode="Enabled"), index([vnet()]), "not_supported", None, None),
    (ip_on(f"{NIC}/ipConfigurations/ipc1"), index([vnet(configs=())], [NIC_RAW]), "network_protection", VNET, PLAN),
    (ip_on(f"{LB}/frontendIPConfigurations/fe"), index([vnet(configs=(), nic_configs=(f"{NIC}/ipConfigurations/ipc1",))],
                                                        lbs=[LB_RAW]), "network_protection", VNET, PLAN),
    (ip_on(f"{LB}/frontendIPConfigurations/fe"), index([vnet()], lbs=[{"id": LB, "properties": {}}]), "unknown", None, None),
])
def test_ip_coverage(ip, networks, effective, vnet_id, plan_id):
    cover = wda.ip_coverage(ip, *networks)
    assert cover == {"effective_protection": effective, "virtual_network_id": vnet_id,
                     "virtual_network_ddos_protection_plan_id": plan_id}


def network_protected(ip=None, alerts=(), metric=(), read=True):
    ip = ip or ip_on()
    return wda.ddos_record(ip, DDOS_SETTINGS, ddos_ws(), list(alerts), list(metric) if metric is not None else None,
                           {LAW.lower(): read}, wda.ip_coverage(ip, *index([vnet()])))


def test_a_network_protected_ip_is_known_protected():
    rec = network_protected(alerts=[rule([VNET.rsplit("/providers/", 1)[0]], waf=False)])
    assert rec["effective_protection"] == "network_protection" and rec["ddos_protection_known_on"] is True
    assert rec["protection"] == wda.INHERITED and rec["virtual_network_id"] == VNET
    assert rec["attack_alert_can_fire"] is True
    assert (rec["attack_hours"], rec["mitigations_started"], rec["mitigation_reports"]) == (0, 0, 0)


def test_summary_counts_network_protected_ips_in_the_protected_figures():
    alerted = network_protected(alerts=[rule([RG], waf=False)])
    unalerted = network_protected({**ip_on(), "id": f"{IP}2"})
    summary = wda.summarize([], [alerted, unalerted], [rule([RG], waf=False)], [], 30, 0, total_ips=2)
    assert summary["public_ips_with_ip_protection"] == 0
    assert (summary["public_ips_with_network_protection"], summary["protected_public_ips"]) == (2, 2)
    assert summary["public_ips_protection_unknown"] == 0 and summary["public_ips_protection_inherited"] == 2
    assert summary["protected_ips_with_attack_alert_reaching_receiver"] == 1
    assert summary["protected_ips_without_attack_alert"] == 1
    assert (summary["public_ips_attacked"], summary["ddos_mitigations_started"]) == (0, 0)


def test_summary_adds_ip_and_network_protection():
    ip_level = wda.ddos_record({**public_ip("Enabled"), "id": f"{IP}2"}, DDOS_SETTINGS, ddos_ws(), [], [], {LAW.lower(): True})
    summary = wda.summarize([], [network_protected(), ip_level], [], [], 30, 0, total_ips=2)
    assert (summary["public_ips_with_ip_protection"], summary["public_ips_with_network_protection"],
            summary["protected_public_ips"]) == (1, 1, 2)


def test_unknown_protection_nulls_the_without_alert_figure():
    unknown_id = f"{IP}2"
    mitigated = [{"ResourceId": unknown_id.lower(), "Notifications": 2, "MitigationsStarted": 2, "Reports": 2, "FlowLogRecords": 0}]
    unknown = wda.ddos_record({**ip_on(), "id": unknown_id}, DDOS_SETTINGS, ddos_ws(mitigated), [], [], {LAW.lower(): True})
    assert unknown["effective_protection"] == "unknown" and unknown["ddos_protection_known_on"] is None
    assert unknown["mitigations_started"] == 2
    summary = wda.summarize([], [network_protected(), unknown], [], [], 30, 0, total_ips=2)
    assert summary["public_ips_protection_unknown"] == 1 and summary["protected_public_ips"] == 1
    assert summary["protected_ips_without_attack_alert"] is None
    # Leaving the unknown IP out would read 0 mitigations though one started.
    assert summary["ddos_mitigations_started"] is None
    assert summary["protected_ips_with_attack_alert_reaching_receiver"] == 0
    only_unknown = wda.summarize([], [unknown], [], [], 30, 0, total_ips=1)
    assert only_unknown["protected_ips_with_attack_alert_reaching_receiver"] is None
    assert only_unknown["protected_ips_without_attack_alert"] is None and only_unknown["protected_public_ips"] == 0


@pytest.mark.parametrize("unknown_metric", [None, [{"timeseries": [{"data": [{"maximum": 0}]}]}]])
def test_public_ips_attacked_is_null_while_any_protection_is_unknown(unknown_metric):
    unknown = wda.ddos_record({**ip_on(), "id": f"{IP}2"}, DDOS_SETTINGS, ddos_ws(), [], unknown_metric, {LAW.lower(): True})
    assert unknown["effective_protection"] == "unknown"
    assert wda.summarize([], [network_protected()], [], [], 30, 0, total_ips=1)["public_ips_attacked"] == 0
    assert wda.summarize([], [network_protected(), unknown], [], [], 30, 0, total_ips=2)["public_ips_attacked"] is None


def test_a_network_protected_ip_with_an_unread_metric_reads_attacks_unknown():
    unread = network_protected(metric=None)
    assert unread["attack_hours"] is None
    assert wda.summarize([], [unread], [], [], 30, 0, total_ips=1)["public_ips_attacked"] is None


# --- workspace reads and collection ---

class FakeClient:
    def __init__(self, tables=None, lists=None, arm=None, fail=None):
        self.tables = tables or {}
        self.lists = lists or {}
        self.arm = arm or {}
        self.fail = fail or {}
        self.queries, self.searches, self.list_params = [], [], {}

    def get(self, path, api_version):
        value = self.arm.get(path)
        if isinstance(value, Exception):
            raise value
        if value is not None:
            return value
        if "/tables/" in path:
            name = path.rsplit("/", 1)[-1]
            if name not in self.tables:
                raise azure_rest.ArmError(404, "ResourceNotFound", "no table")
            return {"properties": {"plan": self.tables[name], "retentionInDays": 30}}
        if "/workspaces/" in path:
            return {"properties": {"customerId": "cid-" + path.rsplit("/", 1)[-1]}}
        raise azure_rest.ArmError(404, "NotFound", path)

    def list(self, path, api_version, params=None):
        self.list_params[path] = params
        value = self.lists.get(path, [])
        if isinstance(value, Exception):
            raise value
        return value

    def query(self, customer_id, kql, timespan):
        self.queries.append((customer_id, kql, timespan))
        for marker, exc in self.fail.items():
            if marker in kql:
                raise exc
        return []

    def search(self, customer_id, kql, timespan):
        self.searches.append((customer_id, kql, timespan))
        return []


def test_basic_plan_tables_are_skipped_unless_opted_in():
    jobs = [(wda.AGW_DEDICATED_TABLE, "agw_dedicated:requests", "AGWFirewallLogs | count"), (wda.DIAG_TABLE, "ddos", "x")]
    client = FakeClient(tables={wda.AGW_DEDICATED_TABLE: "Basic", wda.DIAG_TABLE: "Analytics"})
    out = wda.read_workspace(client, LAW, jobs, False, 30, collector())
    assert out["skipped_tables"] == [wda.AGW_DEDICATED_TABLE] and out["read_tables"] == [wda.DIAG_TABLE]
    client = FakeClient(tables={wda.AGW_DEDICATED_TABLE: "Basic", wda.DIAG_TABLE: "Analytics"})
    wda.read_workspace(client, LAW, jobs, True, 30, collector())
    assert [s[2] for s in client.searches] == ["P30D"]


def test_a_refused_workspace_does_not_fail_the_run():
    client = FakeClient(tables={wda.DIAG_TABLE: "Analytics"},
                        fail={"AzureDiagnostics": azure_rest.QueryError("(403) InsufficientAccessError", "no")})
    c = collector()
    out = wda.read_workspace(client, LAW, [(wda.DIAG_TABLE, "ddos", "AzureDiagnostics | count")], False, 30, c)
    assert out["status"] == wda.WS_NOT_AUTHORIZED and c.ok


@pytest.mark.parametrize("exc, failed", [
    (azure_rest.ArmError(400, "BadRequest", "metric not supported"), False),
    (azure_rest.ArmError(403, "AuthorizationFailed", "no"), False),
    (azure_rest.ArmError(500, "InternalServerError", "boom"), True),
])
def test_metric_read_failures(exc, failed):
    c = collector()
    client = FakeClient(lists={f"{IP}/providers/Microsoft.Insights/metrics": exc})
    assert wda._metric(client, IP, "t", c) is None
    assert c.ok is not failed


def _lists():
    base = f"{SUB}/providers"
    return {
        f"{base}/Microsoft.Cdn/profiles": [{"id": PROFILE, "name": "fd1", "sku": {"name": "Premium_AzureFrontDoor"}},
                                          {"id": f"{PROFILE}2", "name": "fd2", "sku": {"name": "Standard_AzureFrontDoor"}}],
        f"{PROFILE}/securityPolicies": [{"properties": {"parameters": {"wafPolicy": {"id": FD_POLICY}}}}],
        f"{PROFILE}2/securityPolicies": [],
        f"{base}/Microsoft.Network/applicationGateways": [
            {"id": AGW, "name": "agw1", "properties": {"sku": {"tier": "Standard_v2", "name": "Standard_v2"}}}],
        f"{base}/Microsoft.Network/FrontDoorWebApplicationFirewallPolicies": [
            {"id": FD_POLICY, "name": "wafpolicy1", "properties": {"policySettings": {"mode": "Prevention", "enabledState": "Enabled"}}}],
        f"{base}/Microsoft.Network/publicIPAddresses": [public_ip("VirtualNetworkInherited"), {"id": f"{IP}-spare", "name": "spare", "properties": {}}],
        f"{PROFILE}/providers/Microsoft.Insights/diagnosticSettings": [setting(group="allLogs")],
        f"{IP}/providers/Microsoft.Insights/diagnosticSettings": [setting(category="DDoSProtectionNotifications")],
        f"{IP}/providers/Microsoft.Insights/metrics": [{"timeseries": [{"data": [{"maximum": 0}]}]}],
        f"{base}/Microsoft.Insights/metricAlerts": [metric_alert("WebApplicationFirewallRequestCount"),
                                                    metric_alert("IfUnderDDoSAttack", scopes=(RG,)),
                                                    metric_alert("Http5xx")],
        f"{base}/Microsoft.Insights/scheduledQueryRules": [],
        f"{base}/Microsoft.Insights/actionGroups": [{"id": GROUP, "name": "ops", "properties": {
            "enabled": True, "emailReceivers": [{"name": "e", "emailAddress": "ops@example.com", "status": "Enabled"}]}}],
        f"{base}/Microsoft.AlertsManagement/actionRules": [],
    }



def test_collect_reads_alerts_unknown_when_a_rule_list_fails():
    lists = _lists()
    lists[f"/subscriptions/{SUB_ID}/providers/Microsoft.Insights/scheduledQueryRules"] = azure_rest.ArmError(500, "InternalError", "x")
    client = FakeClient(tables={wda.DIAG_TABLE: "Analytics"}, lists=lists)
    c = collector()
    results, summary = wda.collect(client, SUB_ID, c)
    assert not c.ok
    assert results["alert_rules"] is None
    assert summary["waf_alert_rules"] is None and summary["ddos_attack_alert_rules"] is None
    assert results["waf_resources"][0]["waf_alert_rules"] is None

def test_collect_wires_waf_ddos_and_alerts(monkeypatch):
    monkeypatch.setenv(wda.LOOKBACK_ENV, "14")
    client = FakeClient(tables={wda.DIAG_TABLE: "Analytics"}, lists=_lists())
    c = collector()
    results, summary = wda.collect(client, SUB_ID, c)
    assert c.ok, c.failures
    assert summary["waf_resources"] == 1 and summary["front_door_profiles_without_waf"] == 1
    assert summary["app_gateway_waf_resources"] == 0
    assert summary["waf_resources_without_waf_events"] == 1 and summary["waf_events"] == 0
    assert summary["waf_alert_rules"] == 1 and summary["waf_resources_with_alert_reaching_person"] == 1
    assert (summary["public_ips"], summary["internet_facing_public_ips"]) == (2, 1)
    assert summary["public_ips_with_attack_alert"] == 1 and summary["ddos_attack_alert_rules"] == 1
    assert summary["public_ips_attacked"] is None and summary["ddos_mitigations_started"] is None
    assert results["waf_resources"][0]["waf_policies"] == [{"name": "wafpolicy1", "mode": "Prevention", "enabled": True,
                                                            "attached_to": ["security_policy"]}]
    assert all("_scopes" not in r for r in results["alert_rules"])
    kql = [q[1] for q in client.queries]
    assert sum("FrontDoorWebApplicationFirewallLog" in k for k in kql) == len(wda.WAF_QUERIES)
    assert sum("DDoSProtectionNotifications" in k for k in kql) == 1
    assert all("ago(14d)" in k and f"/subscriptions/{SUB_ID}/" in k for k in kql)
    for k in kql:
        assert not re.search(r"\{[a-z_]+\}", k), k
    params = client.list_params[f"{IP}/providers/Microsoft.Insights/metrics"]
    assert params["metricnames"] == wda.ATTACK_METRIC and params["aggregation"] == "Maximum"
    assert params["timespan"].endswith("Z") and "+00:00" not in params["timespan"]


def _network_lists(**overrides):
    base = f"{SUB}/providers/Microsoft.Network"
    lists = {**_lists(), f"{base}/virtualNetworks": [vnet()], f"{base}/networkInterfaces": [], f"{base}/loadBalancers": []}
    lists.update({f"{base}/{k}": v for k, v in overrides.items()})
    return lists


def test_collect_places_an_inheriting_ip_in_its_network():
    client = FakeClient(tables={wda.DIAG_TABLE: "Analytics"}, lists=_network_lists())
    c = collector()
    results, summary = wda.collect(client, SUB_ID, c)
    assert c.ok, c.failures
    ip = results["public_ips"][0]
    assert (ip["effective_protection"], ip["virtual_network_id"], ip["virtual_network_ddos_protection_plan_id"]) == (
        "network_protection", VNET, PLAN)
    assert (summary["public_ips_with_network_protection"], summary["protected_public_ips"]) == (1, 1)
    assert summary["protected_ips_with_attack_alert_reaching_receiver"] == 1
    assert summary["protected_ips_without_attack_alert"] == 0
    assert (summary["public_ips_attacked"], summary["ddos_mitigations_started"]) == (0, 0)


def test_collect_reads_protection_unknown_when_the_network_list_fails():
    lists = _network_lists(virtualNetworks=azure_rest.ArmError(500, "InternalServerError", "boom"))
    c = collector()
    results, summary = wda.collect(FakeClient(tables={wda.DIAG_TABLE: "Analytics"}, lists=lists), SUB_ID, c)
    assert not c.ok
    assert results["public_ips"][0]["effective_protection"] == "unknown"
    assert summary["public_ips_protection_unknown"] == 1
    assert summary["protected_public_ips"] is None and summary["public_ips_with_network_protection"] is None
    assert summary["protected_ips_with_attack_alert_reaching_receiver"] is None
    assert summary["protected_ips_without_attack_alert"] is None


@pytest.mark.parametrize("failed", ["networkInterfaces", "loadBalancers"])
def test_a_failed_nic_or_load_balancer_list_nulls_the_protected_counts(failed):
    lists = _network_lists(**{failed: azure_rest.ArmError(500, "InternalServerError", "boom")})
    c = collector()
    results, summary = wda.collect(FakeClient(tables={wda.DIAG_TABLE: "Analytics"}, lists=lists), SUB_ID, c)
    assert not c.ok
    # The IP is still placed through its subnet's back-reference, but the counts can't be complete.
    assert results["public_ips"][0]["effective_protection"] == "network_protection"
    assert summary["protected_public_ips"] is None and summary["public_ips_with_network_protection"] is None
    assert summary["public_ips_with_ip_protection"] == 0


def test_a_structural_unknown_keeps_the_protected_counts():
    lists = _network_lists(loadBalancers=[{"id": LB, "properties": {}}])
    lists[f"{SUB}/providers/Microsoft.Network/publicIPAddresses"] = [
        public_ip("Enabled"), {**ip_on(f"{LB}/frontendIPConfigurations/fe"), "id": f"{IP}-lb"}]
    c = collector()
    _, summary = wda.collect(FakeClient(tables={wda.DIAG_TABLE: "Analytics"}, lists=lists), SUB_ID, c)
    assert c.ok, c.failures
    assert (summary["protected_public_ips"], summary["public_ips_protection_unknown"]) == (1, 1)
    assert summary["public_ips_with_network_protection"] == 0


def test_collect_skips_the_network_lists_when_no_ip_inherits():
    lists = _network_lists()
    lists[f"{SUB}/providers/Microsoft.Network/publicIPAddresses"] = [public_ip("Enabled")]
    client = FakeClient(tables={wda.DIAG_TABLE: "Analytics"}, lists=lists)
    _, summary = wda.collect(client, SUB_ID, collector())
    assert not any(p.endswith(("/virtualNetworks", "/networkInterfaces", "/loadBalancers")) for p in client.list_params)
    assert summary["public_ips_with_ip_protection"] == 1 and summary["protected_public_ips"] == 1


def test_collect_treats_unregistered_providers_as_empty():
    unregistered = azure_rest.ArmError(409, "MissingSubscriptionRegistration", "not registered")
    lists = {f"{SUB}/providers/Microsoft.Cdn/profiles": unregistered}
    c = collector()
    results, summary = wda.collect(FakeClient(lists=lists), SUB_ID, c)
    assert c.ok
    assert summary["waf_resources"] == 0 and summary["public_ips"] == 0 and results["workspaces"] == []


def test_collect_refuses_a_subscription_id_that_is_not_a_guid():
    client = FakeClient(tables={wda.DIAG_TABLE: "Analytics"}, lists=_lists())
    c = collector()
    assert wda.collect(client, "x' or 1 == 1 //", c) == ({}, {})
    assert not c.ok and client.queries == []


def test_filled_queries_have_no_stray_placeholders():
    for key, kql in wda.filled_queries({"days": 30, "subscription_id": SUB_ID, "sample": 10}).items():
        assert not re.search(r"\{[a-z_]+\}", kql), key
