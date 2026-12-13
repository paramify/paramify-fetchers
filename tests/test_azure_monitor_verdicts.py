"""Azure Monitor verdict logic: alert routing, processing rules, resource log coverage. Pure functions, no SDK or network."""

from __future__ import annotations

import importlib.util
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
AZURE = REPO_ROOT / "fetchers" / "azure"
sys.path.insert(0, str(REPO_ROOT / "fetchers" / "_lib"))
sys.path.insert(0, str(AZURE / "_shared"))


def _load(name):
    spec = importlib.util.spec_from_file_location(f"azure_{name}_under_test", AZURE / name / "fetcher.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


rds = _load("resource_diagnostic_settings")
ala = _load("activity_log_alerts")
rules_fetcher = _load("alert_rules")
routing = sys.modules["alert_routing"]
arm_rest = sys.modules["arm_rest"]

NOW = datetime(2026, 10, 12, 12, 0, tzinfo=timezone.utc)
SUB = "/subscriptions/s1"
RG = f"{SUB}/resourceGroups/rg1"
VAULT = f"{RG}/providers/Microsoft.KeyVault/vaults/kv1"
AG_EMAIL = f"{RG}/providers/microsoft.insights/actionGroups/ag-email"
AG_HOOK = f"{RG}/providers/microsoft.insights/actionGroups/ag-hook"
AG_OTHER_SUB = "/subscriptions/s2/resourceGroups/rg/providers/microsoft.insights/actionGroups/ag-far"


def iso(delta_hours: float) -> str:
    return (NOW + timedelta(hours=delta_hours)).strftime("%Y-%m-%dT%H:%M:%SZ")


def action_group(gid, enabled=True, **receivers):
    return {"id": gid, "name": gid.rsplit("/", 1)[-1], "properties": {"enabled": enabled, **receivers}}


def email(status="Enabled"):
    return {"name": "ops", "emailAddress": "ops@example.com", "status": status}


def groups(*raw):
    return {g["id"].lower(): routing.action_group_record(g) for g in raw}


def processing_rule(scopes, action="RemoveAllActionGroups", conditions=None, schedule=None, enabled=True, add=()):
    actions = [{"actionType": action, **({"actionGroupIds": list(add)} if add else {})}]
    raw = {
        "id": f"{SUB}/providers/Microsoft.AlertsManagement/actionRules/apr",
        "name": "apr",
        "properties": {"enabled": enabled, "scopes": scopes, "conditions": conditions or [],
                       "schedule": schedule, "actions": actions},
    }
    return routing.processing_rule_record(raw, NOW)


EMAIL_GROUP = action_group(AG_EMAIL, emailReceivers=[email()])


# --- route ---

def test_direct_route_to_an_enabled_email_reaches_a_person():
    r = routing.route(True, [AG_EMAIL], [VAULT], groups(EMAIL_GROUP), [])
    assert (r["routes_to_enabled_receiver"], r["routes_to_person"], r["suppressed"], r["reaches_human"]) == (
        True, True, False, True)


def test_disabled_alert_reaches_nobody():
    r = routing.route(False, [AG_EMAIL], [VAULT], groups(EMAIL_GROUP), [])
    assert (r["routes_to_enabled_receiver"], r["reaches_human"]) == (False, False)


@pytest.mark.parametrize("status", ["Disabled", "NotSpecified"])
def test_email_receiver_not_enabled_is_not_deliverable(status):
    group = action_group(AG_EMAIL, emailReceivers=[email(status)])
    r = routing.route(True, [AG_EMAIL], [VAULT], groups(group), [])
    assert (r["routes_to_enabled_receiver"], r["reaches_human"]) == (False, False)


def test_disabled_group_is_not_deliverable_even_with_enabled_receivers():
    group = action_group(AG_EMAIL, enabled=False, emailReceivers=[email()])
    assert routing.route(True, [AG_EMAIL], [VAULT], groups(group), [])["reaches_human"] is False


@pytest.mark.parametrize("key, receiver", [
    ("logicAppReceivers", {"name": "la", "resourceId": "/x/la", "callbackUrl": "https://la/secret"}),
    ("eventHubReceivers", {"name": "eh", "eventHubNameSpace": "ns", "eventHubName": "eh"}),
    ("webhookReceivers", {"name": "hook", "serviceUri": "https://hooks.example.com/t/secret?k=v"}),
    ("automationRunbookReceivers", {"name": "rb", "automationAccountId": "/x/aa", "runbookName": "r"}),
    ("azureFunctionReceivers", {"name": "fn", "functionAppResourceId": "/x/fa", "functionName": "f"}),
])
def test_receiver_that_only_hands_off_to_code_is_unknown_not_a_person(key, receiver):
    group = action_group(AG_HOOK, **{key: [receiver]})
    r = routing.route(True, [AG_HOOK], [VAULT], groups(group), [])
    assert (r["routes_to_enabled_receiver"], r["routes_to_person"], r["reaches_human"]) == (True, False, None)


@pytest.mark.parametrize("key, receiver", [
    ("smsReceivers", {"name": "s", "countryCode": "1", "phoneNumber": "5551234567", "status": "Enabled"}),
    ("voiceReceivers", {"name": "v", "countryCode": "1", "phoneNumber": "5551234567"}),
    ("azureAppPushReceivers", {"name": "p", "emailAddress": "ops@example.com"}),
    ("armRoleReceivers", {"name": "owner", "roleId": "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"}),
    ("itsmReceivers", {"name": "snow", "workspaceId": "w", "connectionId": "c"}),
])
def test_person_facing_receivers_reach_a_person(key, receiver):
    group = action_group(AG_EMAIL, **{key: [receiver]})
    assert routing.route(True, [AG_EMAIL], [VAULT], groups(group), [])["reaches_human"] is True


def test_unresolved_group_is_unknown_not_off():
    r = routing.route(True, [AG_OTHER_SUB], [VAULT], {}, [])
    assert r["unresolved_action_group_ids"] == [AG_OTHER_SUB]
    assert (r["routes_to_enabled_receiver"], r["routes_to_person"], r["reaches_human"]) == (None, None, None)


def test_unresolved_group_does_not_hide_a_resolved_route():
    r = routing.route(True, [AG_EMAIL, AG_OTHER_SUB], [VAULT], groups(EMAIL_GROUP), [])
    assert r["reaches_human"] is True


def test_rule_without_action_groups_is_off():
    r = routing.route(True, [], [VAULT], {}, [])
    assert (r["routes_to_enabled_receiver"], r["reaches_human"]) == (False, False)


def test_same_group_in_two_casings_resolves_once():
    r = routing.route(True, [AG_EMAIL, AG_EMAIL.upper()], [VAULT], groups(EMAIL_GROUP), [])
    assert [g["id"] for g in r["resolved_action_groups"]] == [AG_EMAIL]


def test_full_scope_suppression_stops_the_alert():
    r = routing.route(True, [AG_EMAIL], [VAULT], groups(EMAIL_GROUP), [processing_rule([RG])])
    assert (r["suppressed"], r["reaches_human"]) == (True, False)
    assert r["processing_rule_matches"][0]["scope_match"] == routing.SCOPE_FULL


def test_suppression_with_conditions_is_possible_not_certain():
    rule = processing_rule([RG], conditions=[{"field": "Severity", "operator": "Equals", "values": ["Sev4"]}])
    r = routing.route(True, [AG_EMAIL], [VAULT], groups(EMAIL_GROUP), [rule])
    assert (r["suppressed"], r["reaches_human"]) == (None, None)



@pytest.mark.parametrize(
    "target_ids, operator, observed_id, expected",
    [
        (["sentinel"], "Equals", "waf", (False, True)),
        (["sentinel", "WAF"], "Equals", "waf", (None, None)),
        (["sentinel"], "Contains", "waf", (None, None)),
        (["sentinel"], "Equals", None, (None, None)),
        ([], "Equals", "waf", (None, None)),
        (["sentinel", None], "Equals", "waf", (None, None)),
    ],
)
def test_alert_id_filter_excludes_only_definite_nonmatches(target_ids, operator, observed_id, expected):
    def alert_id(name):
        return f"{RG}/providers/Microsoft.Insights/scheduledQueryRules/{name}/" if name else None

    rule = processing_rule([RG], conditions=[
        {"field": "AlertRuleId", "operator": operator, "values": [alert_id(name) for name in target_ids]},
        {"field": "MonitorCondition", "operator": "Equals", "values": ["Resolved"]},
    ])
    result = routing.route(
        True, [AG_EMAIL], [VAULT], groups(EMAIL_GROUP), [rule], alert_rule_id=alert_id(observed_id),
    )
    assert (result["suppressed"], result["reaches_human"]) == expected


def test_suppression_narrower_than_the_alert_is_partial():
    # A subscription-wide alert, silenced only for what fires in one resource group.
    r = routing.route(True, [AG_EMAIL], [SUB], groups(EMAIL_GROUP), [processing_rule([RG])])
    assert r["processing_rule_matches"][0]["scope_match"] == routing.SCOPE_PARTIAL
    assert (r["suppressed"], r["reaches_human"]) == (None, None)


def test_suppression_covering_one_of_several_alert_scopes_is_partial():
    other = "/subscriptions/s1/resourceGroups/rg2/providers/Microsoft.KeyVault/vaults/kv2"
    r = routing.route(True, [AG_EMAIL], [VAULT, other], groups(EMAIL_GROUP), [processing_rule([RG])])
    assert r["suppressed"] is None


def test_suppression_elsewhere_does_not_touch_the_alert():
    rule = processing_rule(["/subscriptions/s1/resourceGroups/rg2"])
    r = routing.route(True, [AG_EMAIL], [VAULT], groups(EMAIL_GROUP), [rule])
    assert (r["processing_rule_matches"], r["suppressed"], r["reaches_human"]) == ([], False, True)


def test_unread_processing_rules_leave_a_rule_without_an_own_group_unknown():
    r = routing.route(True, [], [VAULT], {}, None)
    assert (r["routes_to_enabled_receiver"], r["routes_to_person"], r["reaches_human"]) == (None, None, None)
    assert r["processing_rule_matches"] is None and r["suppressed_by_processing_rules"] is None


def test_unread_processing_rules_keep_a_known_own_group_true_and_a_disabled_rule_false():
    r = routing.route(True, [AG_EMAIL], [VAULT], groups(EMAIL_GROUP), None)
    assert (r["routes_to_enabled_receiver"], r["routes_to_person"], r["reaches_human"]) == (True, True, None)
    r = routing.route(False, [], [VAULT], {}, None)
    assert (r["routes_to_enabled_receiver"], r["reaches_human"]) == (False, False)


def test_read_empty_processing_rules_still_give_false_for_a_rule_without_a_group():
    r = routing.route(True, [], [VAULT], {}, [])
    assert (r["routes_to_enabled_receiver"], r["reaches_human"]) == (False, False)
    assert r["processing_rule_matches"] == [] and r["suppressed_by_processing_rules"] == []


def test_suppression_scope_match_ignores_case_and_trailing_slash():
    r = routing.route(True, [AG_EMAIL], [VAULT], groups(EMAIL_GROUP), [processing_rule([RG.upper() + "/"])])
    assert r["suppressed"] is True


@pytest.mark.parametrize("enabled, schedule", [
    (False, None),
    (True, {"timeZone": "UTC", "effectiveUntil": iso(-2)}),
])
def test_disabled_or_expired_suppression_is_ignored(enabled, schedule):
    rule = processing_rule([RG], enabled=enabled, schedule=schedule)
    assert routing.route(True, [AG_EMAIL], [VAULT], groups(EMAIL_GROUP), [rule])["suppressed"] is False


def test_group_added_by_processing_rule_routes_the_alert():
    rule = processing_rule([RG], action="AddActionGroups", add=[AG_EMAIL])
    r = routing.route(True, [], [VAULT], groups(EMAIL_GROUP), [rule])
    added = r["resolved_action_groups"][0]
    assert (added["added_by_processing_rule"], added["applies_to_every_fire"]) == (True, True)
    assert r["reaches_human"] is True


def test_group_added_for_only_part_of_the_alert_is_unknown():
    rule = processing_rule([RG], action="AddActionGroups", add=[AG_EMAIL])
    r = routing.route(True, [], [SUB], groups(EMAIL_GROUP), [rule])
    assert (r["routes_to_enabled_receiver"], r["reaches_human"]) == (None, None)


# --- schedule_active ---

@pytest.mark.parametrize("schedule, expected", [
    (None, True),
    ({"timeZone": "UTC", "effectiveFrom": iso(-1), "effectiveUntil": iso(1)}, True),
    ({"timeZone": "UTC", "effectiveUntil": iso(-1)}, False),
    ({"timeZone": "UTC", "effectiveFrom": iso(1)}, False),
    ({"timeZone": "Pacific Standard Time", "effectiveFrom": iso(-48), "effectiveUntil": iso(48)}, True),
    ({"timeZone": "Pacific Standard Time", "effectiveUntil": iso(3)}, None),
    ({"timeZone": "Pacific Standard Time", "effectiveFrom": iso(-3)}, None),
    ({"timeZone": "Pacific Standard Time", "effectiveUntil": iso(-15)}, False),
    ({"timeZone": "UTC", "recurrences": [{"recurrenceType": "Daily", "startTime": "09:00:00"}]}, None),
    ({"timeZone": "UTC", "effectiveUntil": iso(-1), "recurrences": [{"recurrenceType": "Daily"}]}, False),
])
def test_schedule_active(schedule, expected):
    assert routing.schedule_active(schedule, NOW) is expected


# --- action_group_record ---

def test_receiver_targets_drop_secrets():
    record = routing.action_group_record(action_group(
        AG_EMAIL,
        smsReceivers=[{"name": "s", "countryCode": "44", "phoneNumber": "7700900123", "status": "Enabled"}],
        webhookReceivers=[{"name": "h", "serviceUri": "https://hooks.example.com/services/T0/B0/secret?x=1"}],
    ))
    targets = {r["type"]: r["target"] for r in record["receivers"]}
    assert targets == {"sms": "+44 ***0123", "webhook": "hooks.example.com"}


def test_unrecognized_receiver_array_is_reported():
    record = routing.action_group_record(action_group(AG_EMAIL, emailReceivers=[email()], pagerReceivers=[{"n": 1}]))
    assert record["unrecognized_receiver_arrays"] == ["pagerReceivers"]
    assert record["deliverable"] is True


def test_group_with_no_receivers_is_not_deliverable():
    record = routing.action_group_record(action_group(AG_EMAIL))
    assert (record["deliverable"], record["notifies_people"]) == (False, False)


# --- referenced groups and the ARM token ---

class _Collector:
    def __init__(self):
        self.failures = []

    def record(self, operation, exc):
        self.failures.append(operation)


@pytest.mark.parametrize("gid", [
    "https://attacker.example/subscriptions/s/resourceGroups/rg/providers/microsoft.insights/actionGroups/ag",
    "//attacker.example/subscriptions/s/resourceGroups/rg/providers/microsoft.insights/actionGroups/ag",
    "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/sa",
])
def test_only_action_group_paths_are_fetched(monkeypatch, gid):
    fetched = []
    monkeypatch.setattr(routing, "fetch_action_group", lambda rest, g: fetched.append(g))
    found: dict = {}
    routing.add_referenced_groups(None, [gid], found, _Collector())
    assert (fetched, found) == ([], {})


@pytest.mark.parametrize("url", ["https://attacker.example/x", "//attacker.example/x", "http://management.azure.com/x"])
def test_arm_rest_refuses_urls_off_the_management_endpoint(monkeypatch, url):
    monkeypatch.delenv("AZURE_AUTHORITY_HOST", raising=False)
    with pytest.raises(ValueError):
        arm_rest.get_json(None, url)


# --- summaries: unknown is counted apart ---

def test_alert_rule_summary_keeps_unknown_apart():
    rules = [
        {"is_alerting_rule": True, "enabled": True, "rule_type": "metric", "resolved_action_groups": [{}],
         "routes_to_enabled_receiver": True, "routes_to_person": True, "suppressed": False, "reaches_human": True},
        {"is_alerting_rule": True, "enabled": True, "rule_type": "metric", "resolved_action_groups": [{}],
         "routes_to_enabled_receiver": None, "routes_to_person": None, "suppressed": False, "reaches_human": None},
    ]
    summary = rules_fetcher.summarize(rules, [], [])
    assert (summary["enabled_rules_reaching_human"], summary["enabled_rules_reaching_human_unknown"],
            summary["enabled_rules_not_reaching_human"], summary["all_enabled_rules_reach_human"]) == (1, 1, 0, None)


@pytest.mark.parametrize("reaches, expected", [(True, True), (None, None), (False, False)])
def test_slot_write_counts_for_change_coverage(reaches, expected):
    alert = {"enabled": True, "monitored_operations": ["microsoft.web/sites/slots/write"], "reaches_human": reaches}
    assert ala.coverage_reaching_human([alert], ala.CHANGE_OPERATIONS)["create_update_web_app"] is expected


@pytest.mark.parametrize("reaches, expected", [(True, True), (None, None), (False, False)])
def test_an_alert_on_clearing_a_legal_hold_covers_log_storage_protection(reaches, expected):
    # ARM echoes the operation in whatever case it was written; coverage compares case-folded.
    alert = {"enabled": True, "reaches_human": reaches,
             "monitored_operations": ["microsoft.storage/storageaccounts/blobservices/containers/clearlegalhold/action"]}
    coverage = ala.coverage_reaching_human([alert], ala.LOG_STORAGE_PROTECTION_OPERATIONS)
    assert coverage["clear_legal_hold"] is expected
    assert coverage["delete_immutability_policy"] is False


def test_log_storage_protection_summary_counts_and_verdict():
    ops = [o.lower() for ops in ala.LOG_STORAGE_PROTECTION_OPERATIONS.values() for o in ops]
    every = {"enabled": True, "monitored_operations": ops, "reaches_human": True}
    summary = ala.routing_summary([every])
    assert (summary["log_storage_protection_operations_covered"], summary["log_storage_protection_operations_total"],
            summary["all_log_storage_protection_operations_covered"]) == (5, 5, True)
    assert summary["uncovered_log_storage_protection_operations"] == []

    maybe = {"enabled": True, "monitored_operations": ops[:1], "reaches_human": None}
    summary = ala.routing_summary([maybe])
    assert (summary["log_storage_protection_operations_possibly_covered"],
            summary["all_log_storage_protection_operations_covered"]) == (1, False)
    assert summary["uncovered_log_storage_protection_operations"] == [
        "change_immutability_policy", "clear_legal_hold", "delete_blob_container", "delete_storage_account"]

    disabled = {"enabled": False, "monitored_operations": [], "reaches_human": None}
    assert ala.routing_summary([disabled])["all_log_storage_protection_operations_covered"] is False


STORAGE = f"{RG}/providers/Microsoft.Storage/storageAccounts/logs1"
CONTAINER = f"{STORAGE}/blobServices/default/containers/audit"
PROTECTION_OPS = [o for ops in ala.LOG_STORAGE_PROTECTION_OPERATIONS.values() for o in ops]


def _protection_alert(scopes=(SUB,), extra_conditions=(), reaches=True):
    condition = {"all_of": [{"field": "operationName", "equals": None, "contains_any": PROTECTION_OPS, "any_of": []},
                            *extra_conditions]}
    record = ala.alert_record({"id": f"{RG}/providers/Microsoft.Insights/activityLogAlerts/protect", "name": "protect",
                               "location": "Global", "enabled": True, "scopes": list(scopes), "condition": condition,
                               "action_groups": [AG_EMAIL]})
    return {**record, "reaches_human": reaches}


def test_an_unread_alert_list_leaves_log_storage_protection_unknown_not_uncovered():
    summary = ala.routing_summary([], {"activity_log_alerts": False, "action_groups": True, "processing_rules": True})
    assert set(summary["log_storage_protection_coverage"].values()) == {None}
    for key in ("log_storage_protection_operations_covered", "log_storage_protection_operations_possibly_covered",
                "all_log_storage_protection_operations_covered", "uncovered_log_storage_protection_operations"):
        assert summary[key] is None, key
    # With the list read and empty, every change is uncovered.
    assert ala.routing_summary([], {"activity_log_alerts": True})["all_log_storage_protection_operations_covered"] is False


@pytest.mark.parametrize("unread", ["action_groups", "processing_rules"])
def test_unread_routing_or_suppression_rules_make_a_sure_match_only_possible(unread):
    read = {"activity_log_alerts": True, "action_groups": True, "processing_rules": True, unread: False}
    coverage = ala.protection_coverage([_protection_alert()], read)
    assert set(coverage.values()) == {None}
    assert set(ala.protection_coverage([_protection_alert()], {k: True for k in read}).values()) == {True}


@pytest.mark.parametrize("field, value", [("status", "Succeeded"), ("subStatus", "OK"), ("level", "Informational")])
def test_an_outcome_filtered_alert_counts_only_as_possible(field, value):
    alert = _protection_alert(extra_conditions=[{"field": field, "equals": value, "contains_any": None, "any_of": []}])
    assert alert["outcome_filters"] == [field.lower()]
    summary = ala.routing_summary([alert], {"activity_log_alerts": True})
    assert (summary["log_storage_protection_operations_covered"], summary["log_storage_protection_operations_possibly_covered"],
            summary["all_log_storage_protection_operations_covered"]) == (0, 5, None)


def test_a_container_scoped_alert_gets_no_credit_for_deleting_the_storage_account():
    for alert in (_protection_alert(scopes=(CONTAINER,)),
                  _protection_alert(extra_conditions=[{"field": "resourceId", "equals": CONTAINER, "contains_any": None,
                                                       "any_of": []}])):
        assert alert["scoped_below_storage_account"] is True
        coverage = ala.protection_coverage([alert], {"activity_log_alerts": True})
        assert coverage["delete_storage_account"] is False and coverage["clear_legal_hold"] is True
    account = _protection_alert(scopes=(STORAGE,))
    assert account["scoped_below_storage_account"] is False
    assert ala.protection_coverage([account])["delete_storage_account"] is True


def test_log_storage_protection_leaves_the_cis_totals_alone():
    assert len(ala.MONITORED_OPERATIONS) == 12
    assert not set(ala.LOG_STORAGE_PROTECTION_OPERATIONS) & set(ala.MONITORED_OPERATIONS)


# --- resource_diagnostic_settings ---

LOGS = [
    {"name": "AuditEvent", "category_type": "Logs", "category_groups": ["audit", "allLogs"]},
    {"name": "AzurePolicyEvaluationDetails", "category_type": "Logs", "category_groups": ["allLogs"]},
    {"name": "AllMetrics", "category_type": "Metrics", "category_groups": []},
]
BASE = {"id": VAULT, "name": "kv1", "type": "microsoft.keyvault/vaults", "kind": None, "location": "eastus",
        "resource_group": "rg1", "parent_id": None, "synthesized_child": False}


def setting(workspace="/x/law", category=None, group=None, enabled=True):
    return {"id": "/x/setting", "name": "s", "storage_account_id": None, "workspace_id": workspace,
            "event_hub_name": None, "event_hub_authorization_rule_id": None, "marketplace_partner_id": None,
            "log_analytics_destination_type": None,
            "logs": [{"category": category, "category_group": group, "enabled": enabled}]}


@pytest.mark.parametrize("kwargs, captured, all_audit", [
    ({"category": "AuditEvent"}, ["AuditEvent"], True),
    ({"group": "audit"}, ["AuditEvent"], True),
    ({"group": "allLogs"}, ["AuditEvent", "AzurePolicyEvaluationDetails"], True),
    ({"category": "AzurePolicyEvaluationDetails"}, ["AzurePolicyEvaluationDetails"], False),
    ({"category": "AuditEvent", "enabled": False}, [], False),
])
def test_captured_categories(kwargs, captured, all_audit):
    record = rds.resource_record(BASE, rds.STATUS_ASSESSED, LOGS, [setting(**kwargs)])
    assert record["captured_log_categories"] == captured
    assert record["captures_all_audit_categories"] is all_audit
    assert record["has_enabled_log_setting"] is bool(captured)


@pytest.mark.parametrize("workspace", [None, ""])
def test_setting_with_no_destination_captures_nothing(workspace):
    record = rds.resource_record(BASE, rds.STATUS_ASSESSED, LOGS, [setting(workspace=workspace, group="allLogs")])
    assert (record["has_enabled_log_setting"], record["captured_log_categories"], record["destination_types"]) == (
        False, [], [])


def test_metrics_only_resource_is_outside_the_denominator():
    record = rds.resource_record(BASE, rds.STATUS_ASSESSED, [LOGS[2]])
    assert (record["supports_diagnostics"], record["emits_resource_logs"], record["has_enabled_log_setting"]) == (
        True, False, None)


def test_unsupported_resource_neither_supports_nor_emits():
    record = rds.resource_record(BASE, rds.STATUS_UNSUPPORTED)
    assert (record["supports_diagnostics"], record["emits_resource_logs"], record["has_enabled_log_setting"]) == (
        False, False, None)


class _HttpError(Exception):
    def __init__(self, message, status_code=None):
        super().__init__(message)
        self.status_code = status_code


@pytest.mark.parametrize("exc, expected", [
    (_HttpError("(ResourceTypeNotSupported) The resource type 'microsoft.network/routetables' does not support "
                "diagnostic settings.", 400), rds.STATUS_UNSUPPORTED),
    (_HttpError("(ResourceNotFound) The Resource was not found.", 404), rds.STATUS_NOT_FOUND),
    (_HttpError("(AuthorizationFailed) The client does not have authorization.", 403), None),
    (_HttpError("(BadRequest) Something else.", 400), None),
])
def test_classify_error(exc, expected):
    assert rds.classify_error(exc) == expected


def test_unsupported_type_is_asked_once():
    calls = []

    class _Categories:
        def list(self, resource_uri):
            calls.append(resource_uri)
            raise _HttpError("(ResourceTypeNotSupported) The resource type 'x' does not support diagnostic settings.")

    monitor = type("M", (), {"diagnostic_settings_category": _Categories()})()
    seen: set = set()
    first = rds.assess(monitor, _Collector(), {**BASE, "type": "x"}, seen)
    second = rds.assess(monitor, _Collector(), {**BASE, "id": VAULT + "2", "type": "x"}, seen)
    assert (first["status"], second["status"], len(calls)) == (rds.STATUS_UNSUPPORTED, rds.STATUS_UNSUPPORTED, 1)


def account(kind, name="sa"):
    return {**BASE, "id": f"{RG}/providers/Microsoft.Storage/storageAccounts/{name}", "name": name,
            "type": rds.STORAGE_ACCOUNT_TYPE, "kind": kind}


@pytest.mark.parametrize("kind, services", [
    ("StorageV2", ["blobServices", "fileServices", "queueServices", "tableServices"]),
    ("Storage", ["blobServices", "fileServices", "queueServices", "tableServices"]),
    ("BlobStorage", ["blobServices"]),
    ("BlockBlobStorage", ["blobServices"]),
    ("FileStorage", ["fileServices"]),
    (None, ["blobServices", "fileServices", "queueServices", "tableServices"]),
])
def test_storage_children_follow_account_kind(kind, services):
    out = rds.with_storage_children([account(kind)])
    assert [r["id"].split("/")[-2] for r in out if r["synthesized_child"]] == services


def test_listed_child_is_not_added_twice_and_other_types_get_none():
    sa = account("StorageV2")
    listed_blob = {**sa, "id": sa["id"] + "/blobServices/default", "type": "microsoft.storage/storageaccounts/blobservices"}
    out = rds.with_storage_children([sa, listed_blob, BASE])
    ids = [r["id"].lower() for r in out]
    assert len(ids) == len(set(ids)) == 6


# --- resource_diagnostic_settings: log ingestion and approved destinations ---

LAW_A = f"{RG}/providers/Microsoft.OperationalInsights/workspaces/law-a"
LAW_B = "/subscriptions/s2/resourceGroups/rg2/providers/Microsoft.OperationalInsights/workspaces/law-b"
azure_rest = sys.modules["azure_rest"]


def exporting(*workspaces):
    settings = [setting(workspace=w, group="allLogs") for w in workspaces]
    return rds.resource_record(BASE, rds.STATUS_ASSESSED, LOGS, settings)


def queried(unqueried=(), **resources):
    return {"status": rds.INGESTION_QUERIED, "all_tables_queried": not unqueried, "unqueried_tables": list(unqueried),
            "resources": resources}


def seen(records=5, last="2026-10-12T11:00:00Z", tables=("AzureDiagnostics",)):
    return {"last_ingested": last, "records": records, "tables": list(tables)}


@pytest.mark.parametrize("workspace, ingested", [
    (queried(**{VAULT.lower(): seen()}), True),
    (queried(), False),
    (queried(unqueried=("KeyVaultAuditLogs",)), None),
    (queried(unqueried=("StorageBlobLogs", "Custom_CL")), False),
    ({"status": rds.INGESTION_NOT_FOUND}, False),
    ({"status": rds.INGESTION_NOT_AUTHORIZED}, None),
    ({"status": rds.INGESTION_ERROR}, None),
])
def test_ingested_in_window_for_one_destination(workspace, ingested):
    record = rds.with_ingestion(exporting(LAW_A), {rds.workspace_key(LAW_A): workspace}, [])
    assert record["ingested_in_window"] is ingested
    assert [d["status"] for d in record["log_analytics_ingestion"]] == [workspace["status"]]


@pytest.mark.parametrize("b_status, ingested", [
    (rds.INGESTION_NOT_AUTHORIZED, None),
    (rds.INGESTION_NOT_FOUND, False),
])
def test_unread_destination_leaves_an_empty_one_unknown(b_status, ingested):
    workspaces = {rds.workspace_key(LAW_A): queried(), rds.workspace_key(LAW_B): {"status": b_status}}
    assert rds.with_ingestion(exporting(LAW_A, LAW_B), workspaces, [])["ingested_in_window"] is ingested


def test_records_in_any_destination_count_even_when_another_is_refused():
    workspaces = {
        rds.workspace_key(LAW_A): queried(**{VAULT.lower(): seen(last="2026-10-12T09:00:00.1234567Z")}),
        rds.workspace_key(LAW_B): {"status": rds.INGESTION_NOT_AUTHORIZED},
    }
    record = rds.with_ingestion(exporting(LAW_A, LAW_B), workspaces, [])
    assert (record["ingested_in_window"], record["last_ingested"]) == (True, "2026-10-12T09:00:00.1234567Z")
    assert [d["records"] for d in record["log_analytics_ingestion"]] == [5, None]


def test_resource_without_a_log_analytics_destination_is_unknown():
    record = rds.with_ingestion(exporting(None), {}, [])
    assert (record["log_analytics_ingestion"], record["ingested_in_window"], record["last_ingested"]) == ([], None, None)


def test_same_workspace_in_two_casings_is_one_destination():
    record = rds.with_ingestion(exporting(LAW_A, LAW_A.upper()), {rds.workspace_key(LAW_A): queried()}, [])
    assert len(record["log_analytics_ingestion"]) == 1


def test_rows_fold_per_resource_across_tables_and_case():
    rows = [
        {"ResourceId": VAULT.lower(), "Table": "AzureDiagnostics", "Records": 3, "LastIngested": "2026-10-12T10:00:00Z"},
        {"ResourceId": VAULT.upper(), "Table": "KeyVaultAudit", "Records": 2, "LastIngested": "2026-10-12T11:30:00.5Z"},
        {"ResourceId": "", "Table": "X", "Records": 9, "LastIngested": "2026-10-12T11:59:00Z"},
    ]
    assert rds.ingestion_by_resource(rows) == {VAULT.lower(): {
        "last_ingested": "2026-10-12T11:30:00.5Z", "records": 5, "tables": ["AzureDiagnostics", "KeyVaultAudit"]}}


@pytest.mark.parametrize("exc, status", [
    (azure_rest.ArmError(404, "ResourceNotFound", "gone"), rds.INGESTION_NOT_FOUND),
    (azure_rest.ArmError(403, "AuthorizationFailed", "no"), rds.INGESTION_NOT_AUTHORIZED),
    (azure_rest.ArmError(401, "InvalidAuthenticationToken", "expired"), rds.INGESTION_NOT_AUTHORIZED),
    (azure_rest.ArmError(404, "SubscriptionNotFound", "The subscription 's2' could not be found."),
     rds.INGESTION_NOT_AUTHORIZED),
    (azure_rest.QueryError("(401) AuthorizationRequiredError", "Valid authentication was not provided"),
     rds.INGESTION_NOT_AUTHORIZED),
    (azure_rest.QueryError("(403) InsufficientAccessError", "The provided credentials have insufficient access"),
     rds.INGESTION_NOT_AUTHORIZED),
    (azure_rest.QueryError("(404) WorkspaceNotFoundError", "Workspace could not be found"), rds.INGESTION_NOT_FOUND),
    (azure_rest.QueryError("(400) BadArgumentError", "syntax"), rds.INGESTION_ERROR),
    (azure_rest.ArmError(500, "InternalServerError", "boom"), rds.INGESTION_ERROR),
])
def test_ingestion_status(exc, status):
    assert rds.ingestion_status(exc) == status


def table(name, plan):
    return {"name": name, "properties": {"plan": plan}}


class _Workspaces:
    def __init__(self, get_error=None, customer_id="cust-1", tables=()):
        self.get_error, self.customer_id, self.tables = get_error, customer_id, list(tables)
        self.queries, self.searches = [], []

    def get(self, path, api_version):
        if self.get_error:
            raise self.get_error
        return {"properties": {"customerId": self.customer_id}}

    def list(self, path, api_version):
        assert path == f"{LAW_A}/tables"
        return self.tables

    def query(self, customer_id, kql, timespan):
        self.queries.append((customer_id, kql, timespan))
        if not kql.startswith("union"):  # as live: /query refuses a Basic or Auxiliary table
            raise azure_rest.QueryError("(400) BadArgumentError",
                                        f"Failed to resolve table or column expression named '{kql.split(' ')[0]}'")
        return [{"ResourceId": VAULT.lower(), "Table": "AzureDiagnostics", "Records": 1,
                 "LastIngested": "2026-10-12T00:00:00Z"}]

    def search(self, customer_id, kql, timespan):
        self.searches.append((customer_id, kql, timespan))
        return [{"ResourceId": VAULT.lower(), "Table": "StorageBlobLogs", "Records": 4,
                 "LastIngested": "2026-10-12T01:00:00Z"}]


def test_destination_query_is_scoped_to_the_subscription_and_skips_non_log_tables():
    client, collector = _Workspaces(), _Collector()
    out = rds.read_workspace_ingestion(client, LAW_A, "s1", 7, 24, collector)
    customer_id, kql, timespan = client.queries[0]
    assert (customer_id, timespan, out["status"], collector.failures) == ("cust-1", "P7D", rds.INGESTION_QUERIED, [])
    assert "ago(7d)" in kql and "startswith '/subscriptions/s1/'" in kql
    assert all(f"'{t}'" in kql for t in ("AzureActivity", "AzureMetrics", "Perf", "Heartbeat", "InsightsMetrics",
                                          "ContainerLogV2", "KubePodInventory"))
    assert "'AppRequests'" not in kql and "'AppServiceHTTPLogs'" not in kql
    assert (len(client.queries), out["all_tables_queried"], out["resources"][VAULT.lower()]["records"]) == (1, True, 1)
    assert client.searches == []


def test_basic_and_auxiliary_tables_are_searched_one_by_one_over_the_short_window():
    tables = [table("StorageBlobLogs", "Basic"), table("AzureDiagnostics", "Analytics"), table("Aux_CL", "Auxiliary"),
              table("ContainerLogV2", "Basic"), table("AKSAudit", "Auxiliary")]
    client = _Workspaces(tables=tables)
    out = rds.read_workspace_ingestion(client, LAW_A, "s1", 7, 24, _Collector())
    assert [q[1].split(" ")[0] for q in client.queries] == ["union"]
    assert [(q[0], q[2], q[1].split(" ")[0]) for q in client.searches] == [("cust-1", "PT24H", "['AKSAudit']"),
                                                                           ("cust-1", "PT24H", "['StorageBlobLogs']")]
    assert all("ago(24h)" in q[1] and "startswith '/subscriptions/s1/'" in q[1] for q in client.searches)
    assert [t["name"] for t in out["non_analytics_tables"]] == ["AKSAudit", "Aux_CL", "ContainerLogV2", "StorageBlobLogs"]
    assert (out["all_tables_queried"], out["unqueried_tables"], out["table_errors"]) == (True, [], [])
    assert out["resources"][VAULT.lower()]["tables"] == ["AzureDiagnostics", "StorageBlobLogs"]


def test_unqueried_storage_tables_leave_only_their_own_service_unknown():
    client = _Workspaces(tables=[table("StorageBlobLogs", "Basic"), table("ContainerLogV2", "Basic")])
    out = rds.read_workspace_ingestion(client, LAW_A, "s1", 7, 0, _Collector())
    assert (len(client.queries), out["all_tables_queried"], out["unqueried_tables"]) == (1, False, ["StorageBlobLogs"])
    assert client.searches == []
    workspaces = {rds.workspace_key(LAW_A): out}
    vault = {**exporting(LAW_A), "id": VAULT + "-other"}
    blob = {**exporting(LAW_A), "id": f"{RG}/providers/Microsoft.Storage/storageAccounts/sa/blobServices/default",
            "type": "microsoft.storage/storageaccounts/blobservices"}
    queue = {**blob, "id": blob["id"].replace("blobServices", "queueServices"),
             "type": "microsoft.storage/storageaccounts/queueservices"}
    assert [rds.with_ingestion(r, workspaces, [])["ingested_in_window"] for r in (vault, blob, queue)] == [
        False, None, False]
    assert rds.with_ingestion(blob, workspaces, [])["log_analytics_ingestion"][0]["unqueried_tables"] == [
        "StorageBlobLogs"]
    assert rds.with_ingestion(exporting(LAW_A), workspaces, [])["ingested_in_window"] is True


@pytest.mark.parametrize("mode, could", [(None, True), ("Dedicated", True), ("AzureDiagnostics", False)])
def test_an_unqueried_resource_specific_table_counts_unless_the_setting_is_in_azurediagnostics_mode(mode, could):
    record = exporting(LAW_A)
    settings = [{**s, "log_analytics_destination_type": mode} for s in record["diagnostic_settings"]]
    assert rds.could_hold_logs("KeyVaultAuditLogs", record, settings) is could
    assert rds.could_hold_logs("AzureDiagnostics", record, settings) is True


class _BasicFails(_Workspaces):
    def search(self, customer_id, kql, timespan):
        if "['AKSAudit']" in kql:
            raise azure_rest.QueryError("(400) BadArgumentError", "Failed to resolve scalar expression named '_ResourceId'")
        return super().search(customer_id, kql, timespan)


def test_a_failing_basic_table_query_keeps_the_union_rows_and_leaves_that_table_unqueried():
    collector = _Collector()
    tables = [table("AKSAudit", "Basic"), table("StorageBlobLogs", "Basic")]
    out = rds.read_workspace_ingestion(_BasicFails(tables=tables), LAW_A, "s1", 7, 24, collector)
    assert (out["status"], collector.failures, out["all_tables_queried"], out["unqueried_tables"]) == (
        rds.INGESTION_QUERIED, [], False, ["AKSAudit"])
    assert [e["table"] for e in out["table_errors"]] == ["AKSAudit"]
    assert out["resources"][VAULT.lower()]["tables"] == ["AzureDiagnostics", "StorageBlobLogs"]


def test_search_posts_to_search_with_the_timespan_in_the_url_not_the_body():
    from types import SimpleNamespace as NS

    sent = []
    body = {"tables": [{"columns": [{"name": "Table"}, {"name": "Records"}], "rows": [["StorageBlobLogs", 4]]}]}
    session = NS(post=lambda url, **kw: sent.append((url, kw)) or NS(status_code=200, json=lambda: body))
    cred = NS(get_token=lambda scope: NS(token="tok", expires_on=9_999_999_999))
    client = azure_rest.AzureRestClient(cred, session)
    assert client.search("cust-1", "['StorageBlobLogs'] | count", "PT6H") == [{"Table": "StorageBlobLogs", "Records": 4}]
    client.query("cust-1", "union *", "P7D")
    (search_url, search_kw), (query_url, query_kw) = sent
    assert (search_url, search_kw["params"], search_kw["json"]) == (
        f"{client.logs}/v1/workspaces/cust-1/search", {"timespan": "PT6H"}, {"query": "['StorageBlobLogs'] | count"})
    assert (query_url, query_kw["json"], "params" in query_kw) == (
        f"{client.logs}/v1/workspaces/cust-1/query", {"query": "union *", "timespan": "P7D"}, False)
    assert search_kw["headers"]["x-ms-app"] == query_kw["headers"]["x-ms-app"] == azure_rest.CLIENT_APP


@pytest.mark.parametrize("raw, hours", [(None, 0), ("", 0), ("0", 0), ("6", 6), ("-3", 0), ("x", 0)])
def test_basic_lookback_hours(monkeypatch, raw, hours):
    if raw is None:
        monkeypatch.delenv(rds.BASIC_LOOKBACK_ENV, raising=False)
    else:
        monkeypatch.setenv(rds.BASIC_LOOKBACK_ENV, raw)
    assert rds.basic_lookback_hours() == hours


@pytest.mark.parametrize("error, status, failed", [
    (azure_rest.ArmError(403, "AuthorizationFailed", "no"), rds.INGESTION_NOT_AUTHORIZED, False),
    (azure_rest.ArmError(404, "ResourceNotFound", "gone"), rds.INGESTION_NOT_FOUND, False),
    (azure_rest.ArmError(500, "InternalServerError", "boom"), rds.INGESTION_ERROR, True),
])
def test_only_unexpected_destination_failures_fail_the_run(error, status, failed):
    collector = _Collector()
    out = rds.read_workspace_ingestion(_Workspaces(get_error=error), LAW_A, "s1", 7, 24, collector)
    assert (out["status"], bool(collector.failures), out["resources"]) == (status, failed, {})


def test_workspace_without_customer_id_is_an_error():
    collector = _Collector()
    out = rds.read_workspace_ingestion(_Workspaces(customer_id=None), LAW_A, "s1", 7, 24, collector)
    assert (out["status"], len(collector.failures)) == (rds.INGESTION_ERROR, 1)


@pytest.mark.parametrize("approved, expected", [
    ([], None),
    ([rds.workspace_key(LAW_A)], True),
    (["law-a"], True),
    ([rds.workspace_key(LAW_B)], False),
])
def test_workspace_approval(approved, expected):
    record = rds.with_ingestion(exporting(LAW_A.upper()), {}, approved)
    assert record["diagnostic_settings"][0]["workspace_approved"] is expected
    assert record["sends_to_approved_workspace"] is expected


def test_approved_workspaces_reads_ids_and_names(monkeypatch):
    monkeypatch.setenv(rds.APPROVED_WORKSPACES_ENV, f" {LAW_A.upper()}/ , law-b ,,")
    assert rds.approved_workspaces() == [rds.workspace_key(LAW_A), "law-b"]


def test_ingestion_summary_counts():
    a, b = rds.workspace_key(LAW_A), rds.workspace_key(LAW_B)
    other = f"{RG}/providers/Microsoft.KeyVault/vaults/kv2"
    workspaces = {
        a: {"workspace_id": LAW_A, "name": "law-a", "customer_id": "c", "status": rds.INGESTION_QUERIED,
            "error": None, "non_analytics_tables": [], "all_tables_queried": True, "resources": {VAULT.lower(): seen()}},
        b: {"workspace_id": LAW_B, "name": "law-b", "customer_id": None, "status": rds.INGESTION_NOT_AUTHORIZED,
            "error": "403", "non_analytics_tables": [], "all_tables_queried": False, "resources": {}},
    }
    approved = ["law-a"]
    records = [
        rds.with_ingestion(exporting(LAW_A), workspaces, approved),
        rds.with_ingestion({**exporting(LAW_A), "id": other}, workspaces, approved),
        rds.with_ingestion({**exporting(LAW_B), "id": other + "3"}, workspaces, approved),
    ]
    destinations = rds.destination_records(workspaces, records, approved)
    assert [(d["name"], d["approved"], d["all_tables_queried"], d["resources_exporting"], d["resources_with_records"])
            for d in destinations] == [("law-a", True, True, 2, 1), ("law-b", False, None, 1, 0)]
    summary = rds.summarize_ingestion(records, destinations, 7, 24, approved)
    assert {k: summary[k] for k in (
        "log_analytics_destinations", "log_analytics_destinations_queried", "log_analytics_destinations_not_authorized",
        "resources_with_recent_ingestion", "resources_without_recent_ingestion", "resources_ingestion_unknown",
        "recent_ingestion_percentage", "no_recent_ingestion_by_type", "all_log_analytics_resources_ingesting",
        "settings_exporting_to_unapproved_workspace", "resources_sending_to_approved_workspace",
        "resources_exporting_to_unapproved_workspace",
    )} == {
        "log_analytics_destinations": 2, "log_analytics_destinations_queried": 1,
        "log_analytics_destinations_not_authorized": 1, "resources_with_recent_ingestion": 1,
        "resources_without_recent_ingestion": 1, "resources_ingestion_unknown": 1, "recent_ingestion_percentage": 33,
        "no_recent_ingestion_by_type": {"microsoft.keyvault/vaults": 1}, "all_log_analytics_resources_ingesting": False,
        "settings_exporting_to_unapproved_workspace": 1, "resources_sending_to_approved_workspace": 2,
        "resources_exporting_to_unapproved_workspace": 1,
    }


def test_ingestion_summary_without_an_approved_list_leaves_approval_unknown():
    summary = rds.summarize_ingestion([rds.with_ingestion(exporting(LAW_A), {}, [])], [], 7, 24, [])
    assert (summary["approved_workspaces_configured"], summary["settings_exporting_to_unapproved_workspace"],
            summary["resources_sending_to_approved_workspace"]) == (False, None, None)


def test_all_ingesting_is_unknown_when_nothing_exports_to_log_analytics():
    to_storage = rds.resource_record(BASE, rds.STATUS_ASSESSED, LOGS, [
        {**setting(workspace=None, group="allLogs"), "storage_account_id": f"{RG}/providers/Microsoft.Storage/storageAccounts/sa"}])
    summary = rds.summarize_ingestion([rds.with_ingestion(to_storage, {}, [])], [], 7, 0, [])
    assert (summary["resources_with_recent_ingestion"], summary["all_log_analytics_resources_ingesting"]) == (0, None)
    workspaces = {rds.workspace_key(LAW_A): queried(**{VAULT.lower(): seen()})}
    summary = rds.summarize_ingestion([rds.with_ingestion(exporting(LAW_A), workspaces, [])], [], 7, 0, [])
    assert summary["all_log_analytics_resources_ingesting"] is True


def test_approval_is_unknown_for_a_metrics_only_resource_and_false_for_a_storage_only_exporter():
    metrics_only = rds.resource_record(BASE, rds.STATUS_ASSESSED, [LOGS[2]])
    to_storage = rds.resource_record(BASE, rds.STATUS_ASSESSED, LOGS, [
        {**setting(workspace=None, group="allLogs"), "storage_account_id": f"{RG}/providers/Microsoft.Storage/storageAccounts/sa"}])
    assert rds.with_ingestion(metrics_only, {}, ["law-a"])["sends_to_approved_workspace"] is None
    assert rds.with_ingestion(to_storage, {}, ["law-a"])["sends_to_approved_workspace"] is False


def test_collect_ingestion_reads_each_destination_once(monkeypatch):
    clients = []
    monkeypatch.setattr(rds, "AzureRestClient", lambda cred: clients.append(_Workspaces()) or clients[-1])
    records = [exporting(LAW_A), {**exporting(LAW_A.upper()), "id": VAULT + "2"}, rds.resource_record(BASE, rds.STATUS_ASSESSED, [LOGS[2]])]
    workspaces = rds.collect_ingestion(object(), "s1", records, 7, 0, _Collector())
    assert (list(workspaces), len(clients), len(clients[0].queries)) == ([rds.workspace_key(LAW_A)], 1, 1)
    assert rds.collect_ingestion(object(), "s1", records[2:], 7, 0, _Collector()) == {}
    assert len(clients) == 1


def test_main_wires_inventory_settings_and_ingestion_into_the_evidence(monkeypatch, tmp_path):
    from types import SimpleNamespace as NS

    category = NS(name="AuditEvent", category_type="Logs", category_groups=["audit", "allLogs"])
    diag = NS(id=f"{VAULT}/providers/microsoft.insights/diagnosticSettings/s", name="s", storage_account_id=None,
              workspace_id=LAW_A, event_hub_name=None, event_hub_authorization_rule_id=None, marketplace_partner_id=None,
              log_analytics_destination_type=None, logs=[NS(category=None, category_group="allLogs", enabled=True)])
    monitor = NS(diagnostic_settings_category=NS(list=lambda resource_uri: [category]),
                 diagnostic_settings=NS(list=lambda resource_uri: [diag]))
    monkeypatch.setattr(rds, "load_dotenv", lambda *a, **k: None)
    monkeypatch.setattr(rds, "resolve_subscription", lambda c: {"subscription_id": "s1", "subscription_source": "target"})
    monkeypatch.setattr(rds, "credential", lambda: object())
    monkeypatch.setattr(rds, "provider_registration_status", lambda *a: "registered")
    monkeypatch.setattr(rds, "enumerate_resources", lambda *a: {
        "rows": [{"id": VAULT, "name": "kv1", "type": "Microsoft.KeyVault/vaults"}], "total_records": 1, "pages": 1, "read": True})
    monkeypatch.setattr(rds, "monitor_client", lambda *a: monitor)
    monkeypatch.setattr(rds, "AzureRestClient", lambda cred: _Workspaces())
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    monkeypatch.delenv(rds.BASIC_LOOKBACK_ENV, raising=False)
    monkeypatch.delenv(rds.APPROVED_WORKSPACES_ENV, raising=False)
    assert rds.main() == 0
    import json
    evidence = json.loads((tmp_path / "azure_resource_diagnostic_settings_s1.json").read_text())
    [record] = evidence["results"]["resources"]
    assert (record["has_enabled_log_setting"], record["ingested_in_window"], record["last_ingested"]) == (
        True, True, "2026-10-12T00:00:00Z")
    assert {k: evidence["summary"][k] for k in ("resources_with_recent_ingestion", "basic_logs_lookback_hours",
                                                "log_analytics_destinations_queried")} == {
        "resources_with_recent_ingestion": 1, "basic_logs_lookback_hours": 0, "log_analytics_destinations_queried": 1}


def test_target_subscription_only_does_not_read_a_destination_in_another_subscription(caplog):
    """AZURE_TARGET_SUBSCRIPTION_ONLY: a workspace in another subscription is not read and does not fail the run;
    a resource sending only there reads unknown."""
    client, collector = _Workspaces(), _Collector()
    client.arm_subscription_scope = "s1"
    out = rds.read_workspace_ingestion(client, LAW_B, "s1", 7, 24, collector)
    assert (out["status"], out["error"], collector.failures, client.queries) == (
        rds.INGESTION_OUTSIDE_READ_SCOPE, None, [], [])
    workspaces = {rds.workspace_key(LAW_B): out}
    record = rds.with_ingestion(exporting(LAW_B), workspaces, [])
    assert record["ingested_in_window"] is None
    assert record["log_analytics_ingestion"][0]["records"] is None
    summary = rds.summarize_ingestion([record], [out], 7, 24, [])
    assert (summary["log_analytics_destinations_outside_read_scope"], summary["log_analytics_destinations_errored"],
            summary["resources_ingestion_unknown"]) == (1, 0, 1)


def test_target_subscription_only_still_reads_a_destination_in_the_target_subscription():
    client, collector = _Workspaces(), _Collector()
    client.arm_subscription_scope = "s1"
    out = rds.read_workspace_ingestion(client, LAW_A, "s1", 7, 24, collector)
    assert (out["status"], collector.failures) == (rds.INGESTION_QUERIED, [])
