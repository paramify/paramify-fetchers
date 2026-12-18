#!/usr/bin/env python3
"""Azure activity log alert rules for one subscription, with a derived map of which
control-plane operations they cover — one evidence set in place of eleven checks.

Ported from prowler/providers/azure/services/monitor/monitor_service.py
`get_alert_rules` and lib/monitor_alerts.py `check_alert_rule` (Apache-2.0). Two
deviations, both against under-reporting: the `anyOf` / `containsAny` condition forms
are decoded too (Prowler reads only `equals`, so an alert listing several operations
under one `anyOf` would read as covering nothing), and operation names are compared
case-insensitively.
"""

import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from alert_routing import (  # noqa: E402
    add_referenced_groups,
    collect_action_groups,
    collect_processing_rules,
    matching_processing_rules,
    route,
    tri_state,
)
from arm_rest import arm_rest_client  # noqa: E402
from azure_common import (  # noqa: E402
    NOT_REGISTERED,
    REGISTRATION_UNKNOWN,
    Collector,
    arm_client_kwargs,
    bad_read_scope_exit,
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
from azure_rest import target_subscription_scope
from resource_exclusions import ResourceExclusions  # noqa: E402

logger = logging.getLogger("azure_activity_log_alerts")

# The ARM condition field an operation alert keys on.
OPERATION_NAME_FIELD = "operationname"
CATEGORY_FIELD = "category"
INCIDENT_TYPE_FIELD = "properties.incidenttype"

# The control-plane operations Prowler has a dedicated check for, keyed by what the
# alert is FOR so the coverage map reads as evidence. Some keys map to two operations
# because Azure kept a classic namespace alongside the ARM one; either counts, as
# monitor_alert_delete_nsg reads it.
MONITORED_OPERATIONS = {
    # monitor_alert_create_update_nsg
    "create_update_network_security_group": ("Microsoft.Network/networkSecurityGroups/write",),
    # monitor_alert_delete_nsg
    "delete_network_security_group": (
        "Microsoft.Network/networkSecurityGroups/delete",
        "Microsoft.ClassicNetwork/networkSecurityGroups/delete",
    ),
    # CIS Azure "Create or Update Network Security Group Rule" / its delete twin.
    # Prowler master folded these into the NSG checks; kept separate because an
    # NSG-scoped alert does NOT fire on a rule edit, so folding overstates coverage.
    "create_update_network_security_group_rule": (
        "Microsoft.Network/networkSecurityGroups/securityRules/write",
    ),
    "delete_network_security_group_rule": (
        "Microsoft.Network/networkSecurityGroups/securityRules/delete",
    ),
    # monitor_alert_create_update_public_ip_address_rule / ..._delete_...
    "create_update_public_ip_address": ("Microsoft.Network/publicIPAddresses/write",),
    "delete_public_ip_address": ("Microsoft.Network/publicIPAddresses/delete",),
    # monitor_alert_create_policy_assignment / monitor_alert_delete_policy_assignment
    "create_update_policy_assignment": ("Microsoft.Authorization/policyAssignments/write",),
    "delete_policy_assignment": ("Microsoft.Authorization/policyAssignments/delete",),
    # monitor_alert_create_update_sqlserver_fr / monitor_alert_delete_sqlserver_fr
    "create_update_sql_server_firewall_rule": ("Microsoft.Sql/servers/firewallRules/write",),
    "delete_sql_server_firewall_rule": ("Microsoft.Sql/servers/firewallRules/delete",),
    # monitor_alert_create_update_security_solution / ..._delete_...
    "create_update_security_solution": ("Microsoft.Security/securitySolutions/write",),
    "delete_security_solution": ("Microsoft.Security/securitySolutions/delete",),
}

# App Service deployment and configuration changes, kept out of the CIS map so its totals do not move.
CHANGE_OPERATIONS = {
    "create_update_web_app": ("Microsoft.Web/sites/write", "Microsoft.Web/sites/slots/write"),
    "update_web_app_configuration": ("Microsoft.Web/sites/config/write", "Microsoft.Web/sites/slots/config/write"),
    "deploy_web_app": ("Microsoft.Web/sites/deployments/write", "Microsoft.Web/sites/slots/deployments/write"),
    "swap_web_app_slots": (
        "Microsoft.Web/sites/slotsswap/action",
        "Microsoft.Web/sites/slots/slotsswap/action",
    ),
}

# Changes that would let protected (immutable) log storage be altered or removed, kept out of the CIS map so its
# totals do not move. An activity log alert with no outcome filter fires on the attempt whatever its outcome, so a
# denied attempt is seen too; one that filters on status, subStatus or level might not be, so it counts only as possible.
LOG_STORAGE_PROTECTION_OPERATIONS = {
    "delete_immutability_policy": (
        "Microsoft.Storage/storageAccounts/blobServices/containers/immutabilityPolicies/delete",),
    "change_immutability_policy": (
        "Microsoft.Storage/storageAccounts/blobServices/containers/immutabilityPolicies/write",),
    "clear_legal_hold": ("Microsoft.Storage/storageAccounts/blobServices/containers/clearLegalHold/action",),
    "delete_blob_container": ("Microsoft.Storage/storageAccounts/blobServices/containers/delete",),
    "delete_storage_account": ("Microsoft.Storage/storageAccounts/delete",),
}

# monitor_alert_service_health_exists is not an operationName alert: it needs BOTH
# category == ServiceHealth and properties.incidentType == Incident on one rule.
# Condition fields that narrow an alert to some outcomes of an operation (Succeeded, Failed, an error level).
OUTCOME_FIELDS = ("status", "substatus", "level")
RESOURCE_ID_FIELD = "resourceid"
# Operations on the storage account itself: an alert scoped or filtered below the account (a blob service or
# container) never sees them.
ACCOUNT_LEVEL_PROTECTION_OPERATIONS = frozenset({"delete_storage_account"})
SERVICE_HEALTH_CATEGORY = "servicehealth"
SERVICE_HEALTH_INCIDENT_TYPE = "incident"
KINDS = ("activity_log_alert", "action_group", "processing_rule")


# --- projection: the only code that touches an azure-mgmt model ---

def project_leaf_condition(condition) -> dict:
    """Read one `AlertRuleLeafCondition` (an `any_of` member) into a flat dict."""
    return {
        "field": model_attr(condition, "field"),
        "equals": model_attr(condition, "equals"),
        "contains_any": model_attr(condition, "contains_any"),
    }


def project_condition(condition) -> dict:
    """Read one `AlertRuleAnyOfOrLeafCondition` into a flat dict.

    Three mutually exclusive forms: `field` + `equals`, `field` + `contains_any`, or an
    `any_of` group. Prowler keeps only the first; all three are carried so the coverage
    decoder cannot miss an alert that used the others.
    """
    return {
        "field": model_attr(condition, "field"),
        "equals": model_attr(condition, "equals"),
        "contains_any": model_attr(condition, "contains_any"),
        "any_of": [
            project_leaf_condition(leaf) for leaf in (model_attr(condition, "any_of") or [])
        ],
    }


def project_activity_log_alert(alert) -> dict:
    """Read an `ActivityLogAlertResource` model's attributes into a flat dict.

    This API version is msrest-generated and FLATTENS `properties.*` onto the model
    (`enabled` maps to `properties.enabled`), per the installed SDK's `_attribute_map`.
    """
    condition = model_attr(alert, "condition")
    actions = model_attr(alert, "actions")
    return {
        "id": model_attr(alert, "id"),
        "name": model_attr(alert, "name"),
        "location": model_attr(alert, "location"),
        "enabled": model_attr(alert, "enabled"),
        "description": model_attr(alert, "description"),
        "scopes": model_attr(alert, "scopes"),
        "condition": {
            "all_of": [
                project_condition(c) for c in (model_attr(condition, "all_of") or [])
            ],
        },
        "action_groups": [
            model_attr(group, "action_group_id")
            for group in (model_attr(actions, "action_groups") or [])
        ],
    }


# --- pure transforms (flat snake_case dicts in, evidence records out) ---

def _condition_values(condition: dict, field: str) -> set[str]:
    """Every value one projected condition matches for `field`, case-folded.

    Decodes all three ARM forms. ARM echoes an operation name back in whatever case it
    was written in, so Prowler's exact `==` reports a correctly-configured alert as
    missing when the operator typed it lowercase.
    """
    values: set[str] = set()
    for entry in (condition, *(condition.get("any_of") or [])):
        if str(entry.get("field") or "").strip().lower() != field:
            continue
        if entry.get("equals"):
            values.add(str(entry["equals"]).strip().lower())
        for value in entry.get("contains_any") or []:
            values.add(str(value).strip().lower())
    return values


def alert_operation_names(alert: dict) -> list[str]:
    """The operationName values one alert fires on, sorted and case-folded."""
    conditions = ((alert.get("condition") or {}).get("all_of")) or []
    names: set[str] = set()
    for condition in conditions:
        names |= _condition_values(condition, OPERATION_NAME_FIELD)
    return sorted(names)


def outcome_filters(alert: dict) -> list[str]:
    """The outcome fields (status, subStatus, level) one alert's conditions filter on, case-folded."""
    conditions = ((alert.get("condition") or {}).get("all_of")) or []
    found = set()
    for condition in conditions:
        for entry in (condition, *(condition.get("any_of") or [])):
            field = str(entry.get("field") or "").strip().lower()
            if field in OUTCOME_FIELDS:
                found.add(field)
    return sorted(found)


def scoped_below_storage_account(alert: dict) -> bool:
    """True when every scope, or a resourceId condition, narrows the alert to a blob service or container, so it can't
    see an operation on the storage account itself."""
    scopes = [str(s) for s in alert.get("scopes") or [] if s]
    below = lambda rid: "/providers/microsoft.storage/storageaccounts/" in rid.lower() and "/blobservices" in rid.lower()  # noqa: E731
    if scopes and all(below(s) for s in scopes):
        return True
    conditions = ((alert.get("condition") or {}).get("all_of")) or []
    ids = set()
    for condition in conditions:
        ids |= _condition_values(condition, RESOURCE_ID_FIELD)
    return bool(ids) and all(below(i) for i in ids)


def is_service_health_alert(alert: dict) -> bool:
    """Prowler's monitor_alert_service_health_exists predicate.

    Needs BOTH conditions on the same rule: category == ServiceHealth and
    properties.incidentType == Incident. Category alone also fires on maintenance and
    advisory notices.
    """
    conditions = ((alert.get("condition") or {}).get("all_of")) or []
    categories: set[str] = set()
    incident_types: set[str] = set()
    for condition in conditions:
        categories |= _condition_values(condition, CATEGORY_FIELD)
        incident_types |= _condition_values(condition, INCIDENT_TYPE_FIELD)
    return (
        SERVICE_HEALTH_CATEGORY in categories
        and SERVICE_HEALTH_INCIDENT_TYPE in incident_types
    )


def alert_record(alert: dict) -> dict:
    """Normalize one projected alert rule into an evidence record.

    `enabled` is coerced: ARM omits it on a rule created disabled, and a falsy value
    means the rule covers nothing — a disabled rule never fires.
    """
    resource_id = alert.get("id")
    enabled = bool(alert.get("enabled") or False)
    operations = alert_operation_names(alert)
    return {
        "id": resource_id,
        "name": alert.get("name"),
        "location": alert.get("location"),
        "resource_group": resource_group_from_id(resource_id),
        "enabled": enabled,
        "description": alert.get("description"),
        "scopes": alert.get("scopes") or [],
        "condition": {"all_of": (alert.get("condition") or {}).get("all_of") or []},
        "action_groups": [group for group in (alert.get("action_groups") or []) if group],
        # Decoded so downstream need not re-implement ARM's condition grammar. Only
        # an ENABLED rule contributes coverage.
        "monitored_operations": operations if enabled else [],
        "service_health_alert": enabled and is_service_health_alert(alert),
        # For the log storage protection map: outcome filters that could skip a denied attempt, and a scope too narrow
        # to see the storage account itself.
        "outcome_filters": outcome_filters(alert),
        "scoped_below_storage_account": scoped_below_storage_account(alert),
    }


def operation_coverage(alerts: list[dict], operations_map=MONITORED_OPERATIONS) -> dict:
    """Which operations in `operations_map` at least one of `alerts` fires on."""
    covered = {name for alert in alerts for name in alert["monitored_operations"]}
    return {
        key: any(operation.lower() in covered for operation in operations)
        for key, operations in operations_map.items()
    }


def with_routing(alert: dict, groups: dict, processing_rules: list[dict] | None) -> dict:
    return {**alert, **route(alert["enabled"], alert["action_groups"], alert["scopes"], groups, processing_rules)}


ALERT_FIELDS = (
    "total_activity_log_alerts", "enabled_alerts", "disabled_alerts", "alerts_with_action_groups",
    "alerts_without_action_groups", "monitored_operation_coverage", "monitored_operations_covered",
    "monitored_operation_percentage", "all_monitored_operations_covered",
    "uncovered_monitored_operations", "service_health_alert_configured",
    "alerts_routing_to_enabled_receiver", "alerts_routing_unknown", "alerts_suppressed",
    "alerts_possibly_suppressed", "alerts_reaching_human", "alerts_reaching_human_unknown",
    "monitored_operation_coverage_reaching_human", "change_operation_coverage",
    "change_operations_covered", "change_operations_possibly_covered",
    "all_change_operations_covered", "uncovered_change_operations",
    "log_storage_protection_operations_covered", "log_storage_protection_operations_possibly_covered",
    "all_log_storage_protection_operations_covered", "uncovered_log_storage_protection_operations",
)


SUPPRESSION_FIELDS = (
    "alerts_suppressed", "alerts_possibly_suppressed", "alerts_reaching_human",
    "monitored_operation_coverage_reaching_human", "change_operation_coverage", "change_operations_covered",
    "change_operations_possibly_covered", "all_change_operations_covered", "uncovered_change_operations",
)


def summarize(alerts: list[dict] | None, read: dict | None = None) -> dict:
    """Coverage of the monitored operations is the headline, not the alert count.

    None (the alert list was not read) gives null for every count, coverage map and verdict built from it.
    read["processing_rules"] False (that list was not read) gives null for what depends on suppression."""
    read = read or {}
    if alerts is None:
        return {**alert_summary([], {**read, "activity_log_alerts": False}), **dict.fromkeys(ALERT_FIELDS)}
    summary = alert_summary(alerts, read)
    if read.get("processing_rules") is False:
        summary.update(dict.fromkeys(SUPPRESSION_FIELDS))
    return summary


def protection_coverage(alerts: list[dict], read: dict | None = None) -> dict:
    """Per log storage protection change: True if an alert that reaches a person fires on every attempt at it, None if
    only one that might, False if none does.

    An alert filtered on an outcome (status, subStatus, level) may skip a denied attempt, so it counts only as possible.
    One scoped below the storage account gets no credit for deleting the account. With the alert list unread, every
    change is unknown; with the action groups or processing (suppression) rules unread, a sure match is only possible.
    """
    read = read or {}
    if read.get("activity_log_alerts") is False:
        return {key: None for key in LOG_STORAGE_PROTECTION_OPERATIONS}
    routing_known = read.get("action_groups", True) is not False and read.get("processing_rules", True) is not False
    result = {}
    for key, operations in LOG_STORAGE_PROTECTION_OPERATIONS.items():
        wanted = {o.lower() for o in operations}
        sure = maybe = False
        for a in alerts:
            if not a.get("enabled") or a.get("reaches_human") is False or not wanted & set(a["monitored_operations"]):
                continue
            if key in ACCOUNT_LEVEL_PROTECTION_OPERATIONS and a.get("scoped_below_storage_account"):
                continue
            if a.get("reaches_human") is True and not a.get("outcome_filters") and routing_known:
                sure = True
            else:
                maybe = True
        result[key] = True if sure else None if maybe else False
    return result


def alert_summary(alerts: list[dict], read: dict | None = None) -> dict:
    coverage = operation_coverage(alerts)
    covered = sum(1 for is_covered in coverage.values() if is_covered)
    total_monitored = len(MONITORED_OPERATIONS)
    enabled = [alert for alert in alerts if alert["enabled"]]
    return {
        "total_activity_log_alerts": len(alerts),
        "enabled_alerts": len(enabled),
        "disabled_alerts": len(alerts) - len(enabled),
        "alerts_with_action_groups": sum(1 for alert in alerts if alert["action_groups"]),
        "alerts_without_action_groups": sum(
            1 for alert in alerts if not alert["action_groups"]
        ),
        "monitored_operation_coverage": coverage,
        "monitored_operations_covered": covered,
        "monitored_operations_total": total_monitored,
        "monitored_operation_percentage": coverage_percentage(covered, total_monitored),
        "all_monitored_operations_covered": covered == total_monitored,
        "uncovered_monitored_operations": sorted(
            key for key, is_covered in coverage.items() if not is_covered
        ),
        "service_health_alert_configured": any(alert["service_health_alert"] for alert in alerts),
        **routing_summary(alerts, read),
    }


def coverage_reaching_human(alerts: list[dict], operations_map: dict) -> dict:
    """Per operation: True if an alert that reaches a person covers it, None if only one that might, else False."""
    sure = operation_coverage([a for a in alerts if a.get("reaches_human") is True], operations_map)
    maybe = operation_coverage([a for a in alerts if a.get("enabled") and a.get("reaches_human") is None], operations_map)
    return {key: True if sure[key] else None if maybe[key] else False for key in operations_map}


def routing_summary(alerts: list[dict], read: dict | None = None) -> dict:
    """Coverage again, counting only alerts that reach a person, plus the App Service and log storage protection maps."""
    enabled = [a for a in alerts if a.get("enabled")]
    change = coverage_reaching_human(alerts, CHANGE_OPERATIONS)
    protection = protection_coverage(alerts, read)
    protection_unread = (read or {}).get("activity_log_alerts") is False
    return {
        "alerts_routing_to_enabled_receiver": sum(1 for a in enabled if a.get("routes_to_enabled_receiver") is True),
        "alerts_routing_unknown": sum(1 for a in enabled if a.get("routes_to_enabled_receiver") is None),
        "alerts_suppressed": sum(1 for a in enabled if a.get("suppressed") is True),
        "alerts_possibly_suppressed": sum(1 for a in enabled if a.get("suppressed") is None),
        "alerts_reaching_human": sum(1 for a in enabled if a.get("reaches_human") is True),
        "alerts_reaching_human_unknown": sum(1 for a in enabled if a.get("reaches_human") is None),
        "monitored_operation_coverage_reaching_human": coverage_reaching_human(alerts, MONITORED_OPERATIONS),
        "change_operation_coverage": change,
        "change_operations_covered": sum(1 for v in change.values() if v is True),
        "change_operations_possibly_covered": sum(1 for v in change.values() if v is None),
        "change_operations_total": len(CHANGE_OPERATIONS),
        "all_change_operations_covered": tri_state(change.values()),
        "uncovered_change_operations": sorted(k for k, v in change.items() if v is False),
        # With the alert list unread nothing is known: the map reads null for every change and the counts are null.
        "log_storage_protection_coverage": protection,
        "log_storage_protection_operations_covered":
            None if protection_unread else sum(1 for v in protection.values() if v is True),
        "log_storage_protection_operations_possibly_covered":
            None if protection_unread else sum(1 for v in protection.values() if v is None),
        "log_storage_protection_operations_total": len(LOG_STORAGE_PROTECTION_OPERATIONS),
        "all_log_storage_protection_operations_covered": None if protection_unread else tri_state(protection.values()),
        "uncovered_log_storage_protection_operations":
            None if protection_unread else sorted(k for k, v in protection.items() if v is False),
    }


# --- collection (lazy azure imports) ---

def collect_activity_log_alerts(subscription_id, cred, collector: Collector) -> list[dict] | None:
    """One activity_log_alerts.list_by_subscription_id() call; None when it couldn't be read."""
    from azure.mgmt.monitor import MonitorManagementClient

    def _client():
        return MonitorManagementClient(credential=cred, subscription_id=subscription_id, **arm_client_kwargs())

    client = collector.guard("monitor.MonitorManagementClient (init)", _client)
    if client is None:
        return None

    def _list():
        # ItemPaged: the SDK follows nextLink itself.
        return [
            alert_record(project_activity_log_alert(a))
            for a in client.activity_log_alerts.list_by_subscription_id()
        ]

    alerts = collector.guard("monitor.activity_log_alerts.list_by_subscription_id", _list)
    return None if alerts is None else sorted(alerts, key=lambda r: r.get("id") or "")


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    # The azure-* SDKs log every request header at INFO; warnings still get through.
    logging.getLogger("azure").setLevel(logging.WARNING)
    load_dotenv()
    outside_scope = []

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    collector = Collector(logger)

    if not read_scope_ok(collector):
        return bad_read_scope_exit(collector, output_dir, "azure_activity_log_alerts")
    strict = target_subscription_scope() is not None
    sub = resolve_subscription(collector)
    subscription_id = sub["subscription_id"]
    cred = collector.guard("azure.identity.DefaultAzureCredential", credential)

    alerts: list[dict] = []
    alerts_read = False
    group_records: list[dict] = []
    processing_rules: list[dict] = []
    exclusions = ResourceExclusions.from_env()
    excluded: list[dict] = []
    excluded_processing: list[dict] = []
    registration = REGISTRATION_UNKNOWN
    alerts_mgmt = REGISTRATION_UNKNOWN
    read = {"activity_log_alerts": False, "action_groups": False, "processing_rules": False}
    if subscription_id and cred is not None:
        # ARM returns an empty list, not an error, for an unregistered provider.
        registration = provider_registration_status(
            collector, subscription_id, cred, "Microsoft.Insights"
        )
        if registration == NOT_REGISTERED:
            logger.warning(
                "Microsoft.Insights is not registered on subscription %s — no "
                "activity log alerts can exist; reporting status not_registered",
                subscription_id,
            )
        listed = collect_activity_log_alerts(subscription_id, cred, collector)
        read["activity_log_alerts"] = alerts_read = listed is not None
        alerts, excluded = exclusions.split(listed or [], "activity_log_alert")
        alerts_mgmt = provider_registration_status(collector, subscription_id, cred, "Microsoft.AlertsManagement")
        rest = collector.guard("arm_rest.ARMPipelineClient (init)", lambda: arm_rest_client(cred))
        if rest is not None:
            # An unregistered provider has none to read.
            read["action_groups"] = registration == NOT_REGISTERED
            read["processing_rules"] = alerts_mgmt == NOT_REGISTERED
            if registration != NOT_REGISTERED:
                groups = collector.guard(
                    "Microsoft.Insights/actionGroups list", lambda: collect_action_groups(rest, subscription_id)
                )
                group_records = groups["groups"] if groups else []
                read["action_groups"] = groups is not None
            if alerts_mgmt != NOT_REGISTERED:
                apr = collector.guard(
                    "Microsoft.AlertsManagement/actionRules list",
                    lambda: collect_processing_rules(rest, subscription_id, datetime.now(timezone.utc)),
                )
                processing_rules = apr["rules"] if apr else []
                read["processing_rules"] = apr is not None
            by_id = {(g["id"] or "").lower(): g for g in group_records}
            # Other subscriptions' groups are read only for in-scope alerts' routes and in-scope processing rules.
            in_scope_processing, excluded_processing = exclusions.split(processing_rules, "processing_rule")
            referenced = [g for a in alerts for g in a["action_groups"]]
            referenced += [g for a in alerts for m in matching_processing_rules(a["scopes"], processing_rules)
                           for g in m["rule"]["added_action_group_ids"]]
            referenced += [g for p in in_scope_processing for g in p["added_action_group_ids"]]
            if strict:
                prefix = f"/subscriptions/{subscription_id}/".lower()
                outside_scope = sorted({g for g in referenced if not g.lower().startswith(prefix)})
                referenced = [g for g in referenced if g.lower().startswith(prefix)]
            add_referenced_groups(rest, referenced, by_id, collector)
            alerts = [with_routing(a, by_id, processing_rules if read["processing_rules"] else None) for a in alerts]
            processing_rules = in_scope_processing
    elif not subscription_id:
        collector.record(
            "resolve_subscription",
            RuntimeError(
                "no subscription id (set AZURE_SUBSCRIPTION_ID or configure an "
                "ambient Azure credential that can list subscriptions)"
            ),
        )

    # Routing is resolved against every group and processing rule first, so an in-scope alert keeps its verdict.
    exclusions.record_invalid(collector)
    group_records, excluded_groups = exclusions.split(group_records, "action_group")
    excluded += excluded_groups + excluded_processing
    if not all(read.values()):
        exclusions.mark_unread()
    exclusions.warn_unmatched(logger)
    counts = exclusions.summary(excluded, KINDS, {"activity_log_alerts": len(alerts), "action_groups": len(group_records),
                                                  "processing_rules": len(processing_rules)})
    for name, ok in read.items():  # unknown, not none, when that list wasn't read
        if not ok:
            counts.update({f"excluded_{name}": None, f"in_scope_{name}": None})

    evidence = build_payload(
        subscription_id=subscription_id,
        subscription_source=sub["subscription_source"],
        collector=collector,
        results={
            **({"read_scope":"target_subscription", "outside_read_scope_action_group_ids":outside_scope} if strict else {}),
            "activity_log_alerts": alerts,
            # Emitted so the evidence carries the list it is judged against.
            "monitored_operations": {
                key: list(operations) for key, operations in MONITORED_OPERATIONS.items()
            },
            "change_operations": {
                key: list(operations) for key, operations in CHANGE_OPERATIONS.items()
            },
            "log_storage_protection_operations": {
                key: list(operations) for key, operations in LOG_STORAGE_PROTECTION_OPERATIONS.items()
            },
            "action_groups": sorted(group_records, key=lambda g: (g["id"] or "").lower()),
            "processing_rules": sorted(processing_rules, key=lambda p: (p["id"] or "").lower()),
            "provider_registration_status": registration,
            "alerts_management_registration_status": alerts_mgmt,
            "excluded": excluded,
        },
        summary={
            **summarize(alerts if alerts_read else None, read),
            "provider_registration_status": registration,
            **counts,
        },
    )

    filename = (
        f"azure_activity_log_alerts_{sanitize_for_filename(subscription_id or 'unknown')}.json"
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
