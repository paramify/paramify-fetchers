#!/usr/bin/env python3
"""Azure Monitor metric, log search and smart detector alert rules, and whether each reaches an enabled receiver."""

import json
import logging
import os
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from azure_common import (  # noqa: E402
    NOT_REGISTERED,
    REGISTRATION_UNKNOWN,
    Collector,
    bad_read_scope_exit,
    build_payload,
    classify_failure_code,
    coverage_percentage,
    credential,
    failure_reason,
    provider_registration_status,
    read_scope_ok,
    resolve_subscription,
    sanitize_for_filename,
    write_evidence,
    report_failure,
)
from alert_routing import (  # noqa: E402
    _tri,
    add_referenced_groups,
    collect_action_groups,
    collect_processing_rules,
    matching_processing_rules,
    route,
    tri_state,
)
from arm_rest import arm_rest_client, list_all  # noqa: E402
from azure_rest import target_subscription_scope
from resource_exclusions import ResourceExclusions  # noqa: E402

logger = logging.getLogger("azure_alert_rules")

METRIC_ALERT_API = "2018-03-01"
LOG_ALERT_API = "2023-12-01"
SMART_DETECTOR_API = "2021-04-01"

RULE_METRIC = "metric"
RULE_LOG_SEARCH = "log_search"
RULE_SMART_DETECTOR = "smart_detector"

# Read by REST: 6.0.2 drops nextLink on metric alerts, defaults log alerts to the 2018 schema, and has no smart detector op.
SOURCES = (
    (RULE_METRIC, "Microsoft.Insights", "Microsoft.Insights/metricAlerts", METRIC_ALERT_API),
    (RULE_LOG_SEARCH, "Microsoft.Insights", "Microsoft.Insights/scheduledQueryRules", LOG_ALERT_API),
    (RULE_SMART_DETECTOR, "Microsoft.AlertsManagement", "microsoft.alertsManagement/smartDetectorAlertRules", SMART_DETECTOR_API),
)

AVAILABILITY = "availability"
RATE_LIMIT = "rate limit"
# The patterns of azure_availability_alert_routed and azure_rate_limit_alert_routed, matched on a value's JSON text as they are.
WATCHED_CONDITIONS = {
    AVAILABILITY: {
        "metricName": r'"[^"]*(?:[Aa]vailability|[Hh]ealth[Cc]heck[Ss]tatus|[Oo]rigin[Hh]ealth[Pp]ercentage|[Hh]ealthy[Hh]ost[Cc]ount)[^"]*"',
        "query": r'"(?:[^"\\]|\\.)*?[Aa]vailability[Rr]esults',
    },
    RATE_LIMIT: {
        "metricName": r'"[^"]*(?:[Ww]eb[Aa]pplication[Ff]irewall[Rr]equest[Cc]ount|[Aa]zwaf[Cc]ustom[Rr]ule|[Rr]ate[Ll]imit|[Tt]hrottl)[^"]*"',
        "query": r'"(?:[^"\\]|\\.)*?(?:[Rr]ate[ _-]?[Ll]imit|[Tt]hrottl|(?<![0-9])429(?![0-9])|[Ww]eb[Aa]pplication[Ff]irewall[Ll]og|AGWFirewallLogs|[Aa]pplication[Gg]ateway[Ff]irewall[Ll]og)',
    },
}
WEBTEST_KIND = "Microsoft.Azure.Monitor.WebtestLocationAvailabilityCriteria"


# --- pure transforms ---

def _severity(value):
    text = str(value if value is not None else "").strip()
    if text.lower().startswith("sev"):
        text = text[3:]
    return int(text) if text.isdigit() else None


def metric_rule(raw: dict) -> dict:
    props = raw.get("properties") or {}
    criteria = props.get("criteria") or {}
    return {
        "rule_type": RULE_METRIC,
        "kind": criteria.get("odata.type"),
        "enabled": props.get("enabled") is True,
        "severity": _severity(props.get("severity")),
        "scopes": props.get("scopes") or [],
        "description": props.get("description"),
        "evaluation_frequency": props.get("evaluationFrequency"),
        "condition": [
            {k: c.get(k) for k in ("name", "metricNamespace", "metricName", "operator", "threshold", "timeAggregation", "criterionType")}
            for c in criteria.get("allOf") or []
        ],
        "action_group_ids": [a.get("actionGroupId") for a in props.get("actions") or [] if a.get("actionGroupId")],
        "mute_actions_duration": None,
        "is_alerting_rule": True,
    }


def log_search_rule(raw: dict) -> dict:
    props = raw.get("properties") or {}
    kind = raw.get("kind") or "LogAlert"
    return {
        "rule_type": RULE_LOG_SEARCH,
        "kind": kind,
        "enabled": props.get("enabled") is True,
        "severity": _severity(props.get("severity")),
        "scopes": props.get("scopes") or [],
        "description": props.get("description") or props.get("displayName"),
        "evaluation_frequency": props.get("evaluationFrequency"),
        "condition": [
            {k: c.get(k) for k in ("query", "timeAggregation", "operator", "threshold")}
            for c in (props.get("criteria") or {}).get("allOf") or []
        ],
        "action_group_ids": [g for g in (props.get("actions") or {}).get("actionGroups") or [] if g],
        "mute_actions_duration": props.get("muteActionsDuration"),
        # LogToMetric rules publish a metric and never notify.
        "is_alerting_rule": kind != "LogToMetric",
    }


def smart_detector_rule(raw: dict) -> dict:
    props = raw.get("properties") or {}
    return {
        "rule_type": RULE_SMART_DETECTOR,
        "kind": (props.get("detector") or {}).get("id"),
        "enabled": str(props.get("state") or "").lower() == "enabled",
        "severity": _severity(props.get("severity")),
        "scopes": props.get("scope") or [],
        "description": props.get("description"),
        "evaluation_frequency": props.get("frequency"),
        "condition": [],
        "action_group_ids": [g for g in (props.get("actionGroups") or {}).get("groupIds") or [] if g],
        "mute_actions_duration": (props.get("throttling") or {}).get("duration"),
        "is_alerting_rule": True,
    }


PROJECT = {RULE_METRIC: metric_rule, RULE_LOG_SEARCH: log_search_rule, RULE_SMART_DETECTOR: smart_detector_rule}


def rule_record(rule_type: str, raw: dict, groups: dict, processing_rules: list[dict] | None) -> dict:
    rule = {"id": raw.get("id"), "name": raw.get("name"), **PROJECT[rule_type](raw)}
    return {**rule, **route(rule["enabled"], rule["action_group_ids"], rule["scopes"], groups, processing_rules)}


def _count(rules: list[dict], field: str, value) -> int:
    return sum(1 for r in rules if r[field] is value)


# Counts and verdicts that read suppression; null when the processing rule list was not read.
SUPPRESSION_FIELDS = (
    "enabled_rules_suppressed", "enabled_rules_possibly_suppressed", "enabled_rules_reaching_human",
    "enabled_rules_reaching_human_unknown", "enabled_rules_not_reaching_human", "reaching_human_percentage",
    "all_enabled_rules_reach_human", "suppressing_processing_rules_active", "processing_rules",
    "enabled_rules_without_action_groups",
)


def summarize(rules: list[dict], groups: list[dict], processing_rules: list[dict], processing_rules_read: bool = True) -> dict:
    """Unknown (null) verdicts are counted apart, never folded into "no".

    processing_rules_read=False (that list was not read) gives null for what depends on suppression."""
    summary = _summarize(rules, groups, processing_rules)
    if not processing_rules_read:
        summary.update(dict.fromkeys(SUPPRESSION_FIELDS))
    return summary


def _summarize(rules: list[dict], groups: list[dict], processing_rules: list[dict]) -> dict:
    alerting = [r for r in rules if r["is_alerting_rule"]]
    enabled = [r for r in alerting if r["enabled"]]
    reaching = _count(enabled, "reaches_human", True)
    by_type = Counter(r["rule_type"] for r in rules)
    return {
        "total_alert_rules": len(rules),
        "rules_by_type": {t: by_type[t] for t in sorted(by_type)},
        "alerting_rules": len(alerting),
        "enabled_alerting_rules": len(enabled),
        "disabled_alerting_rules": len(alerting) - len(enabled),
        "enabled_rules_without_action_groups": sum(1 for r in enabled if not r["resolved_action_groups"]),
        "enabled_rules_routing_to_enabled_receiver": _count(enabled, "routes_to_enabled_receiver", True),
        "enabled_rules_routing_unknown": _count(enabled, "routes_to_enabled_receiver", None),
        "enabled_rules_routing_to_person": _count(enabled, "routes_to_person", True),
        "enabled_rules_suppressed": _count(enabled, "suppressed", True),
        "enabled_rules_possibly_suppressed": _count(enabled, "suppressed", None),
        "enabled_rules_reaching_human": reaching,
        "enabled_rules_reaching_human_unknown": _count(enabled, "reaches_human", None),
        "enabled_rules_not_reaching_human": _count(enabled, "reaches_human", False),
        "reaching_human_percentage": coverage_percentage(reaching, len(enabled)),
        "all_enabled_rules_reach_human": tri_state(r["reaches_human"] for r in enabled) if enabled else False,
        "log_search_rules_enabled": sum(1 for r in enabled if r["rule_type"] == RULE_LOG_SEARCH),
        "action_groups": len(groups),
        "deliverable_action_groups": sum(1 for g in groups if g["deliverable"]),
        "action_groups_notifying_people": sum(1 for g in groups if g["notifies_people"]),
        "processing_rules": len(processing_rules),
        "suppressing_processing_rules_active": sum(
            1 for p in processing_rules if p["suppresses_notifications"] and p["active_now"] is not False
        ),
    }


def watches(rule: dict) -> list[str]:
    """Which of availability and rate limits the rule alerts on; it can be both."""
    return [
        watched for watched, patterns in WATCHED_CONDITIONS.items()
        if (watched == AVAILABILITY and rule["kind"] == WEBTEST_KIND)
        or any(re.match(p, json.dumps(c.get(field))) for c in rule["condition"] for field, p in patterns.items())
    ]


def not_working_reasons(rule: dict) -> list[str]:
    # A disabled rule's own routing verdict is always False, so its groups are judged as if it were enabled.
    routes = _tri(rule["resolved_action_groups"], lambda g: g["deliverable"])
    reasons = {
        "disabled": not rule["enabled"],
        "not routed to an enabled receiver": routes is False,
        "routing not known": routes is None,
        "suppressed": rule["suppressed"] is True,
        "suppression not known": rule["suppressed"] is None,
    }
    return [reason for reason, applies in reasons.items() if applies]


def summarize_watched_alerts(rules: list[dict], read: dict) -> dict:
    """Availability and rate-limit alerts, and those that don't work; null where a list the field needs was not read."""
    alerts = [{"id": r["id"], "name": r["name"], "watches": watches(r), "reasons": not_working_reasons(r)} for r in rules]
    not_working = [a for a in alerts if a["watches"] and a["reasons"]]

    def count(watched, only_working=False):
        return sum(1 for a in alerts if watched in a["watches"] and not (only_working and a["reasons"]))

    judged = all(read.values())
    return {
        "availability_alerts": count(AVAILABILITY) if read["alert_rules"] else None,
        "availability_alerts_working": count(AVAILABILITY, only_working=True) if judged else None,
        "rate_limit_alerts": count(RATE_LIMIT) if read["alert_rules"] else None,
        "rate_limit_alerts_working": count(RATE_LIMIT, only_working=True) if judged else None,
        "availability_rate_limit_alerts_not_working": len(not_working) if judged else None,
        "availability_rate_limit_alerts_not_working_list": not_working if judged else None,
    }


# --- collection ---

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
    now = datetime.now(timezone.utc)

    if not read_scope_ok(collector):
        return bad_read_scope_exit(collector, output_dir, "azure_alert_rules")
    strict = target_subscription_scope() is not None
    sub = resolve_subscription(collector)
    subscription_id = sub["subscription_id"]
    cred = collector.guard("azure.identity.DefaultAzureCredential", credential)

    rules: list[dict] = []
    group_records: list[dict] = []
    processing_rules: list[dict] = []
    pages: dict = {}
    exclusions = ResourceExclusions.from_env()
    excluded: list[dict] = []
    excluded_processing: list[dict] = []
    unread = True
    read = dict.fromkeys(("alert_rules", "action_groups", "processing_rules"), False)
    registration = {ns: REGISTRATION_UNKNOWN for ns in ("Microsoft.Insights", "Microsoft.AlertsManagement")}
    if subscription_id and cred is not None:
        for ns in registration:
            registration[ns] = provider_registration_status(collector, subscription_id, cred, ns)
        rest = collector.guard("arm_rest.ARMPipelineClient (init)", lambda: arm_rest_client(cred))
        insights = registration["Microsoft.Insights"] != NOT_REGISTERED
        raw_rules: list[tuple[str, dict]] = []
        if rest is not None:
            unread = False
            # An unregistered provider holds none, so its lists count as read.
            read = dict.fromkeys(read, True)
            for rule_type, ns, path, api in SOURCES:
                if registration[ns] == NOT_REGISTERED:
                    continue
                listed = collector.guard(
                    f"{path} list",
                    lambda path=path, api=api: list_all(
                        rest, f"/subscriptions/{subscription_id}/providers/{path}", api, require_value_array=True
                    ),
                )
                unread = unread or listed is None
                read["alert_rules"] = read["alert_rules"] and listed is not None
                if listed:
                    pages[rule_type] = listed["pages"]
                    raw_rules.extend((rule_type, r) for r in listed["items"])
            if insights:
                groups = collector.guard("Microsoft.Insights/actionGroups list", lambda: collect_action_groups(rest, subscription_id))
                group_records = groups["groups"] if groups else []
                unread = unread or groups is None
                read["action_groups"] = groups is not None
            # Registration state is provenance. An omitted action-rules read cannot establish no suppression.
            apr = collector.guard(
                "Microsoft.AlertsManagement/actionRules list",
                lambda: collect_processing_rules(rest, subscription_id, now),
            )
            processing_rules = apr["rules"] if apr else []
            unread = unread or apr is None
            read["processing_rules"] = apr is not None
            raw_rules, excluded = exclusions.split(
                raw_rules, "alert_rule", resource_id=lambda t: t[1].get("id"), location=lambda t: t[1].get("location"),
                resource_group=lambda t: None, name=lambda t: t[1].get("name"))
            in_scope_processing, excluded_processing = exclusions.split(processing_rules, "processing_rule")
            # Other subscriptions' groups are read only for in-scope rules' routes and in-scope processing rules.
            projected = [PROJECT[t](r) for t, r in raw_rules]
            referenced = [gid for p in projected for gid in p["action_group_ids"]]
            referenced += [gid for p in projected for m in matching_processing_rules(p["scopes"], processing_rules)
                           for gid in m["rule"]["added_action_group_ids"]]
            referenced += [gid for p in in_scope_processing for gid in p["added_action_group_ids"]]
            by_id = {(g["id"] or "").lower(): g for g in group_records}
            if strict:
                prefix = f"/subscriptions/{subscription_id}/".lower()
                outside_scope = sorted({g for g in referenced if not g.lower().startswith(prefix)})
                referenced = [g for g in referenced if g.lower().startswith(prefix)]
            add_referenced_groups(rest, referenced, by_id, collector)
            rules = [rule_record(t, r, by_id, processing_rules if read["processing_rules"] else None) for t, r in raw_rules]
            processing_rules = in_scope_processing
    elif not subscription_id:
        collector.record(
            "resolve_subscription",
            RuntimeError(
                "no subscription id (set AZURE_SUBSCRIPTION_ID or configure an "
                "ambient Azure credential that can list subscriptions)"
            ),
        )

    # Routing is resolved against every group and processing rule first, so an in-scope rule keeps its verdict.
    exclusions.record_invalid(collector)
    group_records, excluded_groups = exclusions.split(group_records, "action_group")
    excluded += excluded_groups + excluded_processing
    if unread:
        exclusions.mark_unread()
    exclusions.warn_unmatched(logger)

    rules.sort(key=lambda r: (r["id"] or "").lower())
    evidence = build_payload(
        subscription_id=subscription_id,
        subscription_source=sub["subscription_source"],
        collector=collector,
        results={
            **({"read_scope":"target_subscription", "outside_read_scope_action_group_ids":outside_scope} if strict else {}),
            "alert_rules": rules,
            "action_groups": sorted(group_records, key=lambda g: (g["id"] or "").lower()),
            "processing_rules": sorted(processing_rules, key=lambda p: (p["id"] or "").lower()),
            "pages_read": pages,
            "evaluated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "provider_registration_status": registration,
            "excluded": excluded,
        },
        summary={
            **summarize(rules, group_records, processing_rules, read["processing_rules"]),
            **summarize_watched_alerts(rules, read),
            "provider_registration_status": registration,
            **exclusions.summary(excluded, ("alert_rule", "action_group", "processing_rule"), {
                name: len(rows) if read[name] else None for name, rows in (
                    ("alert_rules", rules), ("action_groups", group_records), ("processing_rules", processing_rules))}),
        },
    )

    filename = f"azure_alert_rules_{sanitize_for_filename(subscription_id or 'unknown')}.json"
    path = write_evidence(output_dir, filename, evidence)
    if path:
        logger.info("Evidence saved to %s (%d rules)", path, len(rules))

    if not collector.ok:
        report_failure(failure_reason(collector.failures), classify_failure_code(collector.failures))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
