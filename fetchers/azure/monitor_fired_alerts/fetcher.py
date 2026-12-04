#!/usr/bin/env python3
"""Every Azure Monitor alert fired in the last 30 days, who acknowledged and closed it, and how often each alert rule fired."""

import logging
import re
import sys
from time import sleep
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from statistics import median

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from azure_common import (  # noqa: E402
    NOT_REGISTERED,
    Collector,
    arm_id_key,
    basename,
    provider_registration_status,
    sorted_counts,
)
from azure_rest import ArmError, parse_time, run_subscription  # noqa: E402
from resource_exclusions import ResourceExclusions  # noqa: E402
from scope_exclusions import excluded_item  # noqa: E402

NAME = "azure_monitor_fired_alerts"
logger = logging.getLogger(NAME)

ALERTS_API = "2019-05-05-preview"
# Azure keeps fired alerts for 30 days; the list defaults to 1 day when timeRange is omitted.
TIME_RANGE = "30d"
WINDOW_DAYS = 30
PAGE_COUNT = "250"
WORKERS = 4
# Retry remaining 429s after the initial batch, outside Azure's observed quota window.
HISTORY_RETRY_COOLDOWN = 60
# Descriptions and comments are free text copied from Azure; a noisy tenant's run to megabytes.
MAX_TEXT = 500

RULE_SOURCES = (
    ("metric", "Microsoft.Insights", "Microsoft.Insights/metricAlerts", "2018-03-01"),
    ("log_search", "Microsoft.Insights", "Microsoft.Insights/scheduledQueryRules", "2023-12-01"),
    ("smart_detector", "Microsoft.AlertsManagement", "Microsoft.AlertsManagement/smartDetectorAlertRules", "2021-04-01"),
    ("activity_log", "Microsoft.Insights", "Microsoft.Insights/activityLogAlerts", "2020-10-01"),
)
NAMESPACES = ("Microsoft.AlertsManagement", "Microsoft.Insights")
RULE_TYPE_BY_PROVIDER = {path.lower(): rule_type for rule_type, _, path, _ in RULE_SOURCES}
# Backup and Service Health alerts name a built-in rule ("Backup"), not a rule resource.
RULE_BUILTIN = "builtin"

HISTORY_READ = "read"
HISTORY_NOT_FOUND = "not_found"
HISTORY_NOT_AUTHORIZED = "not_authorized"
HISTORY_ERROR = "error"
HISTORY_THROTTLED = "throttled"
RESOURCE_SCOPED_ALERT = re.compile(
    r"(/subscriptions/[^/\s?#]+/resourcegroups/[^/\s?#]+)/providers/[^\s?#]+"
    r"(/providers/microsoft\.alertsmanagement/alerts/[^/\s?#]+)",
    re.IGNORECASE,
)
STATE_CLOSED = "closed"
STATE_ACKNOWLEDGED = "acknowledged"
SYSTEM_ACTOR = "system"
# Unknown, not 0, when the alert list was not read.
ALERT_COUNTS = (
    "alerts_fired", "all_alerts_listed", "alerts_by_state", "alerts_by_monitor_condition", "alerts_by_severity",
    "alerts_by_monitor_service", "alerts_by_rule_type", "alerts_open", "alerts_acknowledged", "alerts_closed",
    "alerts_closed_by_person", "alerts_with_notifications", "alerts_with_failed_notifications",
    "alerts_with_actions_suppressed", "median_hours_to_close", "max_hours_to_close", "oldest_open_alert_fired_at",
    "max_open_alert_age_hours",
    "alert_histories_read", "alert_histories_unread",
)
# Unknown, not a partial count, when a rule list failed.
RULE_COUNTS = (
    "alert_rules_listed", "alert_rules_by_type", "enabled_alert_rules", "enabled_rules_never_fired",
    "rules_fired_not_listed",
)


# --- pure transforms ---

def capped(text):
    if not isinstance(text, str) or len(text) <= MAX_TEXT:
        return text or None
    return f"{text[:MAX_TEXT]}… [truncated from {len(text)} characters]"


def rule_type_of(rule_id):
    """metric / log_search / smart_detector / activity_log from the rule id's provider type; None without a rule."""
    if not rule_id:
        return None
    if not arm_id_key(rule_id).startswith("/subscriptions/"):
        return RULE_BUILTIN
    parts = rule_id.split("/")
    lowered = [p.lower() for p in parts]
    if "providers" not in lowered:
        return "other"
    i = len(lowered) - 1 - lowered[::-1].index("providers")
    return RULE_TYPE_BY_PROVIDER.get("/".join(lowered[i + 1:i + 3]), "other")


def alert_record(raw: dict) -> dict:
    e = (raw.get("properties") or {}).get("essentials") or {}
    rule_id = (e.get("alertRule") or "").rstrip("/") or None
    return {
        "id": raw.get("id"),
        "name": raw.get("name"),
        "alert_rule_id": rule_id,
        "alert_rule_name": basename(rule_id) if rule_id else None,
        "rule_type": rule_type_of(rule_id),
        "severity": e.get("severity"),
        "signal_type": e.get("signalType"),
        "monitor_service": e.get("monitorService"),
        "monitor_condition": e.get("monitorCondition"),
        "alert_state": e.get("alertState"),
        "target_resource": e.get("targetResource"),
        "target_resource_name": e.get("targetResourceName"),
        "target_resource_type": (e.get("targetResourceType") or "").lower() or None,
        "target_resource_group": e.get("targetResourceGroup"),
        "fired_at": e.get("startDateTime"),
        "resolved_at": e.get("monitorConditionResolvedDateTime"),
        "last_modified_at": e.get("lastModifiedDateTime"),
        "last_modified_by": e.get("lastModifiedUserName"),
        "actions_suppressed": (e.get("actionStatus") or {}).get("isSuppressed"),
        "description": capped(e.get("description")),
    }


def modification(raw: dict) -> dict:
    return {
        "event": raw.get("modificationEvent"),
        "old_value": raw.get("oldValue") or None,
        "new_value": raw.get("newValue") or None,
        "at": raw.get("modifiedAt"),
        "by": raw.get("modifiedBy") or None,
        "comments": capped(raw.get("comments")),
        "description": capped(raw.get("description")),
    }


def _hours(start, end):
    a, b = parse_time(start), parse_time(end)
    # A change logged before the alert fired is clock skew, not a negative wait.
    return round((b - a).total_seconds() / 3600, 2) if a and b and b >= a else None


def _when(change):
    return change["at"] if change and parse_time(change["at"]) else None


def _by_person(actor):
    return None if not actor else actor.lower() != SYSTEM_ACTOR


def _state_changes(mods: list[dict], state: str) -> list[dict]:
    return [m for m in mods if m["event"] == "StateChange" and (m["new_value"] or "").lower() == state]


def with_history(alert: dict, status: str, raw_mods=None) -> dict:
    """Unread history leaves every derived field null, never "nobody acknowledged"."""
    read = status == HISTORY_READ
    mods: list[dict] = sorted(
        (modification(m) for m in raw_mods or []),
        key=lambda m: (parse_time(m["at"]) is None, parse_time(m["at"]) or 0, m["event"] or ""),
    ) if read else []
    acks = _state_changes(mods, STATE_ACKNOWLEDGED)
    # A reopened alert's earlier close does not count; only the close that left it Closed.
    closes = _state_changes(mods, STATE_CLOSED) if (alert["alert_state"] or "").lower() == STATE_CLOSED else []
    ack, close = (acks[0] if acks else None), (closes[-1] if closes else None)

    def count(event):
        return sum(1 for m in mods if m["event"] == event) if read else None

    return {
        **alert,
        "history_status": status,
        "history": mods if read else None,
        "acknowledged_at": _when(ack),
        "acknowledged_by": ack["by"] if ack else None,
        "closed_at": _when(close),
        "closed_by": close["by"] if close else None,
        "closed_by_person": _by_person(close["by"]) if close else None,
        "hours_to_acknowledge": _hours(alert["fired_at"], ack["at"]) if ack else None,
        "hours_to_close": _hours(alert["fired_at"], close["at"]) if close else None,
        "actions_triggered": count("ActionsTriggered"),
        "actions_failed": count("ActionsFailed"),
    }


def rule_record(rule_type: str, raw: dict) -> dict:
    props = raw.get("properties") or {}
    enabled = (
        (props.get("state") or "").lower() == "enabled" if rule_type == "smart_detector" and props.get("state")
        else props.get("enabled")
    )
    return {
        "id": raw.get("id"),
        "name": raw.get("name") or basename(raw.get("id")),
        "rule_type": rule_type,
        "enabled": enabled if isinstance(enabled, bool) else None,
    }


def _latest(times):
    parsed = [(parse_time(t), t) for t in times if t]
    parsed = [p for p in parsed if p[0] is not None]
    return max(parsed)[1] if parsed else None


def _fires(alerts: list[dict], read: bool = True) -> dict:
    if not read:
        return {"fire_count": None, "last_fired_at": None, "open_alerts": None}
    return {
        "fire_count": len(alerts),
        "last_fired_at": _latest(a["fired_at"] for a in alerts),
        "open_alerts": sum(1 for a in alerts if (a["alert_state"] or "").lower() != STATE_CLOSED),
    }


def rule_activity(rules: list[dict], alerts: list[dict], alerts_read: bool = True) -> list[dict]:
    """Every listed rule with its fires, plus rules that fired but are not in the subscription's lists."""
    fired: dict = {}
    for a in alerts:
        if a["alert_rule_id"] and a["rule_type"] != RULE_BUILTIN:
            fired.setdefault(arm_id_key(a["alert_rule_id"]), []).append(a)
    out, listed = [], set()
    for rule in rules:
        key = arm_id_key(rule["id"])
        listed.add(key)
        out.append({**rule, "listed": True, **_fires(fired.get(key, []), alerts_read)})
    for key, group in fired.items():
        if key not in listed:
            first = group[0]
            out.append({
                "id": first["alert_rule_id"], "name": first["alert_rule_name"], "rule_type": first["rule_type"],
                "enabled": None, "listed": False, **_fires(group),
            })
    return sorted(out, key=lambda r: arm_id_key(r["id"]))


def max_open_age_hours(open_alerts: list[dict], now: datetime):
    """Hours since the oldest open alert fired: 0 with none open, None when an open alert has no fire time."""
    fired = [parse_time(a["fired_at"]) for a in open_alerts]
    if None in fired:
        return None
    return _hours(min(fired), now) if fired else 0


def split_alerts(alerts: list[dict], exclusions: ResourceExclusions) -> tuple[list[dict], list[dict]]:
    """A fired alert follows its target resource; one on the subscription itself never matches."""
    kept, excluded = [], []
    for a in alerts:
        target = a["target_resource"]
        pattern = exclusions.match(target) if exclusions and target else None
        if pattern is None:
            kept.append(a)
        else:
            excluded.append(excluded_item("alert", a["name"], pattern, "target_matched", id=a["id"], target_id=target))
    return kept, excluded


def summarize(
    alerts: list[dict], rules: list[dict], summary_total, alerts_read: bool = True, rules_read: bool = True,
    now: datetime | None = None, alerts_listed: int | None = None,
) -> dict:
    """`alerts_listed` is how many alerts the list returned before exclusions, which the summary total is checked against."""
    closed = [a for a in alerts if (a["alert_state"] or "").lower() == STATE_CLOSED]
    # A count over histories is unknown, never a partial number, while any history is unread.
    histories_read = all(a["history_status"] == HISTORY_READ for a in alerts)

    def from_histories(n):
        return n if histories_read else None

    open_alerts = [a for a in alerts if (a["alert_state"] or "").lower() != STATE_CLOSED]
    close_hours = [a["hours_to_close"] for a in closed if a["hours_to_close"] is not None]
    listed = [r for r in rules if r["listed"]]
    summary = {
        "window_days": WINDOW_DAYS,
        "alerts_fired": len(alerts),
        "alerts_summary_total": summary_total,
        "all_alerts_listed": (
            (len(alerts) if alerts_listed is None else alerts_listed) >= summary_total if summary_total is not None else None
        ),
        "alerts_by_state": sorted_counts(Counter(a["alert_state"] or "unknown" for a in alerts)),
        "alerts_by_monitor_condition": sorted_counts(Counter(a["monitor_condition"] or "unknown" for a in alerts)),
        "alerts_by_severity": sorted_counts(Counter(a["severity"] or "unknown" for a in alerts)),
        "alerts_by_monitor_service": sorted_counts(Counter(a["monitor_service"] or "unknown" for a in alerts)),
        "alerts_by_rule_type": sorted_counts(Counter(a["rule_type"] or "none" for a in alerts)),
        "alerts_open": len(open_alerts),
        "alerts_acknowledged": from_histories(sum(
            1 for a in alerts
            if _state_changes(a["history"] or [], STATE_ACKNOWLEDGED)
            or (a["alert_state"] or "").lower() == STATE_ACKNOWLEDGED
        )),
        "alerts_closed": len(closed),
        "alerts_closed_by_person": from_histories(sum(1 for a in closed if a["closed_by_person"])),
        "alerts_with_notifications": from_histories(sum(1 for a in alerts if a["actions_triggered"])),
        "alerts_with_failed_notifications": from_histories(sum(1 for a in alerts if a["actions_failed"])),
        "alerts_with_actions_suppressed": sum(1 for a in alerts if a["actions_suppressed"]),
        "median_hours_to_close": from_histories(round(median(close_hours), 2) if close_hours else None),
        "max_hours_to_close": from_histories(max(close_hours) if close_hours else None),
        "oldest_open_alert_fired_at": min(
            (a["fired_at"] for a in open_alerts if parse_time(a["fired_at"])), key=parse_time, default=None
        ),
        "max_open_alert_age_hours": max_open_age_hours(open_alerts, now or datetime.now(timezone.utc)),
        "alert_histories_read": sum(1 for a in alerts if a["history_status"] == HISTORY_READ),
        "alert_histories_unread": sum(1 for a in alerts if a["history_status"] != HISTORY_READ),
        "alert_rules_listed": len(listed),
        "alert_rules_by_type": sorted_counts(Counter(r["rule_type"] for r in listed)),
        "enabled_alert_rules": sum(1 for r in listed if r["enabled"]),
        "rules_that_fired": sum(1 for r in rules if r["fire_count"]) if alerts_read else None,
        "enabled_rules_never_fired": (
            sum(1 for r in listed if r["enabled"] and not r["fire_count"]) if alerts_read else None
        ),
        "rules_fired_not_listed": sum(1 for r in rules if not r["listed"]) if alerts_read else None,
    }
    unknown = (() if alerts_read else ALERT_COUNTS) + (() if rules_read else RULE_COUNTS)
    return {**summary, **dict.fromkeys(unknown, None)}


def history_status(exc: BaseException) -> str:
    """By HTTP status alone; message wording would let a 400 or 409 pass as an expected miss."""
    status = getattr(exc, "status", None)
    if status == 404:
        return HISTORY_NOT_FOUND
    if status in (401, 403):
        return HISTORY_NOT_AUTHORIZED
    return HISTORY_ERROR


# --- collection ---

def history_body(client, alert_id: str) -> dict:
    try:
        return client.get(f"{alert_id}/history", ALERTS_API)
    except ArmError as exc:
        resource_alert = RESOURCE_SCOPED_ALERT.fullmatch(alert_id or "")
        if exc.status != 404 or resource_alert is None:
            raise
        # Azure can still serve the same alert history at its resource-group scope.
        group_scope, alert_path = resource_alert.groups()
        return client.get(f"{group_scope}{alert_path}/history", ALERTS_API)


def read_history(client, alert: dict, collector: Collector, *, defer_throttled: bool = False) -> dict:
    try:
        body = history_body(client, alert["id"])
    except Exception as exc:  # noqa: BLE001 — classify, then record only real failures
        if defer_throttled and getattr(exc, "status", None) == 429:
            return with_history(alert, HISTORY_THROTTLED)
        status = history_status(exc)
        if status == HISTORY_ERROR:
            collector.record(f"alertsManagement.alerts.history ({alert['id']})", exc)
        else:
            logger.warning("alert history %s: %s (%s)", alert["id"], status, exc)
        return with_history(alert, status)
    return with_history(alert, HISTORY_READ, (body.get("properties") or {}).get("modifications"))


def collect_alerts(client, subscription_id: str, collector: Collector, exclusions: ResourceExclusions | None = None,
                   excluded: list | None = None) -> tuple:
    """Alerts on an excluded target are appended to `excluded` and get no history read."""
    base = f"/subscriptions/{subscription_id}/providers/Microsoft.AlertsManagement"
    summary = collector.guard(
        "alertsManagement.alertsSummary",
        lambda: client.get(f"{base}/alertsSummary?groupby=alertState&timeRange={TIME_RANGE}", ALERTS_API),
    )
    total = ((summary or {}).get("properties") or {}).get("total")
    raw = collector.guard(
        "alertsManagement.alerts.list",
        lambda: client.list(f"{base}/alerts", ALERTS_API, {"timeRange": TIME_RANGE, "pageCount": PAGE_COUNT}),
    )
    alerts = [alert_record(a) for a in raw or []]
    if exclusions:
        alerts, out = split_alerts(alerts, exclusions)
        if excluded is not None:
            excluded += out
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        alerts = list(pool.map(lambda a: read_history(client, a, collector, defer_throttled=True), alerts))
    throttled = sum(a["history_status"] == HISTORY_THROTTLED for a in alerts)
    if throttled:
        logger.warning("Retrying %d throttled alert history reads after %ds", throttled, HISTORY_RETRY_COOLDOWN)
        sleep(HISTORY_RETRY_COOLDOWN)
        alerts = [read_history(client, a, collector) if a["history_status"] == HISTORY_THROTTLED else a for a in alerts]
    # One refused history is a warning; all of them refused is a missing permission.
    if alerts and all(a["history_status"] == HISTORY_NOT_AUTHORIZED for a in alerts):
        collector.record("alertsManagement.alerts.history", PermissionError("every alert's history was refused (403)"))
    return alerts, total if isinstance(total, int) else None, raw is not None


def collect_rules(client, subscription_id: str, registration: dict, collector: Collector) -> tuple:
    """(rules, whether every rule list tried was read); an unregistered provider has none to read."""
    rules: list[dict] = []
    read = True
    for rule_type, namespace, path, api in RULE_SOURCES:
        if registration[namespace] == NOT_REGISTERED:
            continue
        listed = collector.guard(
            f"{path} list",
            lambda path=path, api=api: client.list(f"/subscriptions/{subscription_id}/providers/{path}", api),
        )
        read = read and listed is not None
        rules.extend(rule_record(rule_type, r) for r in listed or [])
    return rules, read


def collect(client, subscription_id: str, registration: dict, collector: Collector,
            exclusions: ResourceExclusions | None = None, excluded: list | None = None) -> tuple:
    """(alerts, rules, summary total, whether the alert list was read, whether every rule list was read)."""
    # Azure Government can serve existing alerts even when this provider is not registered.
    alerts, total, alerts_read = collect_alerts(client, subscription_id, collector, exclusions, excluded)
    listed, rules_read = collect_rules(client, subscription_id, registration, collector)
    return alerts, rule_activity(listed, alerts, alerts_read), total, alerts_read, rules_read


def collect_subscription(client, subscription_id: str, collector: Collector) -> tuple:
    """(results, summary) for run_subscription."""
    exclusions = ResourceExclusions.from_env()
    exclusions.record_invalid(collector)
    registration = {ns: provider_registration_status(collector, subscription_id, client.cred, ns) for ns in NAMESPACES}
    excluded: list[dict] = []
    alerts, rules, total, alerts_read, rules_read = collect(
        client, subscription_id, registration, collector, exclusions, excluded)
    # Fires were counted against every rule, so an in-scope alert of an excluded rule doesn't read as an unlisted rule.
    rules, excluded_rules = exclusions.split(rules, "alert_rule")
    excluded += excluded_rules
    if not (alerts_read and rules_read):
        exclusions.mark_unread()
    exclusions.warn_unmatched(logger)
    alerts.sort(key=lambda a: (a["fired_at"] or "", arm_id_key(a["id"])))
    logger.info("%d alerts, %d alert rules", len(alerts), len(rules))
    results = {
        "alerts": alerts,
        "alert_rules": rules,
        "time_range": TIME_RANGE,
        "provider_registration_status": registration,
        "excluded": excluded,
    }
    alerts_listed = len(alerts) + sum(1 for e in excluded if e["kind"] == "alert")
    counts = exclusions.summary(excluded, ("alert_rule", "alert"), {"alert_rules": len(rules), "alerts": len(alerts)})
    # Unknown, like the other rule and alert counts, when a list wasn't read.
    if not rules_read:
        counts.update(excluded_alert_rules=None, in_scope_alert_rules=None)
    if not alerts_read:
        counts.update(excluded_alerts=None, in_scope_alerts=None)
    summary = {
        **summarize(alerts, rules, total, alerts_read, rules_read, alerts_listed=alerts_listed),
        "provider_registration_status": registration,
        **counts,
    }
    if exclusions:
        # Azure's total also counts alerts on excluded resources and can't be split by resource.
        summary["alerts_summary_total"] = None
    return results, summary


def main() -> int:
    return run_subscription(fetcher=NAME, logger=logger, collect=collect_subscription)


if __name__ == "__main__":
    sys.exit(main())
