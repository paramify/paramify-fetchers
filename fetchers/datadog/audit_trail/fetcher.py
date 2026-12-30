#!/usr/bin/env python3
"""Datadog Audit Trail: whether it is recording, and who changed access, keys, the organization and its settings."""

import logging
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from functools import partial
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))

from datadog_access import (  # noqa: E402
    AUDIT_SEARCH_PATH,
    Reads,
    SettingError,
    attributes,
    audit_event,
    complete,
    event_older_than_7_days,
    int_setting,
    list_setting,
    parse_time,
    without_keys,
)
from datadog_client import current_timestamp, get_base_url, get_dd_headers  # noqa: E402
from datadog_paging import PagedRecords, error_result  # noqa: E402
from fetcher_run import run_fetcher  # noqa: E402

logger = logging.getLogger("datadog_audit_trail")

FIND_LATEST = "Datadog search for the newest audit event"
FIND_KEPT = "Datadog search audit events older than 7 days"
SEARCH_EVENTS = "Datadog search audit events"
SEARCH_VALUE_VIEWS = "Datadog search views of redacted values"
SEARCH_KEY_VIEWS = "Datadog search views of keys"
SEARCH_SETTINGS = "Datadog search changes to security settings"
PAGE_SIZE = 1000  # Datadog's maximum for this search
RECORDING_HOURS = 24

# Datadog's event names for sign-in, access, keys, organization, logging, monitor and security settings.
EVENT_NAMES = (
    "Authentication", "Access Management", "Teams Management", "OAuth", "Organization Management", "Audit Trail",
    "Governance", "Integration", "Log Management", "Sensitive Data Scanner", "Monitor", "Cloud Security Platform",
    "Security Notification",
)
VALUE_VIEWS_QUERY = '@evt.name:"Sensitive Data Scanner" @asset.type:redacted_value'
KEY_VIEWS_QUERY = "@evt.name:Authentication @asset.type:(api_key OR application_key) @action:accessed"
# Reads and log queries, which are use and not change.
LEFT_OUT = ("@action:accessed", "@asset.type:logs_query")

# Datadog's event name and asset types for a change to each setting, from its list of audit events.
SETTING_EVENTS = {
    "saml_configuration": ("Organization Management", ("saml_configuration",)),
    "sign_in_methods": ("Access Management", ("identity_provider",)),
    "sign_in_method_overrides": ("Security Notification", ("user",)),
    "saml_role_mappings": ("Authentication", ("authn_mapping",)),
    "user_mfa": ("Authentication", ("user_mfa",)),
    "ip_allowlist": ("Access Management", ("ip_allowlist",)),
    "domain_allowlist": ("Organization Management", ("email_domain_allowlist",)),
    "audit_trail": ("Organization Management", ("audit_logs_settings",)),
    "sensitive_data_scanner": ("Sensitive Data Scanner", (
        "sensitive_data_scanner_scanning_rule", "sensitive_data_scanner_scanning_group",
        "sensitive_data_scanner_scanning_group_list", "sensitive_data_scanner_targeted_obfuscation")),
    "security_rules": ("Cloud Security Platform", ("security_rule",)),
}
SETTING_OF = {(name.lower(), asset): setting for setting, (name, assets) in SETTING_EVENTS.items() for asset in assets}
SETTINGS_QUERY = "(" + " OR ".join(
    f'(@evt.name:"{name}" @asset.type:({" OR ".join(assets)}))' for name, assets in SETTING_EVENTS.values()) + ")"
# Reads, and test runs of a security rule.
SETTINGS_LEFT_OUT = ("@action:accessed", "@action:validated")

# The event names behind each category of the main search; configuration is every other name.
CATEGORY_NAMES = {
    "sign_ins": {"authentication"},
    "keys_and_tokens": {"authentication", "access management"},
    "people_and_access": {"authentication", "access management", "teams management", "oauth"},
    "organization": {"organization management", "audit trail", "governance"},
    "security_notifications": {"security notification"},
}
TOLD_APART = ("sign_ins", "keys_and_tokens", "people_and_access")
KEY_TYPES = {"api_key", "public_api_key", "application_key", "personal_access_token", "service_access_token",
             "delegated_user_token"}


def events_query(names: List[str]) -> str:
    """The search for `names`, before LEFT_OUT is taken off it."""
    if any('"' in n or "\\" in n for n in names):
        raise SettingError("DATADOG_AUDIT_EVENT_NAMES can't hold a quote or a backslash")
    quoted = " OR ".join(f'"{n}"' for n in names)
    return f"@evt.name:({quoted})"


def dig(tree: Dict[str, Any], path: str) -> Any:
    """The value at a dotted path, whether Datadog nests it or writes the dotted name as one key."""
    found: Any = tree.get(path)
    if found is None:
        found = tree
        for part in path.split("."):
            found = found.get(part) if isinstance(found, dict) else None
    if isinstance(found, str):
        return without_keys(found)
    return found if isinstance(found, (int, float, bool)) else None


def category(event: Dict[str, Any]) -> str:
    name, asset = event["event"], event["asset_type"]
    if name == "Security Notification":
        return "security_notifications"
    if asset == "redacted_value":
        return "redacted_value_views"
    if name == "Authentication" and event["action"] == "login":
        return "sign_ins"
    if asset in KEY_TYPES:
        return "keys_and_tokens"
    if name in ("Authentication", "Access Management", "Teams Management", "OAuth"):
        return "people_and_access"
    return "organization" if name in ("Organization Management", "Audit Trail", "Governance") else "configuration"


def keep(item: Dict[str, Any], view: Optional[str] = None) -> Dict[str, Any]:
    """Who, what, when and which action. Never the message, URL, request or old and new values: they can hold a secret.

    `view` is the category of an event from one of the two searches for views."""
    outer = attributes(item)
    found = attributes(outer)
    event = {
        "id": item.get("id"),
        "at": outer.get("timestamp"),
        "event": dig(found, "evt.name"),
        "action": dig(found, "action"),
        "asset_type": dig(found, "asset.type"),
        "asset_id": dig(found, "asset.id"),
        "asset_name": dig(found, "asset.name"),
        "actor_type": dig(found, "evt.actor.type"),
        "actor": dig(found, "usr.email") or dig(found, "usr.name") or dig(found, "usr.id"),
        "actor_id": dig(found, "usr.id"),
        "client_ip": dig(found, "network.client.ip") or dig(found, "client.ip"),
        "status": dig(found, "status"),
    }
    if not event["event"] or parse_time(event["at"]) is None:
        raise ValueError("an event came back without its name or a readable time")
    return {**event, "category": view or category(event)}


def keep_setting(item: Dict[str, Any]) -> Dict[str, Any]:
    """An event from the settings search, with the setting it is about."""
    event = keep(item)
    setting = SETTING_OF.get((str(event["event"]).lower(), str(event["asset_type"]).lower()))
    if setting is None:
        raise ValueError("an event came back whose name and asset type were not searched for")
    return {**event, "setting": setting}


def searched_categories(names: List[str]) -> Dict[str, bool]:
    """Whether one of the event names searched feeds each category. A category nobody searched has no count."""
    wanted = {n.lower() for n in names}
    fed = {c: bool(wanted & of) for c, of in CATEGORY_NAMES.items()}
    return {**fed, "configuration": bool(wanted - set().union(*CATEGORY_NAMES.values()))}


def by_type(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """One row for each event name, action and asset type, most frequent first."""
    groups: Dict[tuple, List[Dict[str, Any]]] = {}
    for e in events:
        groups.setdefault((e["category"], e["event"], e["action"], e["asset_type"]), []).append(e)
    rows = [{
        "category": key[0], "event": key[1], "action": key[2], "asset_type": key[3], "count": len(found),
        "actors": len({e["actor"] for e in found if e["actor"]}),
        "first_at": min(str(e["at"]) for e in found),
        "last_at": max(str(e["at"]) for e in found),
    } for key, found in groups.items()]
    return sorted(rows, key=lambda r: (-r["count"], str(r["event"]), str(r["action"]), str(r["asset_type"])))


def once(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Each event once: one can come on two pages, or from two searches."""
    return list({e["id"] or f"#{i}": e for i, e in enumerate(events)}.values())


def newest(events: List[Dict[str, Any]], limit: int, each: str = "category") -> List[Dict[str, Any]]:
    """The newest `limit` events of each category, or of each value of another field, newest first."""
    kept: Counter = Counter()
    listed = []
    for e in sorted(events, key=lambda e: str(e["at"]), reverse=True):
        kept[e[each]] += 1
        if kept[e[each]] <= limit:
            listed.append(e)
    return listed


def get_audit_trail() -> Dict[str, Any]:
    try:
        base_url, headers = get_base_url(), get_dd_headers()
        lookback_days = int_setting("DATADOG_AUDIT_LOOKBACK_DAYS", 30, 1, 90) or 0
        limit = int_setting("DATADOG_AUDIT_EVENTS_LISTED", 500, 1, 100_000) or 0
        names = list_setting("DATADOG_AUDIT_EVENT_NAMES") or list(EVENT_NAMES)
        query = events_query(names)
    except (RuntimeError, SettingError) as e:
        return error_result(str(e), current_timestamp(), "bad_config")

    now = datetime.now(timezone.utc)
    start, end = (d.strftime("%Y-%m-%dT%H:%M:%SZ") for d in (now - timedelta(days=lookback_days), now))
    reads = Reads(base_url, headers)
    latest, _ = audit_event(reads, FIND_LATEST, start)
    kept, _ = event_older_than_7_days(reads, FIND_KEPT, now)

    asked = []

    def search(operation: str, finds: str, leaves_out: Tuple[str, ...],
               keeper: Callable[[Dict[str, Any]], Dict[str, Any]]) -> Optional[PagedRecords]:
        asked.append({"finds": finds, "leaves_out": list(leaves_out)})
        text = " ".join([finds, *(f"-{term}" for term in leaves_out)])
        body = {"filter": {"query": text, "from": start, "to": end}, "sort": "timestamp"}
        return reads.search(operation, AUDIT_SEARCH_PATH, body, PAGE_SIZE, keeper)

    changes = search(SEARCH_EVENTS, query, LEFT_OUT, keep)
    value_views = search(SEARCH_VALUE_VIEWS, VALUE_VIEWS_QUERY, (), partial(keep, view="redacted_value_views"))
    key_views = search(SEARCH_KEY_VIEWS, KEY_VIEWS_QUERY, (), partial(keep, view="key_views"))
    setting_changes = search(SEARCH_SETTINGS, SETTINGS_QUERY, SETTINGS_LEFT_OUT, keep_setting)
    searches = (changes, value_views, key_views)
    events = once([e for s in searches for e in s or []])
    settings = None if setting_changes is None else once(setting_changes)
    known, all_known = complete(changes), all(complete(s) for s in searches)
    counts = Counter(e["category"] for e in events)
    # Without its action or asset type, an event can't be told apart between the first three categories.
    placed = all(e["action"] and (e["asset_type"] or e["category"] == "sign_ins")
                 for e in changes or [] if e["category"] in TOLD_APART)
    counted = {**{c: known and fed and (placed or c not in TOLD_APART) for c, fed in searched_categories(names).items()},
               "redacted_value_views": complete(value_views), "key_views": complete(key_views)}
    # An empty list says that there was nothing, which takes an answer to every search behind it.
    listable = bool(events) or all(s is not None for s in searches)
    seen_names = {str(e["event"]).lower() for e in events}
    actors = {e["actor"] for e in events if e["actor"]}

    latest_time, kept_time = parse_time(latest), parse_time(kept)
    hours = None if latest_time is None else round((now - latest_time).total_seconds() / 3600, 1)
    # An event as old as the start of the window, give or take a day, shows that the retention covers all of it.
    whole = kept_time is not None and kept_time <= now - timedelta(days=lookback_days - 1)
    by_setting = Counter(e["setting"] for e in settings or [])
    listed = newest(events, limit)

    nothing = not (latest or kept or events or settings)
    return reads.finish({
        "status": "partial_or_empty" if nothing else "success",
        **({"message": f"No audit event in the last {lookback_days} days. This doesn't show that Audit Trail is off. "
                       "The evidence set EVD-DD-ORG-SECURITY-SETTINGS has the setting, as audit_trail_enabled."}
           if nothing else {}),
        "api_endpoint": f"{base_url}{AUDIT_SEARCH_PATH}",
        "data": {
            "searches": asked,
            "event_types": by_type(events) if listable else None,
            "setting_changes": None if settings is None else newest(settings, limit, "setting"),
            "events": listed if listable else None,
        },
        "summary": {
            "audit_trail_recording": True if hours is not None and hours <= RECORDING_HOURS else None,
            "latest_event_at": latest,
            "hours_since_latest_event": hours,
            "event_older_than_7_days_at": kept,
            "events_held_for_whole_window": True if whole else None,
            "setting_changes": {s: by_setting[s] if complete(setting_changes) else None for s in SETTING_EVENTS},
            "lookback_days": lookback_days,
            "window": {"from": start, "to": end},
            "events_total": len(events) if all_known else None,
            "events_by_category": {c: counts[c] if is_known else None for c, is_known in counted.items()},
            "event_names_searched": names,
            "event_names_with_no_events": [n for n in names if n.lower() not in seen_names] if all_known else None,
            "actors_total": len(actors) if all_known and (actors or not events) else None,
            "events_without_actor": sum(1 for e in events if not e["actor"]) if all_known else None,
            "events_listed": len(listed) if listable else None,
            "events_not_listed": len(events) - len(listed) if all_known else None,
        },
        "retrieved_at": current_timestamp(),
    })


def main() -> int:
    return run_fetcher("datadog_audit_trail.json", get_audit_trail, logger)


if __name__ == "__main__":
    sys.exit(main())
