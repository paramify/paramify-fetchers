#!/usr/bin/env python3
"""Datadog Audit Trail: whether it is recording, and who changed access, keys, the organization and its settings."""

import logging
import re
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))

from datadog_access import (  # noqa: E402
    AUDIT_SEARCH_PATH,
    Reads,
    SettingError,
    attributes,
    complete,
    int_setting,
    latest_audit_event,
    list_setting,
    parse_time,
)
from datadog_client import current_timestamp, get_base_url, get_dd_headers  # noqa: E402
from datadog_paging import PagedRecords, error_result  # noqa: E402
from fetcher_run import run_fetcher  # noqa: E402

logger = logging.getLogger("datadog_audit_trail")

FIND_LATEST = "Datadog search for the newest audit event"
SEARCH_EVENTS = "Datadog search audit events"
SEARCH_VIEWS = "Datadog search views of redacted values"
PAGE_SIZE = 1000  # Datadog's maximum for this search
RECORDING_HOURS = 24

# Datadog's event names for sign-in, access, keys, organization, logging, monitor and security settings.
EVENT_NAMES = (
    "Authentication", "Access Management", "Teams Management", "OAuth", "Organization Management", "Audit Trail",
    "Governance", "Integration", "Log Management", "Sensitive Data Scanner", "Monitor", "Cloud Security Platform",
    "Security Notification",
)
VIEWS_QUERY = '@evt.name:"Sensitive Data Scanner" @asset.type:redacted_value'

CATEGORIES = ("sign_ins", "keys_and_tokens", "people_and_access", "organization", "configuration",
              "redacted_value_views", "security_notifications")
KEY_TYPES = {"api_key", "public_api_key", "application_key", "personal_access_token", "service_access_token",
             "delegated_user_token"}


# The shapes of a Datadog API key, application key or access token value.
SECRET_SHAPE = re.compile(r"\b(?:[0-9a-f]{32}|[0-9a-f]{40})\b|\bdd(?:app|pat|sat)_\w+", re.IGNORECASE)


def events_query(names: List[str]) -> str:
    """The search for `names`, without reads (`accessed`) and log queries, which are use and not change."""
    if any('"' in n or "\\" in n for n in names):
        raise SettingError("DATADOG_AUDIT_EVENT_NAMES can't hold a quote or a backslash")
    quoted = " OR ".join(f'"{n}"' for n in names)
    return f"@evt.name:({quoted}) -@action:accessed -@asset.type:logs_query"


def dig(tree: Dict[str, Any], path: str) -> Any:
    """The value at a dotted path, whether Datadog nests it or writes the dotted name as one key."""
    found: Any = tree.get(path)
    if found is None:
        found = tree
        for part in path.split("."):
            found = found.get(part) if isinstance(found, dict) else None
    if isinstance(found, str):
        return SECRET_SHAPE.sub("<withheld>", found)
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


def keep(item: Dict[str, Any]) -> Dict[str, Any]:
    """Who, what, when and which action. Never the message, URL, request or old and new values: they can hold a secret."""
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
    return {**event, "category": category(event)}


def by_type(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """One row for each event name, action and asset type, most frequent first."""
    groups: Dict[tuple, List[Dict[str, Any]]] = {}
    for e in events:
        groups.setdefault((e["category"], e["event"], e["action"], e["asset_type"]), []).append(e)
    rows = [{
        "category": key[0], "event": key[1], "action": key[2], "asset_type": key[3], "count": len(found),
        "actors": len({e["actor"] for e in found if e["actor"]}),
        "first_at": min((str(e["at"]) for e in found if e["at"]), default=None),
        "last_at": max((str(e["at"]) for e in found if e["at"]), default=None),
    } for key, found in groups.items()]
    return sorted(rows, key=lambda r: (-r["count"], str(r["event"]), str(r["action"]), str(r["asset_type"])))


def newest(events: List[Dict[str, Any]], limit: int) -> List[Dict[str, Any]]:
    """The newest `limit` events of each category, newest first."""
    kept: Counter = Counter()
    listed = []
    for e in sorted(events, key=lambda e: str(e["at"]), reverse=True):
        kept[e["category"]] += 1
        if kept[e["category"]] <= limit:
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
    latest, answered = latest_audit_event(reads, FIND_LATEST, start)

    def search(operation: str, text: str) -> Optional[PagedRecords]:
        body = {"filter": {"query": text, "from": start, "to": end}, "sort": "timestamp"}
        return reads.search(operation, AUDIT_SEARCH_PATH, body, PAGE_SIZE, keep)

    changes, views = search(SEARCH_EVENTS, query), search(SEARCH_VIEWS, VIEWS_QUERY)
    events = list({e["id"] or f"#{i}": e for i, e in enumerate([*(changes or []), *(views or [])])}.values())
    known, views_known = complete(changes), complete(views)
    counts = Counter(e["category"] for e in events)

    latest_time = parse_time(latest)
    hours = None if latest_time is None else round((now - latest_time).total_seconds() / 3600, 1)
    settings_changes = [e for e in events if e["asset_type"] == "audit_logs_settings"]
    listed = newest(events, limit)

    nothing = answered and not latest and not events
    return reads.finish({
        "status": "partial_or_empty" if nothing else "success",
        **({"message": f"No audit event in the last {lookback_days} days. This doesn't show that Audit Trail is off."}
           if nothing else {}),
        "api_endpoint": f"{base_url}{AUDIT_SEARCH_PATH}",
        "data": {
            "queries": [query, VIEWS_QUERY],
            "event_types": by_type(events),
            "audit_trail_setting_changes": settings_changes,
            "events": listed,
        },
        "summary": {
            "audit_trail_recording": True if hours is not None and hours <= RECORDING_HOURS else None,
            "latest_event_at": latest,
            "hours_since_latest_event": hours,
            "audit_trail_setting_changes": len(settings_changes) if known else None,
            "lookback_days": lookback_days,
            "window": {"from": start, "to": end},
            "events_total": len(events) if known and views_known else None,
            "events_by_category": {c: counts[c] if (views_known if c == "redacted_value_views" else known) else None
                                   for c in CATEGORIES},
            "event_names_searched": names,
            "event_names_with_no_events": [n for n in names if n not in {e["event"] for e in events}]
            if known and views_known else None,
            "actors_total": len({e["actor"] for e in events if e["actor"]})
            if known and views_known else None,
            "events_listed": len(listed),
            "events_not_listed": len(events) - len(listed) if known and views_known else None,
        },
        "retrieved_at": current_timestamp(),
    })


def main() -> int:
    return run_fetcher("datadog_audit_trail.json", get_audit_trail, logger)


if __name__ == "__main__":
    sys.exit(main())
