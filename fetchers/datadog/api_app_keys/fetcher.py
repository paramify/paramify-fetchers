#!/usr/bin/env python3
"""Datadog API keys, application keys and access tokens: owner, scopes, age and last use, never a key's value."""

import logging
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))

from datadog_access import (  # noqa: E402
    Reads,
    SettingError,
    attributes,
    complete,
    count_true,
    days_since,
    int_setting,
    related_id,
)
from datadog_client import current_timestamp, get_base_url, get_dd_headers  # noqa: E402
from datadog_paging import error_result  # noqa: E402
from fetcher_run import run_fetcher  # noqa: E402

logger = logging.getLogger("datadog_api_app_keys")

# List routes only. The same routes with an id after them return the key's secret value: never call one.
API_KEYS_PATH = "/api/v2/api_keys"
APP_KEYS_PATH = "/api/v2/application_keys"
TOKENS_PATH = "/api/v2/personal_access_tokens"
USERS_PATH = "/api/v2/users"

LIST_API_KEYS = "Datadog list API keys"
LIST_APP_KEYS = "Datadog list application keys"
LIST_TOKENS = "Datadog list access tokens"
LIST_USERS = "Datadog list users"

OWNER_STATES = ("active", "pending", "disabled", "not_found", "none")
TOKEN_TYPES = {"personal_access_tokens": "personal", "service_access_tokens": "service"}
# Datadog shows a last use only within this many days (90 when Audit Trail is on).
LAST_USE_WINDOW_DAYS = 30


def owner(item: Dict[str, Any], relationship: str, users: Optional[Dict[str, Dict[str, Any]]]) -> Dict[str, Any]:
    """Who made or owns a key. `state` is None when the user list could not be read."""
    ident = related_id(item, relationship)
    attrs = attributes((users or {}).get(ident or "", {}))
    if ident is None:
        state: Optional[str] = "none"
    elif users is None:
        state = None
    elif ident not in users:
        state = "not_found"
    elif attrs.get("disabled") is True or attrs.get("status") == "Disabled":
        state = "disabled"
    else:
        state = "pending" if attrs.get("status") == "Pending" else "active"
    return {"id": ident, "name": attrs.get("name"), "email": attrs.get("email"),
            "service_account": attrs.get("service_account"), "state": state}


def is_unused(last_used: Any, age_days: Optional[int], limit: int, now: datetime) -> Optional[bool]:
    """True when the key had no use in the last `limit` days; None when Datadog's data can't say."""
    idle = days_since(last_used, now)
    if idle is not None:
        return idle >= limit
    if last_used or age_days is None:
        return None
    if age_days < limit:
        return False
    return True if limit <= LAST_USE_WINDOW_DAYS else None


def key_record(item: Dict[str, Any], owned_by: Dict[str, Any], last_used: Any, max_age: int, unused_days: int,
               now: datetime) -> Dict[str, Any]:
    attrs = attributes(item)
    age = days_since(attrs.get("created_at"), now)
    return {
        "id": item.get("id"),
        "name": attrs.get("name"),
        "created_at": attrs.get("created_at"),
        "age_days": age,
        "older_than_max_age": None if age is None else age > max_age,
        "last_used_at": last_used,
        "days_since_last_use": days_since(last_used, now),
        "unused": is_unused(last_used, age, unused_days, now),
        "owner": owned_by,
        "orphaned": None if owned_by["state"] is None else owned_by["state"] in ("disabled", "not_found"),
    }


def scopes(item: Dict[str, Any]) -> List[str]:
    return [str(s) for s in attributes(item).get("scopes") or []]


def leaked(item: Dict[str, Any]) -> Optional[bool]:
    found = (item.get("relationships") or {}).get("leak_information")
    return found["data"] is not None if isinstance(found, dict) and "data" in found else None


def figures(name: str, records: Optional[List[Dict[str, Any]]], known: bool) -> Dict[str, Any]:
    """The counts every kind of key has; all None when its list was not read to the end."""
    rows = records if known and records is not None else None
    states = None if rows is None or any(r["owner"]["state"] is None for r in rows) else [
        r["owner"]["state"] for r in rows]
    return {
        f"{name}_total": None if rows is None else len(rows),
        f"{name}_by_owner_state": None if states is None else {s: states.count(s) for s in OWNER_STATES},
        f"{name}_orphaned": None if rows is None else count_true(r["orphaned"] for r in rows),
        f"{name}_older_than_max_age": None if rows is None else count_true(r["older_than_max_age"] for r in rows),
        f"{name}_unused": None if rows is None else sum(1 for r in rows if r["unused"] is True),
        f"{name}_use_unknown": None if rows is None else sum(1 for r in rows if r["unused"] is None),
    }


def count(records: Optional[Iterable[Dict[str, Any]]], known: bool, field: str) -> Optional[int]:
    return count_true(r[field] for r in records) if known and records is not None else None


def get_api_app_keys() -> Dict[str, Any]:
    try:
        base_url, headers = get_base_url(), get_dd_headers()
        max_age = int_setting("DATADOG_MAX_KEY_AGE_DAYS", 90, 1, 3650) or 0
        unused_days = int_setting("DATADOG_KEY_UNUSED_DAYS", LAST_USE_WINDOW_DAYS, 1, 3650) or 0
    except (RuntimeError, SettingError) as e:
        return error_result(str(e), current_timestamp(), "bad_config")

    now = datetime.now(timezone.utc)
    reads = Reads(base_url, headers)
    api_items = reads.every(LIST_API_KEYS, API_KEYS_PATH)
    app_items = reads.every(LIST_APP_KEYS, APP_KEYS_PATH)
    token_items = reads.every(LIST_TOKENS, TOKENS_PATH)
    user_items = reads.every(LIST_USERS, USERS_PATH)
    # A partial user list can't show that an owner is gone, so it is not used at all.
    users = {u["id"]: u for u in user_items if u.get("id")} if user_items is not None and complete(user_items) else None

    api_keys = None if api_items is None else [{
        **key_record(i, owner(i, "created_by", users), attributes(i).get("date_last_used"), max_age, unused_days, now),
        "category": attributes(i).get("category"),
        "modified_at": attributes(i).get("modified_at"),
        "remote_config_read_enabled": attributes(i).get("remote_config_read_enabled"),
    } for i in api_items]
    app_keys = None if app_items is None else [{
        **key_record(i, owner(i, "owned_by", users), attributes(i).get("last_used_at"), max_age, unused_days, now),
        "scopes": scopes(i),
        "has_all_owner_rights": not scopes(i),
    } for i in app_items]
    tokens = None if token_items is None else [{
        **key_record(i, owner(i, "owned_by", users), attributes(i).get("last_used_at"), max_age, unused_days, now),
        "type": TOKEN_TYPES.get(str(i.get("type")), i.get("type")),
        "scopes": scopes(i),
        "expires_at": attributes(i).get("expires_at"),
        "never_expires": attributes(i).get("expires_at") is None,
        "leaked": leaked(i),
    } for i in token_items]

    api_known, app_known = complete(api_items), complete(app_items)
    # Without org_app_keys_read, Datadog can answer the token list with only the caller's own tokens.
    refused = reads.failure(LIST_APP_KEYS)
    tokens_known = complete(token_items) and not (refused and refused["status_code"] == 403)

    return reads.finish({
        "status": "success",
        "api_endpoint": f"{base_url}{API_KEYS_PATH}",
        "api_endpoints_additional": [f"{base_url}{p}" for p in (APP_KEYS_PATH, TOKENS_PATH, USERS_PATH)],
        "data": {"api_keys": api_keys, "application_keys": app_keys, "access_tokens": tokens},
        "summary": {
            "max_key_age_days": max_age,
            "key_unused_days": unused_days,
            **figures("api_keys", api_keys, api_known),
            **figures("application_keys", app_keys, app_known),
            "application_keys_with_all_owner_rights": count(app_keys, app_known, "has_all_owner_rights"),
            "application_keys_owned_by_service_accounts": None if users is None or app_keys is None or not app_known
            else sum(1 for k in app_keys if k["owner"]["service_account"] is True),
            **figures("access_tokens", tokens, tokens_known),
            "access_tokens_by_type": None if tokens is None or not tokens_known else {
                t: sum(1 for k in tokens if k["type"] == t) for t in TOKEN_TYPES.values()},
            "access_tokens_that_never_expire": count(tokens, tokens_known, "never_expires"),
            "access_tokens_leaked": count(tokens, tokens_known, "leaked"),
        },
        "retrieved_at": current_timestamp(),
    })


def main() -> int:
    return run_fetcher("datadog_api_app_keys.json", get_api_app_keys, logger)


if __name__ == "__main__":
    sys.exit(main())
