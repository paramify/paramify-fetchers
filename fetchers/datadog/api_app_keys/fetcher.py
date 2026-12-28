#!/usr/bin/env python3
"""Datadog API keys, application keys and access tokens: owner, scopes, age and last use, never a key's value."""

import logging
import os
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))

from datadog_access import (  # noqa: E402
    MISSING,
    SECRET_SHAPE,
    Reads,
    SettingError,
    account_state,
    attributes,
    complete,
    count_true,
    days_since,
    int_setting,
    list_setting,
    related,
    related_id,
    without_keys,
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
    """Who made or owns a key. `state` is None when the key, or the user list, doesn't say."""
    ident = related_id(item, relationship)
    attrs = attributes((users or {}).get(ident or "", {}))
    if ident is None:
        state = "none" if related(item, relationship) is None else None
    elif users is None:
        state = None
    else:
        state = account_state(attrs) if ident in users else "not_found"
    return {"id": ident, "name": attrs.get("name"), "email": attrs.get("email"),
            "service_account": attrs.get("service_account"), "state": state}


def approved_setting() -> List[str]:
    """The names and ids in DATADOG_APPROVED_KEYS. An entry shaped like a key's value is refused, never repeated."""
    for place, entry in enumerate((os.environ.get("DATADOG_APPROVED_KEYS") or "").split(","), 1):
        if SECRET_SHAPE.search(entry):
            raise SettingError(f"entry {place} of DATADOG_APPROVED_KEYS looks like a key's value; use the key's name or id")
    return list_setting("DATADOG_APPROVED_KEYS")


def entries_for(item: Dict[str, Any], approved: List[str]) -> List[str]:
    """The approved entries that name this key: its exact name, or its id."""
    name, ident = str(attributes(item).get("name") or "").strip(), str(item.get("id")).lower()
    return [entry for entry in approved if entry == name or entry.lower() == ident]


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


def key_record(item: Dict[str, Any], owned_by: Dict[str, Any], used_field: str, max_age: int, unused_days: int,
               now: datetime, approved: List[str]) -> Dict[str, Any]:
    attrs = attributes(item)
    age, last_used = days_since(attrs.get("created_at"), now), attrs.get(used_field)
    return {
        "id": item.get("id"),
        "name": without_keys(attrs.get("name")),
        "created_at": attrs.get("created_at"),
        "age_days": age,
        "older_than_max_age": None if age is None else age > max_age,
        "last_used_at": last_used,
        "days_since_last_use": days_since(last_used, now),
        "unused": is_unused(last_used, age, unused_days, now) if used_field in attrs else None,
        "owner": owned_by,
        "orphaned": None if owned_by["state"] is None else owned_by["state"] in ("disabled", "not_found"),
        "on_approved_list": bool(entries_for(item, approved)) if approved else None,
    }


def scopes(item: Dict[str, Any]) -> Optional[List[str]]:
    """The scopes, empty when Datadog sends null for "no limit"; None when the response leaves them out."""
    found = attributes(item).get("scopes", MISSING)
    return None if found is MISSING else [str(s) for s in found or []]


def leaked(item: Dict[str, Any]) -> Optional[bool]:
    found = (item.get("relationships") or {}).get("leak_information")
    return found["data"] is not None if isinstance(found, dict) and "data" in found else None


def figures(name: str, records: Optional[List[Dict[str, Any]]], known: bool, approved: List[str]) -> Dict[str, Any]:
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
        f"{name}_not_approved": None if rows is None or not approved else sum(
            1 for r in rows if not r["on_approved_list"]),
    }


def owned_by_service_accounts(records: List[Dict[str, Any]]) -> Optional[int]:
    """None when an owner's record doesn't say whether it is a service account."""
    return count_true(r["owner"]["service_account"] for r in records if r["owner"]["state"] not in ("none", "not_found"))


def count(records: Optional[Iterable[Dict[str, Any]]], known: bool, field: str) -> Optional[int]:
    return count_true(r[field] for r in records) if known and records is not None else None


def get_api_app_keys() -> Dict[str, Any]:
    try:
        base_url, headers = get_base_url(), get_dd_headers()
        max_age = int_setting("DATADOG_MAX_KEY_AGE_DAYS", 90, 1, 3650) or 0
        unused_days = int_setting("DATADOG_KEY_UNUSED_DAYS", LAST_USE_WINDOW_DAYS, 1, 3650) or 0
        approved = approved_setting()
    except (RuntimeError, SettingError) as e:
        return error_result(str(e), current_timestamp(), "bad_config")

    now = datetime.now(timezone.utc)
    reads = Reads(base_url, headers)
    api_items = reads.every(LIST_API_KEYS, API_KEYS_PATH, never_empty=True)
    app_items = reads.every(LIST_APP_KEYS, APP_KEYS_PATH)
    token_items = reads.every(LIST_TOKENS, TOKENS_PATH)
    user_items = reads.every(LIST_USERS, USERS_PATH, never_empty=True)
    # A partial user list can't show that an owner is gone, so it is not used at all.
    users = {u["id"]: u for u in user_items} if user_items is not None and complete(user_items) else None
    for operation, items, field in ((LIST_API_KEYS, api_items, "created_by"), (LIST_APP_KEYS, app_items, "owned_by"),
                                    (LIST_TOKENS, token_items, "owned_by")):
        if any(related(i, field) is MISSING for i in items or []):
            reads.add_failure(operation, f"a record came back without {field}, which says whose it is")

    api_keys = None if api_items is None else [{
        **key_record(i, owner(i, "created_by", users), "date_last_used", max_age, unused_days, now,
                     approved),
        "category": attributes(i).get("category"),
        "modified_at": attributes(i).get("modified_at"),
        "remote_config_read_enabled": attributes(i).get("remote_config_read_enabled"),
    } for i in api_items]
    app_keys = None if app_items is None else [{
        **key_record(i, owner(i, "owned_by", users), "last_used_at", max_age, unused_days, now,
                     approved),
        "scopes": scopes(i),
        "has_all_owner_rights": None if scopes(i) is None else not scopes(i),
    } for i in app_items]
    tokens = None if token_items is None else [{
        **key_record(i, owner(i, "owned_by", users), "last_used_at", max_age, unused_days, now,
                     approved),
        "type": TOKEN_TYPES.get(str(i.get("type")), i.get("type")),
        "scopes": scopes(i),
        "expires_at": attributes(i).get("expires_at"),
        "never_expires": attributes(i)["expires_at"] is None if "expires_at" in attributes(i) else None,
        "leaked": leaked(i),
    } for i in token_items]

    api_known, app_known = complete(api_items), complete(app_items)
    # Without org_app_keys_read, Datadog can answer the token list with only the caller's own tokens. Only a full
    # application key list shows that the permission is there.
    tokens_known = complete(token_items) and app_known

    kinds = {"api_keys": (api_items, api_keys, api_known), "application_keys": (app_items, app_keys, app_known),
             "access_tokens": (token_items, tokens, tokens_known)}
    covered = {kind: Counter(entry for i in items or [] for entry in entries_for(i, approved))
               for kind, (items, _, _) in kinds.items()}
    judged = bool(approved) and all(known for _, _, known in kinds.values())

    return reads.finish({
        "status": "success",
        "api_endpoint": f"{base_url}{API_KEYS_PATH}",
        "api_endpoints_additional": [f"{base_url}{p}" for p in (APP_KEYS_PATH, TOKENS_PATH, USERS_PATH)],
        "data": {
            "api_keys": api_keys,
            "application_keys": app_keys,
            "access_tokens": tokens,
            "keys_not_approved": None if not judged else [
                {"kind": kind, "name": r["name"], "id": r["id"]}
                for kind, (_, records, _) in kinds.items() for r in records or [] if not r["on_approved_list"]],
            "keys_each_approved_entry_covers": None if not approved else [
                {"entry": entry, **{kind: covered[kind][entry] if known else None for kind, (_, _, known) in kinds.items()}}
                for entry in approved],
        },
        "summary": {
            "max_key_age_days": max_age,
            "key_unused_days": unused_days,
            **figures("api_keys", api_keys, api_known, approved),
            **figures("application_keys", app_keys, app_known, approved),
            "application_keys_with_all_owner_rights": count(app_keys, app_known, "has_all_owner_rights"),
            "application_keys_owned_by_service_accounts": None if users is None or app_keys is None or not app_known
            else owned_by_service_accounts(app_keys),
            **figures("access_tokens", tokens, tokens_known, approved),
            "access_tokens_by_type": None if tokens is None or not tokens_known else {
                **{t: sum(1 for k in tokens if k["type"] == t) for t in TOKEN_TYPES.values()},
                "other": sum(1 for k in tokens if k["type"] not in TOKEN_TYPES.values())},
            "access_tokens_that_never_expire": count(tokens, tokens_known, "never_expires"),
            "access_tokens_leaked": count(tokens, tokens_known, "leaked"),
            "approved_keys": approved or None,
            "approved_keys_covering_several": None if not judged else [
                e for e in approved if sum(c[e] for c in covered.values()) > 1],
            "approved_keys_not_found": None if not judged else [
                e for e in approved if not any(c[e] for c in covered.values())],
        },
        "retrieved_at": current_timestamp(),
    })


def main() -> int:
    return run_fetcher("datadog_api_app_keys.json", get_api_app_keys, logger)


if __name__ == "__main__":
    sys.exit(main())
