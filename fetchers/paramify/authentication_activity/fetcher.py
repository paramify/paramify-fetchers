#!/usr/bin/env python3
"""Paramify sign-ins and changes to its authentication settings, from the workspace audit log."""

import logging
import os
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
import ver_common as vc  # noqa: E402
from fetcher_run import run_fetcher  # noqa: E402
from paramify_read import Client, ConfigError, ReadError  # noqa: E402

logger = logging.getLogger("paramify_authentication_activity")

OUTPUT_NAME = "paramify_authentication_activity.json"
DEFAULT_LOOKBACK_DAYS = 30
PAGE_SIZE = 500
MAX_PAGES = 1000
# An authentication change can also be recorded under the general WORKSPACE type, which holds other settings too.
AUTH_SETTING_TYPES = ("AUTHENTICATION_SETTINGS", "OKTA_SETTINGS", "SAML_SETTINGS", "SCIM_SETTINGS")
WORKSPACE_TYPE = "WORKSPACE"
# Identity provider settings hold credentials, so their old and new values stay out of the evidence.
VALUES_KEPT_FOR = ("AUTHENTICATION_SETTINGS",)
ACTOR_ID_FIELDS = {"USER": "userId", "API_KEY": "apiKeyId", "OAUTH_CLIENT": "oauthClientId"}

LIMITATIONS = [
    "The Paramify API returns the activity log, not the settings themselves, so this evidence does not show the "
    "current session timeout, allowed sign-in methods, IP restrictions, or Okta, SAML and SCIM configuration.",
    "The log records completed sign-ins. It does not give the sign-in method, and failed sign-ins are not in it.",
    "Changes recorded under the general WORKSPACE type can be authentication changes or other workspace changes, "
    "such as creating an API key; the log does not say which, so they are listed and counted apart.",
    "Trust Center visitors are not workspace users, and their sign-ins are not in this log.",
]


def lookback_days() -> int:
    raw = os.environ.get("PARAMIFY_AUTH_LOOKBACK_DAYS", "").strip()
    try:
        days = int(raw) if raw else DEFAULT_LOOKBACK_DAYS
    except ValueError:
        days = 0
    if days < 1:
        raise ConfigError("PARAMIFY_AUTH_LOOKBACK_DAYS must be a whole number of days, 1 or more")
    return days


def read_log(client: Client, start_date: str, wanted: Dict[str, str]) -> List[Dict[str, Any]]:
    """Every audit log entry since start_date matching the filter, following the cursor to the last page."""
    label = "GET /audit-logs (" + ", ".join(wanted.values()) + ")"
    params: Dict[str, Any] = {**wanted, "startDate": start_date, "limit": PAGE_SIZE}
    rows: List[Dict[str, Any]] = []
    seen = set()
    for _ in range(MAX_PAGES):
        body = client.get_json("/audit-logs", params, label)
        data, pagination = body.get("data"), body.get("pagination")
        if not isinstance(data, list) or not isinstance(pagination, dict) or "hasMore" not in pagination:
            raise ReadError(label, "InvalidResponse", "the response has no data list or pagination")
        for row in data:
            resource = row.get("resource") if isinstance(row, dict) else None
            if not isinstance(resource, dict) or row.get("type") != wanted["activityTypes"] \
                    or wanted.get("resourceType", resource.get("type")) != resource.get("type"):
                raise ReadError(label, "InvalidResponse", "returned an entry the filter should have left out")
            rows.append(row)
        if not pagination["hasMore"]:
            return rows
        cursor = pagination.get("nextCursor")
        if not cursor or cursor in seen:
            raise ReadError(label, "InvalidResponse", "reported more pages with no new cursor")
        seen.add(cursor)
        params["cursor"] = cursor
    raise ReadError(label, "InvalidResponse", f"more than {MAX_PAGES} pages")


def actor_of(row: Dict[str, Any]) -> Dict[str, Any]:
    actor = row.get("actor") if isinstance(row.get("actor"), dict) else {}
    kind = actor.get("kind")
    return {"kind": kind, "id": actor.get(ACTOR_ID_FIELDS.get(kind, "")), "name": actor.get("name"),
            "email": actor.get("email"), "role": actor.get("workspaceUserType")}


def is_attributed(row: Dict[str, Any]) -> bool:
    """Whether the entry names who acted: an id for a user, API key or OAuth client; a name for the kinds with no id."""
    actor = actor_of(row)
    if actor["kind"] in ACTOR_ID_FIELDS:
        return bool(actor["id"])
    return actor["kind"] in ("DELETED_USER", "AUTOMATED", "SCIM") and bool(actor["name"])


def sign_in_record(row: Dict[str, Any]) -> Dict[str, Any]:
    return {"id": row.get("id"), "timestamp": row.get("timestamp"), "actor": actor_of(row),
            "attributed": is_attributed(row)}


def without_repeated_identity(record: Dict[str, Any]) -> Dict[str, Any]:
    """The sign-in without the name and email, which users lists once per id. An actor with no id keeps its name."""
    actor = record["actor"]
    kept = {"kind": actor["kind"], "id": actor["id"], "role": actor["role"]}
    return {**record, "actor": kept if actor["id"] else {**kept, "name": actor["name"]}}


def change_record(row: Dict[str, Any]) -> Dict[str, Any]:
    action = row.get("action") if isinstance(row.get("action"), dict) else {}
    changes = action.get("changes") if isinstance(action.get("changes"), list) else []
    area = row["resource"]["type"]
    return {"id": row.get("id"), "timestamp": row.get("timestamp"), "setting_area": area, "verb": action.get("verb"),
            "actor": actor_of(row), "attributed": is_attributed(row), "values_recorded": len(changes),
            "changes": changes if area in VALUES_KEPT_FOR else None}


def users_of(sign_ins: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """One row per person who signed in, newest sign-in first."""
    users: Dict[Any, Dict[str, Any]] = {}
    for record in sorted(sign_ins, key=lambda r: r["timestamp"] or "", reverse=True):
        actor = record["actor"]
        user = users.setdefault((actor["kind"], actor["id"] or actor["name"]),
                                {"actor": actor, "sign_ins": 0, "last_sign_in": record["timestamp"]})
        user["sign_ins"] += 1
    return list(users.values())


def summarize(days: int, start_date: str, end: str, sign_ins: Optional[List[Dict[str, Any]]],
              changes: Dict[str, Optional[List[Dict[str, Any]]]]) -> Dict[str, Any]:
    areas = [changes[t] for t in AUTH_SETTING_TYPES]
    auth = None if any(a is None for a in areas) else [r for a in areas for r in a or []]
    workspace = changes[WORKSPACE_TYPE]
    everything = None if sign_ins is None or auth is None or workspace is None else sign_ins + auth + workspace
    times = [r["timestamp"] for r in sign_ins or [] if r["timestamp"]]
    return {
        "lookback_days": days,
        "window_start": start_date,
        "window_end": end,
        "sign_ins": None if sign_ins is None else len(sign_ins),
        "users_signed_in": None if sign_ins is None else len(users_of(sign_ins)),
        "sign_ins_by_role": None if sign_ins is None else dict(
            sorted(Counter(r["actor"]["role"] or "UNKNOWN" for r in sign_ins).items())),
        "newest_sign_in": max(times) if times else None,
        "authentication_setting_changes": None if auth is None else len(auth),
        "changes_by_setting_area": {t: None if changes[t] is None else len(changes[t] or [])
                                    for t in AUTH_SETTING_TYPES},
        "workspace_setting_changes": None if workspace is None else len(workspace),
        # Null with no sign-in: an empty log proves nothing about what the log records.
        "unattributed_entries": sum(not r["attributed"] for r in everything) if everything and sign_ins else None,
        "limitations": LIMITATIONS,
    }


def collect() -> Dict[str, Any]:
    now = datetime.now(timezone.utc)
    result: Dict[str, Any] = {"status": "error", "metadata": {"datetime": vc.current_timestamp(),
                                                              "partial_failure": False, "api_failures": []}}
    try:
        days, client = lookback_days(), Client()
    except ConfigError as exc:
        return {**result, "error_code": "bad_config", "message": str(exc)}
    start_date = (now - timedelta(days=days)).strftime("%Y-%m-%d")
    errors: List[ReadError] = []

    def read(wanted: Dict[str, str]) -> Optional[List[Dict[str, Any]]]:
        try:
            return read_log(client, start_date, wanted)
        except ReadError as exc:
            errors.append(exc)
            return None

    rows = read({"activityTypes": "AUTHENTICATION"})
    sign_ins = None if rows is None else [sign_in_record(r) for r in rows]
    changes: Dict[str, Optional[List[Dict[str, Any]]]] = {}
    for area in (*AUTH_SETTING_TYPES, WORKSPACE_TYPE):
        found = read({"activityTypes": "HISTORY", "resourceType": area})
        changes[area] = None if found is None else [change_record(r) for r in found]

    result["metadata"].update(paramify_api_base_url=client.base_url, partial_failure=bool(errors),
                              api_failures=[e.as_failure() for e in errors])
    if errors:
        codes = {e.code for e in errors}
        result["error_code"] = codes.pop() if len(codes) == 1 else "partial_failure"
        result["message"] = (f"{len(errors)} audit log read(s) failed, so unattributed_entries is null: "
                             + "; ".join(f"{e.operation}: {e.type}: {e.message}" for e in errors[:3]))
    else:
        result["status"] = "success"
    result.update(
        users=users_of(sign_ins or []),
        sign_ins=[without_repeated_identity(r) for r in sign_ins or []],
        authentication_setting_changes=[r for t in AUTH_SETTING_TYPES for r in changes[t] or []],
        workspace_setting_changes=changes[WORKSPACE_TYPE] or [],
        summary=summarize(days, start_date, result["metadata"]["datetime"], sign_ins, changes),
    )
    return result


if __name__ == "__main__":
    sys.exit(run_fetcher(OUTPUT_NAME, collect, logger))
