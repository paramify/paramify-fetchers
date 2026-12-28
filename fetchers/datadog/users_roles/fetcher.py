#!/usr/bin/env python3
"""Datadog users, service accounts, roles and SAML role mappings, and who holds a privileged permission."""

import logging
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))

from datadog_access import (  # noqa: E402
    ADMIN_ROLE,
    MANAGED_ROLES,
    Reads,
    SettingError,
    attributes,
    complete,
    count_true,
    days_since,
    int_setting,
    list_setting,
    related_id,
    related_ids,
)
from datadog_client import current_timestamp, get_base_url, get_dd_headers  # noqa: E402
from datadog_paging import PagedRecords, error_result  # noqa: E402
from fetcher_run import run_fetcher  # noqa: E402

logger = logging.getLogger("datadog_users_roles")

USERS_PATH = "/api/v2/users"
ROLES_PATH = "/api/v2/roles"
PERMISSIONS_PATH = "/api/v2/permissions"
MAPPINGS_PATH = "/api/v2/authn_mappings"

LIST_USERS = "Datadog list users"
LIST_ROLES = "Datadog list roles"
LIST_PERMISSIONS = "Datadog list permissions"
LIST_MAPPINGS = "Datadog list SAML role mappings"

# The permissions behind the sensitive actions Datadog's secure configuration guide names:
# managing people, sign-in and keys, turning off the audit trail, deleting or unmasking data, billing.
PRIVILEGED_PERMISSIONS = (
    "user_access_manage", "service_account_write", "org_management", "org_connections_write",
    "org_app_keys_write", "api_keys_write", "api_keys_delete", "audit_logs_write",
    "data_scanner_write", "data_scanner_unmask", "logs_delete_data", "billing_edit",
)


def permission_names(reads: Reads) -> Optional[Dict[str, List[str]]]:
    """Each permission's names (its own, then its aliases) by id."""
    payload = reads.one(LIST_PERMISSIONS, PERMISSIONS_PATH, "data", list)
    if payload is None:
        return None
    return {p["id"]: [n for n in (attributes(p).get("name"), *(attributes(p).get("name_aliases") or [])) if n]
            for p in payload["data"] if isinstance(p, dict) and p.get("id")}


def role_record(item: Dict[str, Any], names: Optional[Dict[str, List[str]]], privileged: Set[str],
                members: Optional[Dict[str, List[str]]]) -> Dict[str, Any]:
    attrs = attributes(item)
    ids = related_ids(item, "permissions")
    found = None if names is None or ids is None else [names[i] for i in ids if names.get(i)]
    sensitive = None if found is None else sorted({n for alias in found for n in alias} & privileged)
    # A permission id with no name could be a privileged one, so it leaves the role unknown.
    unnamed = None if found is None or ids is None else len(ids) - len(found)
    return {
        "id": item.get("id"),
        "name": attrs.get("name"),
        "managed": attrs.get("name") in MANAGED_ROLES,
        "receives_permissions_from": attrs.get("receives_permissions_from"),
        "created_at": attrs.get("created_at"),
        "modified_at": attrs.get("modified_at"),
        "user_count": attrs.get("user_count"),
        "members": None if members is None else members.get(str(item.get("id")), []),
        "permissions": None if found is None else sorted(alias[0] for alias in found),
        "permissions_unnamed": unnamed,
        "privileged_permissions": sensitive,
        "privileged": True if sensitive else (False if unnamed == 0 else None),
    }


def account_state(attrs: Dict[str, Any]) -> str:
    if attrs.get("disabled") is True or attrs.get("status") == "Disabled":
        return "disabled"
    return "pending" if attrs.get("status") == "Pending" else "active"


def approval_names(item: Dict[str, Any]) -> Set[str]:
    """What an approved-list entry can match. Two service accounts can share an email, so theirs doesn't count."""
    attrs = attributes(item)
    names = [item.get("id"), attrs.get("handle"), None if attrs.get("service_account") else attrs.get("email")]
    return {str(n).lower() for n in names if n}


def user_record(item: Dict[str, Any], roles: Optional[Dict[str, Dict[str, Any]]], approved: List[str],
                inactive_days: int, now: datetime) -> Dict[str, Any]:
    attrs = attributes(item)
    state, service = account_state(attrs), attrs.get("service_account")
    ids = related_ids(item, "roles")
    held = [roles[i] for i in ids if i in roles] if roles is not None and ids is not None else []
    known = roles is not None and ids is not None and all(i in roles for i in ids)
    if any(r["privileged"] for r in held):
        privileged: Optional[bool] = True
    else:
        privileged = False if known and all(r["privileged"] is False for r in held) else None
    idle = days_since(attrs.get("last_login_time"), now)
    age = days_since(attrs.get("created_at"), now)
    since = idle if attrs.get("last_login_time") else age
    return {
        "id": item.get("id"),
        "name": attrs.get("name"),
        "email": attrs.get("email"),
        "state": state,
        "service_account": service,
        "mfa_enabled": attrs.get("mfa_enabled"),
        "verified": attrs.get("verified"),
        "created_at": attrs.get("created_at"),
        "modified_at": attrs.get("modified_at"),
        "last_login_at": attrs.get("last_login_time"),
        "days_since_last_login": idle,
        "inactive": None if since is None else since >= inactive_days,
        "roles": [r["name"] for r in held] if known else None,
        "privileged": privileged,
        "privileged_permissions": sorted({p for r in held for p in r["privileged_permissions"] or []}),
        "on_approved_list": None if not approved else bool(approval_names(item) & {a.lower() for a in approved}),
    }


def mapping_record(item: Dict[str, Any], roles: Optional[Dict[str, Dict[str, Any]]]) -> Dict[str, Any]:
    attrs = attributes(item)
    ident = related_id(item, "role")
    role = (roles or {}).get(ident or "")
    return {
        "id": item.get("id"),
        "attribute_key": attrs.get("attribute_key"),
        "attribute_value": attrs.get("attribute_value"),
        "role_id": ident,
        "role": role["name"] if role else None,
        "privileged": role["privileged"] if role else None,
        "created_at": attrs.get("created_at"),
        "modified_at": attrs.get("modified_at"),
    }


def without_roles(users: Optional[PagedRecords]) -> bool:
    """True when an account that is not disabled came back without its role list."""
    return any(related_ids(u, "roles") is None and account_state(attributes(u)) != "disabled" for u in users or [])


def members_by_role(users: Optional[PagedRecords]) -> Optional[Dict[str, List[str]]]:
    """The accounts that are not disabled, by role id; None unless every account and its roles were read."""
    if users is None or not complete(users) or without_roles(users):
        return None
    members: Dict[str, List[str]] = {}
    for user in users:
        attrs = attributes(user)
        if account_state(attrs) != "disabled":
            for role in related_ids(user, "roles") or []:
                members.setdefault(role, []).append(str(attrs.get("email") or attrs.get("name") or user.get("id")))
    return members


def recently(rows: Optional[List[Dict[str, Any]]], days: int, now: datetime) -> Optional[int]:
    if rows is None:
        return None
    ages = [[a for a in (days_since(r["created_at"], now), days_since(r["modified_at"], now)) if a is not None]
            for r in rows]
    return sum(1 for a in ages if a and min(a) <= days)


def get_users_roles() -> Dict[str, Any]:
    try:
        base_url, headers = get_base_url(), get_dd_headers()
        inactive_days = int_setting("DATADOG_USER_INACTIVE_DAYS", 90, 1, 3650) or 0
        changes_days = int_setting("DATADOG_CHANGES_DAYS", 30, 1, 3650) or 0
        approved = list_setting("DATADOG_APPROVED_PRIVILEGED_USERS")
        privileged_names = list_setting("DATADOG_PRIVILEGED_PERMISSIONS") or list(PRIVILEGED_PERMISSIONS)
    except (RuntimeError, SettingError) as e:
        return error_result(str(e), current_timestamp(), "bad_config")

    now = datetime.now(timezone.utc)
    reads = Reads(base_url, headers)
    user_items = reads.every(LIST_USERS, USERS_PATH)
    role_items = reads.every(LIST_ROLES, ROLES_PATH)
    names = permission_names(reads)
    mapping_items = reads.every(LIST_MAPPINGS, MAPPINGS_PATH)

    if role_items is not None and any(related_ids(r, "permissions") is None for r in role_items):
        reads.add_failure(LIST_ROLES, "a role came back without its permission list")
    if without_roles(user_items):
        reads.add_failure(LIST_USERS, "a user came back without their role list")

    members = members_by_role(user_items)
    all_roles = None if role_items is None else [
        role_record(r, names, set(privileged_names), members) for r in role_items]
    role_by_id = None if all_roles is None else {str(r["id"]): r for r in all_roles}
    users = None if user_items is None else [
        user_record(u, role_by_id, approved, inactive_days, now) for u in user_items]
    mappings = None if mapping_items is None else [mapping_record(m, role_by_id) for m in mapping_items]

    known_users = users if complete(user_items) else None
    known_roles = all_roles if complete(role_items) else None
    known_mappings = mappings if complete(mapping_items) else None
    enabled = None if known_users is None else [u for u in known_users if u["state"] != "disabled"]
    people = None if enabled is None else [u for u in enabled if u["service_account"] is not True]
    active_people = None if people is None else [u for u in people if u["state"] == "active"]
    # Unknown when any account's privilege is unknown: a shorter list would hide someone.
    privileged = None if enabled is None or known_roles is None or any(u["privileged"] is None for u in enabled) \
        else [u for u in enabled if u["privileged"]]
    known_names = {n for found in (names or {}).values() for n in found}

    return reads.finish({
        "status": "success",
        "api_endpoint": f"{base_url}{USERS_PATH}",
        "api_endpoints_additional": [f"{base_url}{p}" for p in (ROLES_PATH, PERMISSIONS_PATH, MAPPINGS_PATH)],
        "data": {"users": users, "roles": all_roles, "saml_role_mappings": mappings},
        "summary": {
            "users_by_state": None if known_users is None else {
                s: sum(1 for u in known_users if u["state"] == s and u["service_account"] is not True)
                for s in ("active", "pending", "disabled")},
            "service_accounts_enabled": None if enabled is None else sum(
                1 for u in enabled if u["service_account"] is True),
            "inactive_days": inactive_days,
            "active_users_inactive": None if active_people is None else count_true(
                u["inactive"] for u in active_people),
            "active_users_never_signed_in": None if active_people is None else sum(
                1 for u in active_people if not u["last_login_at"]),
            "active_users_with_mfa": None if active_people is None else count_true(
                u["mfa_enabled"] for u in active_people),
            "active_users_without_mfa": None if active_people is None else count_true(
                not u["mfa_enabled"] if isinstance(u["mfa_enabled"], bool) else None for u in active_people),
            "roles_total": None if known_roles is None else len(known_roles),
            "custom_roles": None if known_roles is None else sum(1 for r in known_roles if not r["managed"]),
            "roles_without_members": None if known_roles is None or members is None else [
                r["name"] for r in known_roles if not r["members"]],
            "privileged_permission_rule": privileged_names,
            "privileged_permissions_not_in_datadog": None if names is None else [
                p for p in privileged_names if p not in known_names],
            "privileged_roles": None if known_roles is None or any(r["privileged"] is None for r in known_roles)
            else [r["name"] for r in known_roles if r["privileged"]],
            "privileged_users": None if privileged is None else sum(
                1 for u in privileged if u["service_account"] is not True),
            "privileged_service_accounts": None if privileged is None else sum(
                1 for u in privileged if u["service_account"] is True),
            "admin_role_members": None if known_roles is None or members is None else sum(
                len(r["members"]) for r in known_roles if r["name"] == ADMIN_ROLE),
            "approved_privileged_users": approved or None,
            "privileged_not_approved": None if not approved or privileged is None else [
                u["email"] or u["name"] or u["id"] for u in privileged if not u["on_approved_list"]],
            "approved_users_not_found": None if not approved or known_users is None or user_items is None else [
                a for a in approved if not any(a.lower() in approval_names(u) for u in user_items
                                               if account_state(attributes(u)) != "disabled")],
            "saml_role_mappings": None if known_mappings is None else len(known_mappings),
            "saml_mappings_to_privileged_roles": None if known_mappings is None or known_roles is None
            else count_true(m["privileged"] for m in known_mappings),
            "changes_days": changes_days,
            "roles_changed_recently": recently(known_roles, changes_days, now),
            "saml_mappings_changed_recently": recently(known_mappings, changes_days, now),
        },
        "retrieved_at": current_timestamp(),
    })


def main() -> int:
    return run_fetcher("datadog_users_roles.json", get_users_roles, logger)


if __name__ == "__main__":
    sys.exit(main())
