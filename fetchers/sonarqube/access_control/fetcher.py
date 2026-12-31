#!/usr/bin/env python3
"""Who can sign in to SonarQube, who can administer it and its quality gates, and how old their tokens are."""

import logging
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from fetcher_run import run_fetcher  # noqa: E402
from sonarqube_client import (  # noqa: E402
    SonarQubeClient,
    age_of,
    collect_with,
    connect,
    count,
    evidence,
    full_days,
    int_setting,
    older_than_days,
)

logger = logging.getLogger("sonarqube_access_control")

INACTIVE_ENV = "SONARQUBE_USER_INACTIVE_DAYS"
ADMIN = "Administer System"
FORCE_AUTH = "sonar.forceAuthentication"
PROVIDERS = {f"sonar.auth.{name}.enabled": name for name in ("saml", "github", "gitlab", "bitbucket")}
LAST_SEEN = "sonarQubeLastConnectionDate"
ANYONE = "Anyone"  # every account, and people who are not signed in; removed in 2026.6
LIMITS = ("Permissions on single projects, and accounts allowed to edit one quality gate only, are not read. SonarQube gives no creation date for an account, so one that never "
          "connected can be new. Connection dates are up to an hour behind. A sign-in provider set in sonar.properties, such "
          "as LDAP, shows only through the accounts that came from it.")


def read_settings(client: SonarQubeClient) -> Dict[str, Any]:
    values = client.get("read the sign-in settings", "/api/settings/values", {"keys": ",".join([FORCE_AUTH, *PROVIDERS])},
                        field="settings")
    if values is None:
        return {"force_authentication": None, "sign_in_providers_enabled": None}
    on = {s.get("key"): s.get("value") == "true" for s in values}
    if FORCE_AUTH not in on:
        client.fail("read the sign-in settings", "ValueError", f"the answer has no {FORCE_AUTH}", "partial_failure")
    return {"force_authentication": on.get(FORCE_AUTH),
            "sign_in_providers_enabled": [name for key, name in PROVIDERS.items() if on.get(key)]}


def read_groups(client: SonarQubeClient) -> Optional[List[Dict[str, Any]]]:
    """Every group that holds a global permission, plus the default group, which every account belongs to."""
    granted = client.get_all("list global permissions of groups", "/api/permissions/groups", "groups", "name", needs=ADMIN)
    groups = client.get_all("list groups", "/api/v2/authorizations/groups", "groups", "id", needs=ADMIN)
    if granted is None or groups is None:
        return None
    permissions = {g["name"]: sorted(g.get("permissions") or []) for g in granted}
    unmatched = {name for name, held in permissions.items() if held} - {g["name"] for g in groups} - {ANYONE}
    if unmatched:
        return client.fail("list groups", "Mismatch", f"no group list entry for {', '.join(sorted(unmatched))}, which holds a global "
                           "permission", "partial_failure")
    defaults = sum(1 for g in groups if g.get("default") is True)
    if defaults != 1:
        return client.fail("find the default group", "Mismatch", f"SonarQube marks {defaults} groups as the default group, not 1",
                           "partial_failure")
    records = []
    for group in groups:
        held = permissions.get(group["name"], [])
        if held or group.get("default"):
            members = client.get_all(f"list the members of {group['name']}", "/api/v2/authorizations/group-memberships",
                                     "groupMemberships", "id", {"groupId": group["id"]}, needs=ADMIN)
            records.append({"name": group["name"], "every_account": bool(group.get("default")), "managed": group.get("managed"),
                            "global_permissions": held,
                            "member_ids": None if members is None else {m["userId"] for m in members}})
    if permissions.get(ANYONE):
        records.append({"name": ANYONE, "every_account": False, "managed": None, "global_permissions": permissions[ANYONE],
                        "member_ids": set()})
    return records


def read_user(client: SonarQubeClient, user: Dict[str, Any], groups: Optional[List[Dict[str, Any]]],
              direct: Optional[Dict[str, List[str]]], inactive_days: Optional[int]) -> Dict[str, Any]:
    login = user["login"]
    tokens = client.get(f"list the tokens of {login}", "/api/user_tokens/search", {"login": login}, needs=ADMIN, field="userTokens")
    if any(not t.get("type") for t in tokens or []):
        tokens = client.fail(f"list the tokens of {login}", "ValueError", "a token has no type", "partial_failure")
    via: Optional[Dict[str, List[str]]] = None
    if groups is not None and direct is not None and all(g["member_ids"] is not None for g in groups):
        via = {}
        for source, held in [("direct grant", direct.get(login, []))] + [
                (f"group {g['name']}", g["global_permissions"]) for g in groups if g["name"] == ANYONE or user["id"] in g["member_ids"]]:
            for permission in held:
                via.setdefault(permission, []).append(source)
    seen = [d for d in (user[LAST_SEEN], user.get("sonarLintLastConnectionDate")) if d]
    last = max(seen, default=None)
    return {
        "login": login, "local": user.get("local"), "managed": user.get("managed"), "identity_provider": user.get("externalProvider"),
        "last_connection": last, "days_since_last_connection": full_days(age_of(last)),
        "inactive": older_than_days(age_of(last), inactive_days),
        "global_permissions": via,
        "administrator": None if via is None else "admin" in via,
        "gate_administrator": None if via is None else "gateadmin" in via,
        "tokens": None if tokens is None else [
            {"type": t.get("type"), "created": t.get("createdAt"), "last_used": t.get("lastConnectionDate"),
             "expires": t.get("expirationDate"), "expired": bool(t.get("isExpired"))} for t in tokens],
    }


def summarize(settings: Dict[str, Any], groups: Optional[List[Dict[str, Any]]], users: Optional[List[Dict[str, Any]]],
              inactive_days: Optional[int]) -> Dict[str, Any]:
    admins = None if users is None or any(u["administrator"] is None for u in users) else [u for u in users if u["administrator"]]
    tokens = None if users is None or any(u["tokens"] is None for u in users) else [
        {**t, "administrator": u["administrator"]} for u in users for t in u["tokens"]]
    usable = None if tokens is None else [t for t in tokens if not t["expired"]]

    def inactive(user: Dict[str, Any]) -> Optional[bool]:
        return False if user["last_connection"] is None else user["inactive"]

    def held_by(test: Any) -> Optional[List[str]]:
        return None if groups is None else sorted({p for g in groups if test(g) for p in g["global_permissions"]})

    return {
        **settings,
        "users_active": count(users, lambda u: True),
        "users_local": count(users, lambda u: u["local"]),
        "users_from_identity_provider": count(users, lambda u: None if u["local"] is None else not u["local"]),
        "administrators": count(admins, lambda u: True),
        "administrators_local": count(admins, lambda u: u["local"]),
        "gate_administrators": count(users, lambda u: u["gate_administrator"]),
        "users_with_direct_global_permission": count(
            users, lambda u: None if u["global_permissions"] is None
            else any("direct grant" in v for v in u["global_permissions"].values())),
        "every_account_global_permissions": held_by(lambda g: g["every_account"]),
        "anyone_global_permissions": held_by(lambda g: g["name"] == ANYONE),
        "user_inactive_days": inactive_days,
        "users_never_connected": count(users, lambda u: u["last_connection"] is None),
        "administrators_never_connected": count(admins, lambda u: u["last_connection"] is None),
        "users_inactive": count(users, inactive) if inactive_days else None,
        "administrators_inactive": count(admins, inactive) if inactive_days else None,
        "tokens_usable": count(usable, lambda t: True),
        "tokens_usable_without_expiry": count(usable, lambda t: t["expires"] is None),
        "administrator_tokens_without_expiry": count(
            usable, lambda t: None if t["administrator"] is None
            else t["administrator"] and t["type"] == "USER_TOKEN" and t["expires"] is None),
        "tokens_expired": count(tokens, lambda t: t["expired"]),
    }


def read() -> Dict[str, Any]:
    inactive_days = int_setting(INACTIVE_ENV)
    client = connect()
    settings = read_settings(client)
    groups = users = None
    if "admin" in client.token_permissions:
        groups = read_groups(client)
        granted = client.get_all("list global permissions of users", "/api/permissions/users", "users", "login", needs=ADMIN)
        direct = None if granted is None else {u["login"]: u.get("permissions") or [] for u in granted}
        listed = client.get_all("list users", "/api/v2/users-management/users", "users", "id", {"active": "true"}, needs=ADMIN)
        if any(LAST_SEEN not in u or "local" not in u for u in listed or []):
            client.fail("list users", "ValueError", f"the answer has no {LAST_SEEN} or local field", "partial_failure")
            listed = None
        users = client.each("users", listed, lambda u: read_user(client, u, groups, direct, inactive_days))
        if users is not None and all(u["administrator"] is False for u in users):
            # The token's own account is one, so an empty answer means the permissions were not read right.
            client.fail("find the administrators", "Mismatch", "no administrator was found, but the token's account is one",
                        "partial_failure")
            users = [{**u, "administrator": None, "gate_administrator": None, "global_permissions": None} for u in users]
    else:
        # A plain token still gets a user list, but without connection dates or permissions.
        client.fail("read users, groups and permissions", "MissingPermission", f"the token's account needs {ADMIN}", "not_authorized")
    shown = None if groups is None else [
        {**{k: v for k, v in g.items() if k != "member_ids"},
         "members": None if g["member_ids"] is None else len(g["member_ids"])} for g in groups]
    result = evidence(client, summarize(settings, groups, users, inactive_days), {"groups": shown, "users": users})
    result["metadata"]["limits"] = LIMITS
    return result


def collect() -> Dict[str, Any]:
    return collect_with(read, summarize({"force_authentication": None, "sign_in_providers_enabled": None}, None, None, None))


if __name__ == "__main__":
    sys.exit(run_fetcher("sonarqube_access_control.json", collect, logger))
