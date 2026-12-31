#!/usr/bin/env python3
"""Who can use the Wazuh server API: each user with its roles, what those roles can change, and the built-in accounts."""

import logging
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from fetcher_run import run_fetcher  # noqa: E402
from wazuh_client import WazuhClient, collect_with, connect, count, evidence  # noqa: E402

logger = logging.getLogger("wazuh_api_access")

ADMINISTRATOR = 1  # id of the built-in role administrator
DASHBOARD_USER = 2  # the only user for which Wazuh applies its built-in sign-in rules
FIRST_CUSTOM_ID = 100  # Wazuh keeps the lower ids for what it makes itself
MANAGE_ACCESS = frozenset(f"security:{a}" for a in ("create", "create_user", "update", "delete", "edit_run_as", "update_config"))
MODES = {"white": True, "black": False}
LISTS = {"users": "user", "roles": "role", "policies": "policy", "rules": "rule"}
LIMITS = ("Only users of the Wazuh server API are read. People who sign in to the dashboard are users of the Wazuh indexer, and are not "
          "listed; a sign-in rule gives them the rights of a role. Wazuh does not show when a user last signed in, or if a "
          "built-in account still has its first password. Policies that deny an action are not subtracted, so a user can have "
          "fewer rights than shown.")


def changes(action: str) -> bool:
    """Whether an action does more than read. `x:read`, `x:read_config` and `x:status` only read."""
    verb = action.partition(":")[2]
    return not (verb.startswith("read") or verb == "status")


def read_lists(client: WazuhClient) -> Optional[Dict[str, List[Dict[str, Any]]]]:
    rights = [client.sees_every("security:read", f"{what}:id") for what in LISTS.values()]
    if not all(rights):
        return None
    lists = {name: client.get_all(f"list {name}", f"/security/{name}") for name in LISTS}
    return None if any(v is None for v in lists.values()) else lists


def join(client: WazuhClient, lists: Dict[str, List[Dict[str, Any]]], everybody: bool) -> Optional[Dict[str, Any]]:
    """Users and roles with the actions that they can take. With `everybody`, Wazuh allows whatever no policy denies."""
    policies = {p["id"]: p["policy"] for p in lists["policies"]}
    roles = {}
    for r in lists["roles"]:
        if any(p not in policies for p in r["policies"]):
            return client.fail("match roles with policies", "Mismatch", f"the role {r['name']} has a policy that is not in the list",
                               "partial_failure")
        actions = {a for p in r["policies"] if policies[p]["effect"] == "allow" for a in policies[p]["actions"]}
        roles[r["id"]] = {"id": r["id"], "name": r["name"], "built_in": r["id"] < FIRST_CUSTOM_ID, "users": len(r["users"]),
                          "sign_in_rules": len(r["rules"]), "can_change": sorted(a for a in actions if changes(a))}
    if any(r not in roles for rule in lists["rules"] for r in rule["roles"]):
        return client.fail("match sign-in rules with roles", "Mismatch", "a sign-in rule gives a role that is not in the list",
                           "partial_failure")
    by_rule = {who: {r for rule in lists["rules"] if rule["id"] >= FIRST_CUSTOM_ID or who for r in rule["roles"]}
               for who in (True, False)}
    users = []
    for u in lists["users"]:
        if any(r not in roles for r in u["roles"]):
            return client.fail("match users with roles", "Mismatch", f"the user {u['username']} has a role that is not in the list",
                               "partial_failure")
        # A user with allow_run_as says itself who it signs in for, so it can get the role of each sign-in rule that applies to it.
        extra = by_rule[u["id"] == DASHBOARD_USER] - set(u["roles"]) if u["allow_run_as"] else set()
        actions = {a for r in {*u["roles"], *extra} for a in roles[r]["can_change"]}
        users.append({
            "id": u["id"], "username": u["username"], "built_in": u["id"] < FIRST_CUSTOM_ID, "roles": [roles[r]["name"] for r in u["roles"]],
            "roles_through_sign_in_rules": sorted(roles[r]["name"] for r in extra), "administrator": ADMINISTRATOR in u["roles"], "can_change_something": everybody or bool(actions),
            "can_manage_access": everybody or bool(actions & MANAGE_ACCESS), "may_act_for_others": u["allow_run_as"],
        })
    if not any(u["administrator"] for u in users) and any(r["users"] for r in roles.values() if r["id"] == ADMINISTRATOR):
        return client.fail("find the administrators", "Mismatch", "the role administrator has users, but no user has the role",
                           "partial_failure")
    rules = [{"id": r["id"], "name": r["name"], "built_in": r["id"] < FIRST_CUSTOM_ID,
              "roles": [roles[i]["name"] for i in r["roles"]],
              "gives_administrator": ADMINISTRATOR in r["roles"],
              "can_manage_access": everybody or any(MANAGE_ACCESS & set(roles[i]["can_change"]) for i in r["roles"])}
             for r in lists["rules"]]
    return {"users": users, "roles": list(roles.values()), "sign_in_rules": rules}


def summarize(config: Dict[str, Any], found: Dict[str, Any]) -> Dict[str, Any]:
    users, roles, rules = (found.get(k) for k in ("users", "roles", "sign_in_rules"))
    return {
        "denied_unless_allowed": MODES.get(config.get("rbac_mode", "")),
        "sign_in_lasts_seconds": config.get("auth_token_exp_timeout"),
        "users": count(users, lambda u: True),
        "administrators": count(users, lambda u: u["administrator"]),
        "users_that_can_manage_access": count(users, lambda u: u["can_manage_access"]),
        "users_that_can_change_something": count(users, lambda u: u["can_change_something"]),
        "users_that_only_read": count(users, lambda u: not u["can_change_something"] and bool(u["roles"])),
        "users_without_role": count(users, lambda u: not u["roles"]),
        "users_that_may_act_for_others": count(users, lambda u: u["may_act_for_others"]),
        "built_in_users": None if users is None else [u["username"] for u in users if u["built_in"]],
        "built_in_administrators": count(users, lambda u: u["built_in"] and u["administrator"]),
        "custom_roles": count(roles, lambda r: not r["built_in"]),
        "custom_roles_that_can_change_something": count(roles, lambda r: not r["built_in"] and bool(r["can_change"])),
        "sign_in_rules_that_give_administrator": count(rules, lambda r: r["gives_administrator"]),
        "custom_sign_in_rules_that_can_manage_access": count(rules, lambda r: r["can_manage_access"] and not r["built_in"]),
    }


def read() -> Dict[str, Any]:
    client = connect((4, 5))
    config = client.get("read the access settings", "/security/config") or {}
    if config and (config.get("rbac_mode") not in MODES or "auth_token_exp_timeout" not in config):
        client.fail("read the access settings", "ValueError", "the answer has no rbac_mode or no auth_token_exp_timeout",
                    "partial_failure")
    lists = read_lists(client)
    found = join(client, lists, client.policies["rbac_mode"] == "black") if lists else None
    return evidence(client, summarize(config, found or {}), found or {}, LIMITS)


def collect() -> Dict[str, Any]:
    return collect_with(read, summarize({}, {}))


if __name__ == "__main__":
    sys.exit(run_fetcher("wazuh_api_access.json", collect, logger))
