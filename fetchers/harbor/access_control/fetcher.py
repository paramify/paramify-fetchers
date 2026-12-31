#!/usr/bin/env python3
"""How people sign in to Harbor, who administers it, and who has which role in each project."""

import logging
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from fetcher_run import run_fetcher  # noqa: E402
from harbor_client import (  # noqa: E402
    NO_PROJECTS,
    HarborClient,
    collect_with,
    connect,
    count,
    evidence,
    list_projects,
)

logger = logging.getLogger("harbor_access_control")

LOCAL = "db_auth"
BUILT_IN = 1  # the user number of the administrator that Harbor installs
SIGN_IN = {"sign_in_mode": "auth_mode", "self_registration": "self_registration", "who_can_create_projects": "project_creation_restriction"}
LIMITS = ("Harbor does not say when an account last signed in. A group member is counted as one group, because Harbor does not "
          "list the people in it. Robot accounts are in harbor_robot_accounts.")


def read_sign_in(client: HarborClient) -> Dict[str, Any]:
    missing = [key for key in SIGN_IN.values() if client.system.get(key) is None]
    if missing:
        client.fail("read the sign-in settings", "ValueError", f"the answer has no {', '.join(missing)}", "partial_failure")
    return {field: client.system.get(key) for field, key in SIGN_IN.items()}


def read_users(client: HarborClient) -> Optional[List[Dict[str, Any]]]:
    """Every account. Harbor leaves its built-in administrator out of the list, so that one is read by number."""
    listed = client.get_all("list users", "/users", "user_id", needs="User: List")
    built_in = client.get("read the built-in administrator", f"/users/{BUILT_IN}", needs="User: Read", field="sysadmin_flag")
    if listed is None or built_in is None:
        return None
    if any("sysadmin_flag" not in u for u in listed):
        return client.fail("list users", "ValueError", "a user has no administrator flag", "partial_failure")
    return [{"username": u["username"], "built_in": u["user_id"] == BUILT_IN, "administrator": u["sysadmin_flag"] is True,
             "created": u.get("creation_time")} for u in {u["user_id"]: u for u in [built_in, *listed]}.values()]


def read_members(client: HarborClient, project: Dict[str, Any]) -> Dict[str, Any]:
    members = client.get_all(f"list the members of {project['name']}", f"/projects/{project['project_id']}/members", "id",
                             needs="Project Member: List")
    return {"project": project["name"], "members": None if members is None else [
        {"name": m.get("entity_name"), "type": {"u": "user", "g": "group"}.get(m.get("entity_type"), "unknown"), "role": m.get("role_name")}
        for m in members]}


def summarize(sign_in: Dict[str, Any], users: Optional[List[Dict[str, Any]]], listed: Dict[str, Any],
              projects: Optional[List[Dict[str, Any]]]) -> Dict[str, Any]:
    members = None if projects is None or any(p["members"] is None for p in projects) else [m for p in projects for m in p["members"]]
    admins = None if members is None else [m for m in members if m["role"] == "projectAdmin"]
    return {
        **sign_in,
        "users": count(users, lambda u: True),
        "administrators": count(users, lambda u: u["administrator"]),
        "administrators_besides_built_in": count(users, lambda u: u["administrator"] and not u["built_in"]),
        "administrator_list_complete": True if users is not None and sign_in["sign_in_mode"] == LOCAL else None,
        **listed,
        "project_memberships": count(members, lambda m: True),
        "memberships_by_role": None if members is None else dict(sorted(Counter(str(m["role"]) for m in members).items())),
        "memberships_of_users": count(members, lambda m: m["type"] == "user"),
        "memberships_of_groups": count(members, lambda m: m["type"] == "group"),
        "users_who_administer_a_project": None if admins is None else len({m["name"] for m in admins if m["type"] == "user"}),
        "groups_that_administer_a_project": None if admins is None else len({m["name"] for m in admins if m["type"] == "group"}),
    }


def read() -> Dict[str, Any]:
    client = connect()
    sign_in = read_sign_in(client)
    users = read_users(client)
    if sign_in["sign_in_mode"] != LOCAL:
        client.unavailable["find administrators from a group"] = (
            "with this sign-in mode, a group of the identity provider can give administrator rights; only a Harbor administrator can "
            "read which group, and Harbor does not mark its members")
    found, listed = list_projects(client)
    projects = client.each("projects", found, lambda p: read_members(client, p))
    return evidence(client, summarize(sign_in, users, listed, projects), {"users": users, "projects": projects}, LIMITS)


def collect() -> Dict[str, Any]:
    return collect_with(read, summarize(dict.fromkeys(SIGN_IN), None, dict(NO_PROJECTS), None))


if __name__ == "__main__":
    sys.exit(run_fetcher("harbor_access_control.json", collect, logger))
