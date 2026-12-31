#!/usr/bin/env python3
"""Harbor robot accounts: when each one expires, what it can do, and in which projects."""

import logging
import math
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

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
    int_setting,
    iso,
    list_projects,
    moment,
)

logger = logging.getLogger("harbor_robot_accounts")

MAX_LIFETIME_ENV = "HARBOR_MAX_ROBOT_LIFETIME_DAYS"
NEVER = -1
READ_ACTIONS = ("read", "list", "pull")
ACCOUNTS = ("user", "ldap-user", "user-group", "member", "robot")
LIMITS = ("Harbor does not say when a robot account was last used or when its secret was last changed. Scripts that sign in as a "
          "person, with a password or a CLI secret, are not robot accounts and are not in this list.")


def lifetime_days(robot: Dict[str, Any]) -> Optional[int]:
    """Days from creation to expiry; None when it never expires or has no creation date. Harbor's own `duration` can be 0
    for a robot account from an old version that lives for years."""
    created = moment(robot.get("creation_time"))
    if created is None or robot["expires_at"] == NEVER:
        return None
    # Harbor adds calendar days, so a change of the clock can make the life an hour longer.
    return math.ceil((robot["expires_at"] - created.timestamp()) / 86400 - 0.1)


def read_robot(robot: Dict[str, Any], max_lifetime: Optional[int], projects: Set[str]) -> Dict[str, Any]:
    expires, lifetime = robot["expires_at"], lifetime_days(robot)
    allowed = [(p, a) for p in robot.get("permissions") or [] for a in p.get("access") or []]

    def where(resource: str, action: str) -> Set[Any]:
        return {p.get("namespace") for p, a in allowed if a.get("resource") in (resource, "*") and a.get("action") in (action, "*")}

    # An account that can read an artifact in one project and create one in another can copy the image there without a push.
    push = where("repository", "push") | (where("artifact", "create") if where("artifact", "read") else set())
    changes = [(p, a) for p, a in allowed if a.get("action") not in READ_ACTIONS]
    if robot.get("disable"):
        state = "disabled"
    else:
        state = "active" if expires == NEVER or expires > time.time() else "expired"
    over: Optional[bool] = None
    if max_lifetime and (expires == NEVER or lifetime is not None):
        over = expires == NEVER or lifetime > max_lifetime
    return {
        "name": robot["name"], "level": robot.get("level"), "state": state, "created": robot.get("creation_time"),
        "expires": iso(expires), "never_expires": expires == NEVER, "lifetime_days": lifetime,
        "over_max_lifetime": over,
        "projects": sorted({p["namespace"] for p in robot.get("permissions") or [] if p.get("kind") == "project"}),
        "every_project": any(p.get("kind") == "project" and p.get("namespace") == "*" for p in robot.get("permissions") or []),
        "push_projects": sorted(push), "push_to_every_project": "*" in push or robot.get("level") != "project" and bool(projects) and projects <= push,
        "can_manage_accounts": any(a.get("resource") in (*ACCOUNTS, "*") for _, a in changes),
        "read_only": not changes,
        "permissions": sorted({f"{p.get('kind')} {a.get('resource')}: {a.get('action')}" for p, a in allowed}),
    }


def list_robots(client: HarborClient, projects: Optional[List[Dict[str, Any]]]) -> Optional[List[Dict[str, Any]]]:
    """System robots, then the robots of each project: Harbor has no single list of both."""
    needs = "Robot Account: List"
    system = client.get_all("list the system robot accounts", "/robots", "id", needs=f"{needs} (system)")
    lists = client.each("projects", projects, lambda p: client.get_all(
        f"list the robot accounts of {p['name']}", "/robots", "id", {"q": f"Level=project,ProjectID={p['project_id']}"},
        needs=f"{needs} (project)"))
    if system is None or lists is None or any(entry is None for entry in lists):
        return None
    robots = [r for entry in (system, *lists) for r in entry]
    if any("expires_at" not in r or "name" not in r for r in robots):
        return client.fail("list the robot accounts", "ValueError", "a robot account has no expiry field", "partial_failure")
    return robots


def summarize(listed: Dict[str, Any], robots: Optional[List[Dict[str, Any]]], max_lifetime: Optional[int]) -> Dict[str, Any]:
    active = None if robots is None else [r for r in robots if r["state"] == "active"]
    lives = None if active is None else [r["lifetime_days"] for r in active if not r["never_expires"]]
    return {
        **listed,
        "robots": count(robots, lambda r: True),
        "robots_system": count(robots, lambda r: r["level"] == "system"),
        "robots_project": count(robots, lambda r: r["level"] == "project"),
        "robots_disabled": count(robots, lambda r: r["state"] == "disabled"),
        "robots_expired": count(robots, lambda r: r["state"] == "expired"),
        "robots_active": count(active, lambda r: True),
        "active_without_expiry": count(active, lambda r: r["never_expires"]),
        "longest_active_lifetime_days": None if lives is None or None in lives else max(lives, default=None),
        "max_robot_lifetime_days": max_lifetime,
        "active_over_max_lifetime": count(active, lambda r: r["over_max_lifetime"]) if max_lifetime else None,
        "active_on_every_project": count(active, lambda r: r["every_project"]),
        "active_read_only": count(active, lambda r: r["read_only"]),
        "active_can_push": count(active, lambda r: bool(r["push_projects"])),
        "active_can_push_to_every_project": count(active, lambda r: r["push_to_every_project"]),
        "active_can_manage_accounts": count(active, lambda r: r["can_manage_accounts"]),
    }


def read() -> Dict[str, Any]:
    max_lifetime = int_setting(MAX_LIFETIME_ENV)
    client = connect()
    projects, listed = list_projects(client)
    found = list_robots(client, projects)
    # Harbor lets nobody push to a proxy cache.
    names = {p["name"] for p in projects or [] if not p.get("registry_id")}
    robots = None if found is None else [read_robot(r, max_lifetime, names) for r in found]
    return evidence(client, summarize(listed, robots, max_lifetime), {"robots": robots}, LIMITS)


def collect() -> Dict[str, Any]:
    return collect_with(read, summarize(dict(NO_PROJECTS), None, None))


if __name__ == "__main__":
    sys.exit(run_fetcher("harbor_robot_accounts.json", collect, logger))
