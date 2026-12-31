#!/usr/bin/env python3
"""Harbor robot accounts: when each one expires, what it can do, and in which projects."""

import logging
import sys
import time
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
    int_setting,
    iso,
    list_projects,
)

logger = logging.getLogger("harbor_robot_accounts")

MAX_LIFETIME_ENV = "HARBOR_MAX_ROBOT_LIFETIME_DAYS"
NEVER = -1
READ_ACTIONS = ("read", "list", "pull")
ACCOUNTS = ("user", "ldap-user", "user-group", "member", "robot")
LIMITS = ("Harbor does not say when a robot account was last used or when its secret was last changed. Scripts that sign in as a "
          "person, with a password or a CLI secret, are not robot accounts and are not in this list.")


def read_robot(robot: Dict[str, Any], max_lifetime: Optional[int]) -> Dict[str, Any]:
    expires, lifetime = robot["expires_at"], robot.get("duration")
    allowed = [(p, a) for p in robot.get("permissions") or [] for a in p.get("access") or []]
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
        "expires": iso(expires), "never_expires": expires == NEVER, "lifetime_days": lifetime if lifetime != NEVER else None,
        "over_max_lifetime": over,
        "projects": sorted({p["namespace"] for p in robot.get("permissions") or [] if p.get("kind") == "project"}),
        "every_project": any(p.get("kind") == "project" and p.get("namespace") == "*" for p in robot.get("permissions") or []),
        "can_push": any(a.get("resource") in ("repository", "*") and a.get("action") in ("push", "*") for _, a in allowed),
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
    return {
        **listed,
        "robots": count(robots, lambda r: True),
        "robots_system": count(robots, lambda r: r["level"] == "system"),
        "robots_project": count(robots, lambda r: r["level"] == "project"),
        "robots_disabled": count(robots, lambda r: r["state"] == "disabled"),
        "robots_expired": count(robots, lambda r: r["state"] == "expired"),
        "robots_active": count(active, lambda r: True),
        "active_without_expiry": count(active, lambda r: r["never_expires"]),
        "longest_active_lifetime_days": None if active is None else max((r["lifetime_days"] for r in active if r["lifetime_days"]), default=None),
        "max_robot_lifetime_days": max_lifetime,
        "active_over_max_lifetime": count(active, lambda r: r["over_max_lifetime"]) if max_lifetime else None,
        "active_on_every_project": count(active, lambda r: r["every_project"]),
        "active_read_only": count(active, lambda r: r["read_only"]),
        "active_can_push": count(active, lambda r: r["can_push"]),
        "active_can_push_to_every_project": count(active, lambda r: r["can_push"] and r["every_project"]),
        "active_can_manage_accounts": count(active, lambda r: r["can_manage_accounts"]),
    }


def read() -> Dict[str, Any]:
    max_lifetime = int_setting(MAX_LIFETIME_ENV)
    client = connect()
    projects, listed = list_projects(client)
    found = list_robots(client, projects)
    robots = None if found is None else [read_robot(r, max_lifetime) for r in found]
    return evidence(client, summarize(listed, robots, max_lifetime), {"robots": robots}, LIMITS)


def collect() -> Dict[str, Any]:
    return collect_with(read, summarize(dict(NO_PROJECTS), None, None))


if __name__ == "__main__":
    sys.exit(run_fetcher("harbor_robot_accounts.json", collect, logger))
