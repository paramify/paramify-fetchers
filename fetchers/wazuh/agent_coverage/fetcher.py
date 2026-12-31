#!/usr/bin/env python3
"""Every agent enrolled in Wazuh: whether it reports in, when it last did, and whether it is older than the server."""

import logging
import os
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from fetcher_run import run_fetcher  # noqa: E402
from wazuh_client import (  # noqa: E402
    WazuhClient,
    collect_with,
    connect,
    count,
    evidence,
    hours_since,
    in_time,
    int_setting,
    list_agents,
    list_nodes,
    version_tuple,
)

logger = logging.getLogger("wazuh_agent_coverage")

SILENT_ENV, HOSTS_ENV = "WAZUH_MAX_SILENT_HOURS", "WAZUH_EXPECTED_HOSTS"
STATUSES = ("active", "disconnected", "pending", "never_connected")
V4_SETTINGS = (("agents_disconnection_time", "monitor/global", "monitord"), ("delete_old_agents", "monitor/internal", "monitord"))
V5_SETTINGS = (("agents_disconnection_time", "request/global", "global"),)
UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
LIMITS = ("Wazuh knows only the hosts that were enrolled. A host that never had an agent shows only when expected_hosts names it. "
          "The Wazuh server itself is not counted.")


def expected_hosts() -> Optional[List[str]]:
    return sorted({h.lower() for h in re.split(r"[\s,]+", os.environ.get(HOSTS_ENV) or "") if h}) or None


def seconds(value: Any) -> Optional[int]:
    """The number that Wazuh 4 gives, or the seconds in the 15m that Wazuh 5 gives."""
    if isinstance(value, int):
        return value
    match = re.fullmatch(r"(\d+)([smhdw]?)", str(value))
    return int(match[1]) * UNITS[match[2] or "s"] if match else None


def record(agent: Dict[str, Any], server: Any, max_silent: Optional[int]) -> Dict[str, Any]:
    version = version_tuple(agent.get("version"))
    last = agent.get("lastKeepAlive")
    return {
        "id": agent["id"], "name": agent["name"], "status": agent["status"], "groups": agent.get("group") or [],
        "os": " ".join(v for v in ((agent.get("os") or {}).get(k) for k in ("name", "version")) if v) or None,
        "version": ".".join(map(str, version)) if version else None,
        "older_than_server": version < server if version else None,
        "group_settings_synced": {"synced": True, "not synced": False}.get(agent.get("group_config_status")),
        "enrolled": agent.get("dateAdd"), "last_keepalive": last, "hours_since_keepalive": hours_since(last),
        "silent_too_long": not in_time(last, max_silent) if max_silent and last else None,
    }


def summarize(agents: Optional[List[Dict[str, Any]]], monitor: Dict[str, Any], version: Any, max_silent: Optional[int],
              hosts: Optional[List[str]]) -> Dict[str, Any]:
    active = None if agents is None else [a for a in agents if a["status"] == "active"]
    names = Counter(a["name"].lower() for a in agents or [])
    active_names = {a["name"].lower() for a in active or []}
    known = agents is not None and hosts is not None
    synced = [a["group_settings_synced"] for a in active or []]
    return {
        "server_version": ".".join(map(str, version)) if version else None,
        "agents_enrolled": count(agents, lambda a: True),
        **{f"agents_{s}": count(agents, lambda a, s=s: a["status"] == s) for s in STATUSES},
        "disconnected_after_seconds": monitor.get("agents_disconnection_time"),
        "disconnected_agents_deleted_after_minutes": monitor.get("delete_old_agents"),
        "max_silent_hours": max_silent,
        "agents_silent_too_long": count(agents, lambda a: bool(a["silent_too_long"])) if max_silent else None,
        "agents_version_known": count(agents, lambda a: a["version"] is not None),
        "agents_older_than_server": count(agents, lambda a: bool(a["older_than_server"])),
        "agents_version_unknown": count(agents, lambda a: a["version"] is None),
        "active_agents_group_settings_not_synced": None if active is None or None in synced else synced.count(False),
        "names_used_more_than_once": None if agents is None else sum(1 for n in names.values() if n > 1),
        "expected_hosts": len(hosts) if hosts else None,
        "expected_hosts_not_enrolled": sum(h not in names for h in hosts or []) if known else None,
        "expected_hosts_not_active": sum(h not in active_names for h in hosts or []) if known else None,
        "agents_not_expected": count(agents, lambda a: a["name"].lower() not in (hosts or [])) if hosts else None,
    }


def read_monitor(client: WazuhClient) -> Dict[str, Any]:
    """How long until Wazuh calls an agent disconnected, and until it deletes one, from the server's running settings."""
    nodes = list_nodes(client)
    main = next((n for n in nodes or [] if n["type"] != "worker"), None)
    if main is None:
        return {}
    settings: Dict[str, Any] = {}
    for key, part, section in V5_SETTINGS if client.version >= (5,) else V4_SETTINGS:
        operation = f"read the {part} settings"
        value = client.get_one(operation, f"{main['path']}/configuration/{part}", section)
        settings[key] = seconds((value or {}).get(key))
        if value is not None and settings[key] is None:
            client.fail(operation, "ValueError", f"the answer has no {key} that this fetcher can read", "partial_failure")
    if client.version >= (5,):
        client.unavailable["disconnected_agents_deleted_after_minutes"] = "Wazuh 5 does not show this setting in its API"
    return settings


def read() -> Dict[str, Any]:
    max_silent, hosts = int_setting(SILENT_ENV), expected_hosts()
    client = connect((4, 5))
    listed = list_agents(client)
    agents = None if listed is None else [record(a, client.version, max_silent) for a in listed]
    for status in sorted({a["status"] for a in agents or []} - set(STATUSES)):
        client.fail("list agents", "ValueError", f"an agent has a status this fetcher does not know: {status}", "partial_failure")
    if any(a["group_settings_synced"] is None and a["status"] == "active" for a in agents or []):
        client.unavailable["active_agents_group_settings_not_synced"] = "this version of Wazuh does not say it for every agent"
    monitor = read_monitor(client)
    names = {a["name"].lower() for a in agents or []}
    results = {"agents": agents, "expected_hosts_not_enrolled": None if agents is None or hosts is None
               else [h for h in hosts if h not in names]}
    return evidence(client, summarize(agents, monitor, client.version, max_silent, hosts), results, LIMITS)


def collect() -> Dict[str, Any]:
    return collect_with(read, summarize(None, {}, None, None, None))


if __name__ == "__main__":
    sys.exit(run_fetcher("wazuh_agent_coverage.json", collect, logger))
