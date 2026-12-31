#!/usr/bin/env python3
"""Whether Wazuh analyses events and writes alerts, where alerts are sent, and which detection rules are on."""

import logging
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from fetcher_run import run_fetcher  # noqa: E402
from wazuh_client import WazuhClient, collect_with, connect, count, evidence, list_nodes  # noqa: E402

logger = logging.getLogger("wazuh_detection_settings")

NEEDED = ("wazuh-analysisd", "wazuh-remoted", "wazuh-db", "wazuh-monitord", "wazuh-modulesd")
SENDERS = {"integrations": ("integrator/integration", "wazuh-integratord", "integration"),
           "syslog_outputs": ("csyslog/csyslog", "wazuh-csyslogd", "syslog_output")}
SENDING, LOOKUP = {"slack", "pagerduty", "shuffle"}, {"virustotal", "maltiverse"}  # LOOKUP only adds a new event to Wazuh
SCANNER = ("vulnerability-detection", "vulnerability-detector")  # the second name is from before 4.8
KEEP = {"integrations": ("name", "level", "group", "rule_id", "alert_format"),  # never hook_url, api_key or options
        "syslog_outputs": ("server", "port", "level", "group", "rule_id", "format")}
NEVER, ALWAYS = -1, 99  # rule levels go from 0 to 16
GENERAL = ("jsonout_output", "alerts_log", "logall", "logall_json", "email_notification")
ON = {"yes": True, "no": False}
WHY_4 = ". Wazuh 5 has a different detection engine, and its rules and alert outputs are not in the server API"
LIMITS = ("These are the settings of the Wazuh server. In a cluster, only connected nodes are read. A custom rule with level 0 that "
          "depends on a built-in rule also stops alerts, and is not counted as silencing it. The path from its alert file to the Wazuh indexer, who gets a notification in "
          "the dashboard, and how long the indexer keeps alerts are not in this API. The server never deletes its own alert files, "
          "so their retention depends on the disk. An output that is set up does not show that a message arrived. Counts of events "
          "start again when the analysis process restarts.")


def read_setting(client: WazuhClient, node: Dict[str, Any], what: str, key: str, needed: Tuple[str, ...] = ()) -> Any:
    label = f" of {node['name']}" if node["name"] else ""
    operation = f"read the running {what} settings{label}"
    value = client.get_one(operation, f"{node['path']}/configuration/{what}", key)
    if value is None:
        return None
    missing = [n for n in needed if n not in value]
    return client.fail(operation, "ValueError", f"the answer has no {', '.join(missing)}", "partial_failure") if missing else value


def read_senders(client: WazuhClient, node: Dict[str, Any], processes: Dict[str, str]) -> Dict[str, Optional[List[Dict[str, Any]]]]:
    """Where alerts are sent. A sender with nothing to send does not run, and has no settings to read."""
    found: Dict[str, Optional[List[Dict[str, Any]]]] = {}
    for name, (what, process, key) in SENDERS.items():
        if processes.get(process) == "stopped":
            found[name] = []
            continue
        entries = read_setting(client, node, what, key)
        found[name] = None if entries is None else [{k: e[k] for k in KEEP[name] if k in e} for e in entries]
    return found


def read_node(client: WazuhClient, node: Dict[str, Any]) -> Dict[str, Any]:
    label = f" of {node['name']}" if node["name"] else ""
    processes = client.get_one(f"read the processes{label}", f"{node['path']}/status")
    general = read_setting(client, node, "analysis/global", "global", GENERAL) or {}
    levels = read_setting(client, node, "analysis/alerts", "alerts", ("log_alert_level",)) or {}
    responses = read_setting(client, node, "analysis/active_response", "active-response")
    monitor = read_setting(client, node, "monitor/internal", "monitord", ("sign",)) or {}
    modules = read_setting(client, node, "wmodules/wmodules", "wmodules")
    scanner = next((m[k] for m in modules or [] for k in SCANNER if k in m), None)
    if modules is not None and scanner is None:
        client.unavailable["nodes_without_vulnerability_detection"] = "the server does not say if vulnerability detection is on"
    stats = client.get_one(f"read the event counts{label}", f"{node['path']}/stats/analysisd")
    stats = stats if stats is None or {"events_received", "events_dropped", "alerts_written"} <= set(stats) else client.fail(
        f"read the event counts{label}", "ValueError", "the answer has no event counts", "partial_failure")
    hashes = monitor.get("sign")
    return {
        "name": node["name"], "type": node["type"],
        "needed_processes_not_running": None if processes is None else [p for p in NEEDED if processes.get(p) != "running"],
        "writes_json_alerts": ON.get(general.get("jsonout_output", "")),
        "writes_text_alerts": ON.get(general.get("alerts_log", "")),
        "keeps_every_event": None if not general else "yes" in (general.get("logall"), general.get("logall_json")),
        "lowest_alert_level": levels.get("log_alert_level"),
        "hashes_daily_files": None if hashes is None else hashes == 1,
        "vulnerability_detection": None if scanner is None else scanner.get("enabled") == "yes",
        "email_alerts": None if processes is None or not general else (
            general.get("email_notification") == "yes" and processes.get("wazuh-maild") == "running"),
        "lowest_email_level": levels.get("email_alert_level"),
        **(read_senders(client, node, processes) if processes else dict.fromkeys(SENDERS)),
        "active_responses": None if responses is None else [
            {k: r[k] for k in ("command", "level", "rules_group", "rules_id", "location", "timeout") if k in r} for r in responses],
        "events_received": None if stats is None else int(stats["events_received"]),
        "events_dropped": None if stats is None else int(stats["events_dropped"]),
        "alerts_written": None if stats is None else int(stats["alerts_written"]),
    }


def read_rules(client: WazuhClient) -> Optional[List[Dict[str, Any]]]:
    if not client.sees_every("rules:read", "rule:file"):
        return None
    # A custom rule that replaces a built-in one has the same id, and Wazuh lists both. One file can also hold an id twice.
    rules = client.get_all("list rules", "/rules", ("id", "relative_dirname", "filename"), {"sort": "+id"},
                           repeats=True)
    if rules is None:
        return None
    if any(r.get("status") not in ("enabled", "disabled") or not isinstance(r.get("level"), int) for r in rules):
        return client.fail("list rules", "ValueError", "a rule has no level or an unknown status", "partial_failure")
    replacing: Dict[Any, List[Dict[str, Any]]] = {}
    for r in rules:
        if (r.get("details") or {}).get("overwrite") == "yes" and r["status"] == "enabled":
            replacing.setdefault(r["id"], []).append(r)
    records = []
    for r in rules:
        # Wazuh loads the files in the order of their names, so the last replacement is the one in use.
        new = sorted(replacing.get(r["id"], []), key=lambda n: n["filename"])
        if not new or r is new[-1]:
            old = [o for o in rules if o["id"] == r["id"] and o["status"] == "enabled" and not is_custom(o)] if new else []
            records.append({"id": r["id"], "level": r["level"], "enabled": r["status"] == "enabled", "file": r["filename"],
                            "custom": is_custom(r), "alerts_from": alerts_from(r),
                            "replaces_level": max((o["level"] for o in old), default=None),
                            "replaced_alerts_from": max(map(alerts_from, old), default=NEVER),
                            "replacement_alerts_from": alerts_from(new[-1]) if new else NEVER})
    return records


def is_custom(rule: Dict[str, Any]) -> bool:
    return not rule["relative_dirname"].startswith("ruleset/")


def alerts_from(rule: Dict[str, Any]) -> int:
    """How low the rule can go: it makes an alert when the node's lowest_alert_level is this value or less. NEVER if it cannot."""
    details = rule.get("details") or {}
    options = details.get("options") or []
    forced = [o for o in (options if isinstance(options, list) else [options]) if o in ("log_alert", "no_log")]
    if rule["level"] == 0 or details.get("noalert") == "1" or forced[-1:] == ["no_log"]:
        return NEVER
    return ALWAYS if forced else rule["level"]


def silenced(rule: Dict[str, Any], levels: List[Any]) -> bool:
    """Whether the replaced built-in rule could make an alert on a node where the new one cannot."""
    return any(rule["replacement_alerts_from"] < level <= rule["replaced_alerts_from"] for level in levels)


def summarize(nodes: Optional[List[Dict[str, Any]]], rules: Optional[List[Dict[str, Any]]]) -> Dict[str, Any]:
    def total(key: str) -> Optional[int]:
        return None if nodes is None or any(n[key] is None for n in nodes) else sum(
            n[key] if isinstance(n[key], int) else len(n[key]) for n in nodes)

    def sends(node: Dict[str, Any]) -> Optional[bool]:
        integrations = None if node["integrations"] is None else {i.get("name") for i in node["integrations"]}
        known = None if integrations is None else True if integrations & SENDING else None if integrations - LOOKUP else False
        parts = [node["email_alerts"], None if node["syslog_outputs"] is None else bool(node["syslog_outputs"]), known]
        return True if any(parts) else None if None in parts else False

    def named(test: Callable[[Any], bool]) -> Optional[List[str]]:
        lists = [n["integrations"] for n in nodes or []]
        return None if nodes is None or None in lists else sorted({str(i.get("name")) for one in lists for i in one if test(i.get("name"))})

    levels = [n["lowest_alert_level"] for n in nodes or []]
    lowest = max(levels) if levels and None not in levels else None
    enabled = None if rules is None else [r for r in rules if r["enabled"]]
    return {
        "nodes": count(nodes, lambda n: True),
        "nodes_with_a_needed_process_stopped": count(
            nodes, lambda n: None if n["needed_processes_not_running"] is None else bool(n["needed_processes_not_running"])),
        "nodes_not_writing_json_alerts": count(nodes, lambda n: None if n["writes_json_alerts"] is None else not n["writes_json_alerts"]),
        "nodes_keeping_every_event": count(nodes, lambda n: n["keeps_every_event"]),
        "nodes_not_hashing_daily_files": count(
            nodes, lambda n: None if n["hashes_daily_files"] is None else not n["hashes_daily_files"]),
        "nodes_without_vulnerability_detection": count(
            nodes, lambda n: None if n["vulnerability_detection"] is None else not n["vulnerability_detection"]),
        "events_received": total("events_received"),
        "events_dropped": total("events_dropped"),
        "alerts_written": total("alerts_written"),
        "lowest_alert_level": lowest,
        "nodes_sending_alerts_nowhere": count(nodes, lambda n: None if sends(n) is None else not sends(n)),
        "nodes_sending_email": count(nodes, lambda n: n["email_alerts"]),
        "integrations": total("integrations"),
        "integrations_that_only_look_up": named(lambda name: name in LOOKUP),
        "integrations_not_known": named(lambda name: name not in SENDING | LOOKUP),
        "syslog_outputs": total("syslog_outputs"),
        "active_responses": total("active_responses"),
        "rules_enabled": count(enabled, lambda r: True),
        "rules_disabled": count(rules, lambda r: not r["enabled"]),
        "rules_that_can_alert": count(enabled, lambda r: None if lowest is None else r["alerts_from"] >= lowest),
        "custom_rules": count(enabled, lambda r: r["custom"]),
        "built_in_rules_replaced": count(enabled, lambda r: r["replaces_level"] is not None),
        "built_in_rules_silenced": count(enabled, lambda r: None if lowest is None else silenced(r, levels)),
    }


def read() -> Dict[str, Any]:
    client = connect(why=WHY_4)
    nodes = list_nodes(client)
    found = None if nodes is None else client.each("nodes", nodes, lambda n: read_node(client, n))
    rules = read_rules(client)
    summary = summarize(found, rules)
    if summary["integrations_not_known"] and summary["nodes_sending_alerts_nowhere"] is None:
        client.unavailable["nodes_sending_alerts_nowhere"] = "Wazuh does not say what a custom integration does; see integrations_not_known"
    levels = [n["lowest_alert_level"] for n in found or [] if n["lowest_alert_level"] is not None]
    listed = None if rules is None else [
        {**{k: r[k] for k in ("id", "level", "enabled", "file", "replaces_level")}, "silences_built_in_rule": r["enabled"] and silenced(r, levels)}
        for r in rules if r["custom"] or not r["enabled"]]
    return evidence(client, summary, {"nodes": found, "custom_and_disabled_rules": listed}, LIMITS)


def collect() -> Dict[str, Any]:
    return collect_with(read, summarize(None, None))


if __name__ == "__main__":
    sys.exit(run_fetcher("wazuh_detection_settings.json", collect, logger))
