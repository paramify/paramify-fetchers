#!/usr/bin/env python3
"""SonarQube quality gates, the gate each project uses, and each project's last gate result."""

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
    collect_with,
    completeness,
    connect,
    count,
    evidence,
    find_hidden,
    list_projects,
)

logger = logging.getLogger("sonarqube_quality_gates")

# Counts of every open issue, which includes vulnerabilities. The built-in Sonar way gate relies on new_violations.
ALL_ISSUES = frozenset({"violations", "new_violations"})
LIMITS = ("A gate result does not show that a failed gate stops a merge or a deployment: that is set in the pipeline or "
          "the code host. Results are for each project's main branch, at its last analysis. "
          "Projects that the token cannot browse are missing here; project_list_complete says whether there are any.")


def is_security_metric(metric: str) -> bool:
    # A condition on reviewing security hotspots does not look at issues, and newer versions have no hotspot rules.
    if "hotspots" in metric or "security_review" in metric:
        return False
    return "security" in metric or "vulnerabilities" in metric or metric in ALL_ISSUES


def read_gates(client: SonarQubeClient) -> Optional[List[Dict[str, Any]]]:
    listed = client.get("list quality gates", "/api/qualitygates/list", field="qualitygates")
    if listed is None:
        return None
    gates = []
    for item in listed:
        shown = client.get(f"read the quality gate {item['name']}", "/api/qualitygates/show", {"name": item["name"]},
                           field="conditions")
        if shown is None:
            return None
        conditions = [{"metric": c["metric"], "fails_when": c.get("op"), "threshold": c.get("error"),
                       "applies_to": "new code" if c["metric"].startswith("new_") else "all code"}
                      for c in shown]
        gates.append({
            "name": item["name"], "is_default": bool(item.get("isDefault")), "is_built_in": bool(item.get("isBuiltIn")),
            "conditions": conditions,
            "security_conditions": [c["metric"] for c in conditions if is_security_metric(c["metric"])],
        })
    return gates


def read_result(client: SonarQubeClient, project: Dict[str, Any], gates: Optional[List[Dict[str, Any]]]) -> Dict[str, Any]:
    key = project["key"]
    gate = client.get(f"read the gate of {key}", "/api/qualitygates/get_by_project", {"project": key},
                      needs="Browse on the project", field="qualityGate") or {}
    answer = client.get(f"read the gate result of {key}", "/api/qualitygates/project_status", {"projectKey": key},
                        needs="Browse on the project", field="projectStatus")
    status = answer or {}
    conditions = status.get("conditions") or []
    listed = {(c["metricKey"], c.get("comparator"), c.get("errorThreshold")) for c in conditions}
    current = next((g for g in gates or [] if g["name"] == gate.get("name")), None)
    now = {(c["metric"], c["fails_when"], c["threshold"]) for c in current["conditions"]} if current else None
    return {
        **project,
        "gate": gate.get("name"), "uses_default_gate": gate.get("default"),
        "gate_has_security_condition": bool(current["security_conditions"]) if current else None,
        "status": status.get("status"),
        # SonarQube can list a condition as OK with no value, such as one on new code when there is none.
        "conditions_checked": sum(1 for c in conditions if c.get("actualValue") is not None) if answer else None,
        "failing_conditions": [{"metric": c["metricKey"], "fails_when": c.get("comparator"), "threshold": c.get("errorThreshold"),
                                "actual": c.get("actualValue")}
                               for c in conditions if c.get("status") != "OK"] if answer else None,
        "conditions_ignored_small_change": status.get("ignoredConditions"),
        "checked_against_current_gate": listed <= now if listed and now is not None else None,
    }


def summarize(gates: Optional[List[Dict[str, Any]]], projects: Optional[List[Dict[str, Any]]], listed: Dict[str, Any]) -> Dict[str, Any]:
    def status_is(*wanted: str) -> Optional[int]:
        return count(projects, lambda p: p["status"] in wanted if p["status"] else None)

    def in_use(gate: Dict[str, Any]) -> Optional[bool]:
        if projects is None or any(p["gate"] is None for p in projects):
            return None
        return not gate["security_conditions"] and any(p["gate"] == gate["name"] for p in projects)

    default = next((g for g in gates or [] if g["is_default"]), None)
    known = status_is("OK", "ERROR", "NONE")
    return {
        "gates_total": count(gates, lambda g: True),
        "gates_without_conditions": count(gates, lambda g: not g["conditions"]),
        "gates_without_security_condition": count(gates, lambda g: not g["security_conditions"]),
        "gates_in_use_without_security_condition": count(gates, in_use),
        "default_gate": default["name"] if default else None,
        "default_gate_has_security_condition": bool(default["security_conditions"]) if default else None,
        "projects_visible": count(projects, lambda p: True),
        **listed,
        "projects_on_default_gate": count(projects, lambda p: p["uses_default_gate"]),
        "projects_on_gate_without_security_condition": count(
            projects, lambda p: None if p["gate_has_security_condition"] is None else not p["gate_has_security_condition"]),
        "projects_analysed": count(projects, lambda p: p["last_analysis"] is not None),
        "projects_status_ok": status_is("OK"),
        "projects_status_error": status_is("ERROR"),
        "projects_status_none": status_is("NONE"),
        "projects_status_other": None if known is None else len(projects) - known,
        "projects_ok_with_no_condition_checked": count(
            projects, lambda p: None if p["status"] is None else p["status"] == "OK" and p["conditions_checked"] == 0),
        "projects_checked_against_an_older_gate": count(
            projects, lambda p: None if p["status"] is None or p["gate"] is None else p["checked_against_current_gate"] is False),
    }


def read() -> Dict[str, Any]:
    client = connect()
    gates = read_gates(client)
    found = list_projects(client)
    listed = completeness(client, find_hidden(client, found))
    projects = client.each("projects", found, lambda p: read_result(client, p, gates))
    result = evidence(client, summarize(gates, projects, listed), {"quality_gates": gates, "projects": projects})
    result["metadata"]["limits"] = LIMITS
    return result


def collect() -> Dict[str, Any]:
    return collect_with(read, summarize(None, None, completeness(None, None)))


if __name__ == "__main__":
    sys.exit(run_fetcher("sonarqube_quality_gates.json", collect, logger))
