#!/usr/bin/env python3
"""When each SonarQube project was last analysed, which never were, and whether the project list is complete."""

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
    connect,
    count,
    days_since,
    evidence,
    int_setting,
    list_projects,
)

logger = logging.getLogger("sonarqube_scan_coverage")

MAX_AGE_ENV = "SONARQUBE_MAX_SCAN_AGE_DAYS"
ALL_PROJECTS = "list all projects as an administrator"
LIMITS = ("A repository with no SonarQube project does not show here. A last analysis date does not show whether the code "
          "changed since. Dates and counts are for each project's main branch.")


def read_analyses(client: SonarQubeClient, project: Dict[str, Any]) -> Dict[str, Any]:
    """SonarQube lists analyses newest first and deletes old ones, so the count is of those it still keeps."""
    record = {**project, "days_since_last_analysis": days_since(project["last_analysis"]), "analyses_kept": 0,
              "last_version": None, "last_analysis_ci": None}
    if project["last_analysis"] is None:
        return record
    body = client.get(f"list the analyses of {project['key']}", "/api/project_analyses/search",
                      {"project": project["key"], "ps": 1}, needs="Browse on the project")
    newest = (body or {}).get("analyses") or [{}]
    return {**record, "analyses_kept": ((body or {}).get("paging") or {}).get("total"),
            "last_version": newest[0].get("projectVersion"), "last_analysis_ci": newest[0].get("detectedCI")}


def find_hidden(client: SonarQubeClient, projects: Optional[List[Dict[str, Any]]]) -> Optional[List[Dict[str, Any]]]:
    """Projects on the server that the token can't browse. Only an administrator's list can show them."""
    if "admin" not in client.token_permissions:
        client.unavailable[ALL_PROJECTS] = "the token's account does not have Administer System"
        return None
    listed = client.get_all(ALL_PROJECTS, "/api/projects/search", "components", "key", {"qualifiers": "TRK"},
                            needs="Administer System")
    if listed is None or projects is None:
        return None
    visible = {p["key"] for p in projects}
    return [{"key": c["key"], "visibility": c.get("visibility"), "last_analysis": c.get("lastAnalysisDate")}
            for c in listed if c["key"] not in visible]


def summarize(projects: Optional[List[Dict[str, Any]]], hidden: Optional[List[Dict[str, Any]]], max_age: Optional[int],
              reason: Optional[str]) -> Dict[str, Any]:
    analysed = None if projects is None else [p for p in projects if p["last_analysis"] is not None]
    ages = [p["days_since_last_analysis"] for p in analysed or []]
    judged = analysed if max_age else None
    known = projects is not None and hidden is not None
    return {
        "projects_visible": count(projects, lambda p: True),
        "projects_on_server": len(projects) + len(hidden) if known else None,
        "projects_hidden_from_token": len(hidden) if known else None,
        "project_list_complete": not hidden if known else None,
        "project_list_complete_reason": reason,
        "projects_analysed": count(analysed, lambda p: True),
        "projects_never_analysed": None if projects is None else len(projects) - len(analysed),
        "projects_last_analysed_by_ci": count(
            analysed, lambda p: p["last_analysis_ci"] != "undetected" if p["last_analysis_ci"] else None),
        "newest_analysis_age_days": min(ages, default=None),
        "oldest_last_analysis_age_days": max(ages, default=None),
        "max_scan_age_days": max_age,
        "projects_analysed_within_max_age": count(judged, lambda p: p["days_since_last_analysis"] <= max_age),
        "projects_analysed_before_max_age": count(judged, lambda p: p["days_since_last_analysis"] > max_age),
    }


def read() -> Dict[str, Any]:
    max_age = int_setting(MAX_AGE_ENV)
    client = connect()
    listed = list_projects(client)
    hidden = find_hidden(client, listed)
    projects = client.each("projects", listed, lambda p: read_analyses(client, p))
    if hidden is not None:
        reason = "compared with the list of every project that an administrator sees"
    else:
        reason = client.unavailable.get(ALL_PROJECTS) or "a project list could not be read"
    result = evidence(client, summarize(projects, hidden, max_age, reason), {"projects": projects, "projects_hidden_from_token": hidden})
    result["metadata"]["limits"] = LIMITS
    return result


def collect() -> Dict[str, Any]:
    return collect_with(read, summarize(None, None, None, None))


if __name__ == "__main__":
    sys.exit(run_fetcher("sonarqube_scan_coverage.json", collect, logger))
