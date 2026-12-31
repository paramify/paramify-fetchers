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
    age_of,
    collect_with,
    completeness,
    connect,
    count,
    evidence,
    find_hidden,
    full_days,
    int_setting,
    list_projects,
    older_than_days,
)

logger = logging.getLogger("sonarqube_scan_coverage")

MAX_AGE_ENV = "SONARQUBE_MAX_SCAN_AGE_DAYS"
LIMITS = ("A repository with no SonarQube project does not show here. A last analysis date does not show whether the code "
          "changed since. Dates and counts are for each project's main branch.")


def read_analyses(client: SonarQubeClient, project: Dict[str, Any], max_age: Optional[int]) -> Dict[str, Any]:
    """SonarQube lists analyses newest first and deletes old ones, so the count is of those it still keeps."""
    age = age_of(project["last_analysis"])
    record = {**project, "days_since_last_analysis": full_days(age), "older_than_max_age": older_than_days(age, max_age),
              "analyses_kept": 0, "last_version": None, "last_analysis_ci": None}
    if project["last_analysis"] is None:
        return record
    body = client.get(f"list the analyses of {project['key']}", "/api/project_analyses/search",
                      {"project": project["key"], "ps": 1}, needs="Browse on the project")
    newest = (body or {}).get("analyses") or [{}]
    return {**record, "analyses_kept": ((body or {}).get("paging") or {}).get("total"),
            "last_version": newest[0].get("projectVersion"), "last_analysis_ci": newest[0].get("detectedCI")}


def summarize(projects: Optional[List[Dict[str, Any]]], listed: Dict[str, Any], max_age: Optional[int]) -> Dict[str, Any]:
    analysed = None if projects is None else [p for p in projects if p["last_analysis"] is not None]
    ages = [p["days_since_last_analysis"] for p in analysed or []]
    dated = None not in ages  # a date in the future gives no age
    judged = analysed if max_age else None
    hidden = listed["projects_hidden_from_token"]
    return {
        "projects_visible": count(projects, lambda p: True),
        "projects_on_server": None if projects is None or hidden is None else len(projects) + hidden,
        **listed,
        "projects_analysed": count(analysed, lambda p: True),
        "projects_never_analysed": None if projects is None else len(projects) - len(analysed),
        "projects_last_analysed_by_ci": count(
            analysed, lambda p: p["last_analysis_ci"] != "undetected" if p["last_analysis_ci"] else None),
        "projects_with_future_analysis_date": count(analysed, lambda p: p["days_since_last_analysis"] is None),
        "newest_analysis_age_days": min(ages, default=None) if dated else None,
        "oldest_last_analysis_age_days": max(ages, default=None) if dated else None,
        "max_scan_age_days": max_age,
        "projects_analysed_within_max_age": count(
            judged, lambda p: None if p["older_than_max_age"] is None else not p["older_than_max_age"]),
        "projects_analysed_before_max_age": count(judged, lambda p: p["older_than_max_age"]),
    }


def read() -> Dict[str, Any]:
    max_age = int_setting(MAX_AGE_ENV)
    client = connect()
    listed = list_projects(client)
    hidden = find_hidden(client, listed)
    projects = client.each("projects", listed, lambda p: read_analyses(client, p, max_age))
    result = evidence(client, summarize(projects, completeness(client, hidden), max_age),
                      {"projects": projects, "projects_hidden_from_token": hidden})
    result["metadata"]["limits"] = LIMITS
    return result


def collect() -> Dict[str, Any]:
    return collect_with(read, summarize(None, completeness(None, None), None))


if __name__ == "__main__":
    sys.exit(run_fetcher("sonarqube_scan_coverage.json", collect, logger))
