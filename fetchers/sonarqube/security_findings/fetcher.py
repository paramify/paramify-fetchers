#!/usr/bin/env python3
"""Open security issues in SonarQube, counted by severity, age and project."""

import logging
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from fetcher_run import run_fetcher  # noqa: E402
from sonarqube_client import (  # noqa: E402
    SonarQubeClient,
    SonarQubeError,
    collect_with,
    connect,
    count,
    evidence,
    int_setting,
    list_projects,
)

logger = logging.getLogger("sonarqube_security_findings")

MAX_OPEN_ENV = "SONARQUBE_MAX_OPEN_DAYS"
SEVERITIES = ("BLOCKER", "HIGH", "MEDIUM", "LOW", "INFO")
AGES = (30, 90, 180)
OPEN = "OPEN,CONFIRMED"
LIMITS = ("Issues that SonarQube marks as affecting security, on main branches. Projects never analysed have no issues to "
          "count. The date of an issue is the date SonarQube gives it, which can be the date of the code change.")


def total(client: SonarQubeClient, what: str, path: str = "/api/issues/search", **filters: str) -> Optional[int]:
    """How many match. It asks for the total only, so the 10,000 results SonarQube returns at most never cut it short."""
    paging = client.get(f"count {what}", path, {"ps": 1, **filters}, field="paging")
    if paging is not None and not isinstance(paging.get("total"), int):
        return client.fail(f"count {what}", "ValueError", "the answer has no total", "partial_failure")
    return None if paging is None else paging["total"]


def issues(client: SonarQubeClient, what: str, **filters: str) -> Optional[int]:
    return total(client, what, impactSoftwareQualities="SECURITY", **filters)


def older_than(client: SonarQubeClient, days: int) -> Optional[int]:
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S+0000")
    return issues(client, f"issues open for more than {days} days", issueStatuses=OPEN, createdBefore=cutoff)


def read_project(client: SonarQubeClient, project: Dict[str, Any]) -> Dict[str, Any]:
    if project["last_analysis"] is None:
        return {**project, "open_security_issues": None}
    return {**project, "open_security_issues": issues(client, f"open issues of {project['key']}", issueStatuses=OPEN,
                                                      components=project["key"])}


def summarize(counts: Dict[str, Any], projects: Optional[List[Dict[str, Any]]], max_open: Optional[int]) -> Dict[str, Any]:
    severities = counts.get("by_severity") or {}
    analysed = None if projects is None else [p for p in projects if p["last_analysis"] is not None]
    return {
        "projects_visible": count(projects, lambda p: True),
        "projects_analysed": count(analysed, lambda p: True),
        "projects_with_open_security_issues": count(
            analysed, lambda p: None if p["open_security_issues"] is None else p["open_security_issues"] > 0),
        "security_hotspot_rules": counts.get("hotspot_rules"),
        "open_security_issues": counts.get("open"),
        **{f"open_{s.lower()}": severities.get(s) for s in SEVERITIES},
        **{f"open_more_than_{d}_days": (counts.get("by_age") or {}).get(d) for d in AGES},
        "max_open_days": max_open,
        "open_more_than_max_days": counts.get("over_max"),
        "accepted_security_issues": counts.get("accepted"),
        "false_positive_security_issues": counts.get("false_positive"),
    }


def read() -> Dict[str, Any]:
    max_open = int_setting(MAX_OPEN_ENV)
    client = connect()
    version = str(client.server["version"])
    if [int(n) for n in re.findall(r"\d+", version)[:2]] < [10, 4]:
        # An older server ignores the status filter, so every count would include closed issues.
        raise SonarQubeError("count issues", f"SonarQube {version} is too old; this needs 10.4 or later", "bad_config")
    projects = client.each("projects", list_projects(client), lambda p: read_project(client, p))
    counts: Dict[str, Any] = {
        "open": issues(client, "open issues", issueStatuses=OPEN),
        "by_severity": {s: issues(client, f"open {s} issues", issueStatuses=OPEN, impactSeverities=s) for s in SEVERITIES},
        "by_age": {d: older_than(client, d) for d in AGES},
        "over_max": older_than(client, max_open) if max_open else None,
        "accepted": issues(client, "accepted issues", issueStatuses="ACCEPTED"),
        "false_positive": issues(client, "false positives", issueStatuses="FALSE_POSITIVE"),
        "hotspot_rules": total(client, "security hotspot rules", "/api/rules/search", types="SECURITY_HOTSPOT"),
    }
    # Two independent sums: an issue lost from either would otherwise read as a lower count.
    parts = {"severities": list(counts["by_severity"].values()),
             "projects": None if projects is None else [p["open_security_issues"] for p in projects if p["last_analysis"]]}
    for name, values in parts.items():
        if counts["open"] is not None and values is not None and None not in values and sum(values) != counts["open"]:
            client.fail("count open issues", "Mismatch", f"SonarQube has {counts['open']} open security issues but its {name} add "
                        f"up to {sum(values)}; the issues may have changed during the run", "partial_failure")
            counts.update(open=None, by_severity=None)
            break
    result = evidence(client, summarize(counts, projects, max_open), {"projects": projects})
    result["metadata"]["limits"] = LIMITS
    return result


def collect() -> Dict[str, Any]:
    return collect_with(read, summarize({}, None, None))


if __name__ == "__main__":
    sys.exit(run_fetcher("sonarqube_security_findings.json", collect, logger))
