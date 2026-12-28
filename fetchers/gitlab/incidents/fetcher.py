#!/usr/bin/env python3
"""GitLab incidents: severity, close times, linked post-incident reviews and corrective actions, configured sections."""

import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "_shared"))

from gitlab_api import (  # noqa: E402
    IssueReader,
    env_int,
    env_list,
    has_label,
    issue_record,
    labels_added,
    median_days,
    run_issue_fetcher,
    state_counts,
)
from gitlab_sections import read_sections  # noqa: E402

NAME = "gitlab_incidents"
DEFAULT_SECTIONS = "Root cause,Timeline,Impact,Corrective actions"


class Settings(NamedTuple):
    labels: List[str]
    review_label: str
    action_label: str
    severity_label_prefix: str
    days_back: int
    max_results: int
    section_headings: List[str]
    section_max_chars: int


def read_settings() -> Settings:
    """Raises RuntimeError, naming the variable, for a value it can't use."""
    return Settings(
        labels=env_list("GITLAB_INCIDENT_LABELS"),
        review_label=os.environ.get("GITLAB_INCIDENT_REVIEW_LABEL", "").strip(),
        action_label=os.environ.get("GITLAB_INCIDENT_ACTION_LABEL", "").strip(),
        severity_label_prefix=os.environ.get("GITLAB_INCIDENT_SEVERITY_LABEL_PREFIX", "").strip(),
        days_back=env_int("GITLAB_INCIDENT_DAYS_BACK", 365),
        max_results=env_int("GITLAB_INCIDENT_MAX_RESULTS", 200),
        section_headings=env_list("GITLAB_INCIDENT_SECTION_HEADINGS", DEFAULT_SECTIONS),
        section_max_chars=env_int("GITLAB_INCIDENT_SECTION_MAX_CHARS", 2000),
    )


def severity(issue: Dict[str, Any], prefix: str) -> Tuple[Optional[str], Optional[str]]:
    """The severity, lower case, and where it came from: the first label with the prefix, else the severity field."""
    if prefix:
        for label in issue.get("labels") or []:
            if label.lower().startswith(prefix.lower()) and label[len(prefix):].strip():
                return label[len(prefix):].strip().lower(), "label"
    field = issue.get("severity")
    if field and str(field).upper() != "UNKNOWN":
        return str(field).lower(), "field"
    return None, None


def linked_with(links: Optional[List[Dict[str, Any]]], label: str) -> Optional[List[Dict[str, Any]]]:
    """The linked issues with `label`. Null when the label is not set or the links could not be read."""
    if not label or links is None:
        return None
    return [link for link in links if has_label(link["labels"], label)]


def incident(reader: IssueReader, issue: Dict[str, Any], settings: Settings, today: str) -> Dict[str, Any]:
    record = issue_record(issue)
    iid = record["iid"]
    record["severity"], record["severity_source"] = severity(issue, settings.severity_label_prefix)
    events = reader.label_events(iid) if record["labels"] else []  # no label to date, so no call
    record["labels_added"] = None if events is None else labels_added(events, record["labels"])
    links = reader.linked_issues(iid)
    record["linked_issues"] = links
    record["review_issues"] = linked_with(links, settings.review_label)
    actions = linked_with(links, settings.action_label)
    record["corrective_actions"] = None if actions is None else [
        {"project_path": a["project_path"], "iid": a["iid"], "title": a["title"], "state": a["state"],
         "due_date": a["due_date"], "closed_at": a["closed_at"],
         "past_due": a["state"] == "opened" and bool(a["due_date"]) and a["due_date"] < today}
        for a in actions
    ]
    record["sections"] = read_sections(issue.get("description") or "", settings.section_headings,
                                       settings.section_max_chars)

    findings, unknown = [], []
    if settings.review_label and record["state"] == "closed" and record["review_issues"] == []:
        findings.append("closed_without_review")
    if any(a["past_due"] for a in record["corrective_actions"] or []):
        findings.append("open_corrective_actions_past_due")
    if record["labels_added"] is None:
        unknown.append("label_dates_not_read")
    if links is None:
        unknown.append("linked_issues_not_read")
    record["findings"], record["unknown"] = findings, unknown
    return record


def collect(reader: IssueReader, settings: Settings) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    queries = [{"issue_type": "incident"}] + [{"labels": label} for label in settings.labels]
    issues, truncated = reader.list_issues(queries, settings.days_back, settings.max_results)
    # Only the incident labels: the review and action labels are on linked issues, which can be in other projects.
    reader.check_labels(settings.labels)
    today = datetime.now(timezone.utc).date().isoformat()
    records = [incident(reader, issue, settings, today) for issue in issues]
    closed = [r for r in records if r["state"] == "closed"]
    links_read = all(r["linked_issues"] is not None for r in records)
    by_severity: Dict[str, int] = {}
    for record in records:
        by_severity[record["severity"] or "unknown"] = by_severity.get(record["severity"] or "unknown", 0) + 1
    past_due = {(a["project_path"], a["iid"]) for r in records for a in r["corrective_actions"] or [] if a["past_due"]}
    summary = {
        **state_counts(records),
        "by_severity": by_severity,
        "closed_without_review": sum(1 for r in closed if "closed_without_review" in r["findings"])
        if settings.review_label and all(r["linked_issues"] is not None for r in closed) else None,
        "missing_sections": {
            heading: sum(1 for r in records if not r["sections"][heading]["filled_in"])
            for heading in settings.section_headings
        },
        "open_corrective_actions_past_due": len(past_due) if settings.action_label and links_read else None,
        "median_days_to_close": median_days([r["days_to_close"] for r in closed]),
        "truncated": truncated,
    }
    return records, summary


def main() -> int:
    return run_issue_fetcher(NAME, "incidents", read_settings, collect)


if __name__ == "__main__":
    sys.exit(main())
