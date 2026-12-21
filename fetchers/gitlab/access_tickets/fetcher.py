#!/usr/bin/env python3
"""GitLab access tickets: issues with a configured access label, their approval label dates, links and closing MRs."""

import os
import sys
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "_shared"))

from gitlab_api import (  # noqa: E402
    IssueReader,
    env_int,
    env_list,
    first_add,
    has_label,
    issue_record,
    median_days,
    parse_datetime,
    run_issue_fetcher,
    state_counts,
)
from gitlab_sections import read_sections  # noqa: E402

NAME = "gitlab_access_tickets"


class Settings(NamedTuple):
    labels: List[str]
    approval_label: str
    days_back: int
    max_results: int
    section_headings: List[str]
    section_max_chars: int


def read_settings() -> Settings:
    """Raises RuntimeError, naming the variable, for a value it can't use."""
    labels = env_list("GITLAB_ACCESS_LABELS")
    if not labels:
        raise RuntimeError("Missing required env var: GITLAB_ACCESS_LABELS (one or more labels, comma-separated)")
    return Settings(
        labels=labels,
        approval_label=os.environ.get("GITLAB_ACCESS_APPROVAL_LABEL", "").strip(),
        days_back=env_int("GITLAB_ACCESS_DAYS_BACK", 90),
        max_results=env_int("GITLAB_ACCESS_MAX_RESULTS", 200),
        section_headings=env_list("GITLAB_ACCESS_SECTION_HEADINGS"),
        section_max_chars=env_int("GITLAB_ACCESS_SECTION_MAX_CHARS", 2000),
    )


def approval(events: Optional[List[Dict[str, Any]]], closed_at: Optional[str], label: str) -> Dict[str, Any]:
    """When the approval label was first added, by whom, and whether that was before the close. Null when no approval
    label is set, the label events could not be read, or the ticket is still open."""
    if not label or events is None:
        return {"approved_at": None, "approved_by": None, "approved_before_close": None}
    added = first_add(events, label) or {}
    approved_at, closed = parse_datetime(added.get("created_at")), parse_datetime(closed_at)
    if not closed:
        before: Optional[bool] = None
    elif not added:
        before = False
    else:
        before = approved_at <= closed if approved_at else None
    return {"approved_at": added.get("created_at"), "approved_by": added.get("user"), "approved_before_close": before}


def ticket(reader: IssueReader, issue: Dict[str, Any], settings: Settings) -> Dict[str, Any]:
    record = issue_record(issue)
    iid = record["iid"]
    record["kinds"] = [label for label in settings.labels if has_label(record["labels"], label)]
    events = reader.label_events(iid)
    record["label_events"] = events
    record.update(approval(events, record["closed_at"], settings.approval_label))
    record["linked_issues"] = reader.linked_issues(iid)
    record["closing_merge_requests"] = reader.closing_merge_requests(iid)
    record["sections"] = read_sections(issue.get("description") or "", settings.section_headings,
                                       settings.section_max_chars)

    findings, unknown = [], []
    if settings.approval_label and record["state"] == "closed":
        if events is None:
            unknown.append("approval_not_read")
        elif record["approved_at"] is None:
            findings.append("closed_without_approval")
        elif record["approved_before_close"] is False:
            findings.append("approved_after_close")
        elif record["approved_before_close"] is None:
            unknown.append("approval_date_not_read")
    for key, name in (("label_events", "label_events_not_read"), ("linked_issues", "linked_issues_not_read"),
                      ("closing_merge_requests", "closing_merge_requests_not_read")):
        if record[key] is None:
            unknown.append(name)
    record["findings"], record["unknown"] = findings, unknown
    return record


def count_finding(closed: List[Dict[str, Any]], finding: str, configured: bool) -> Optional[int]:
    """Closed tickets with `finding`. Null when no approval label is set, or any closed ticket's approval is unknown."""
    if not configured or any(u.startswith("approval_") for r in closed for u in r["unknown"]):
        return None
    return sum(1 for r in closed if finding in r["findings"])


def collect(reader: IssueReader, settings: Settings) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    issues, truncated = reader.list_issues([{"labels": label} for label in settings.labels],
                                           settings.days_back, settings.max_results)
    records = [ticket(reader, issue, settings) for issue in issues]
    closed = [r for r in records if r["state"] == "closed"]
    configured = bool(settings.approval_label)
    summary = {
        **state_counts(records),
        "by_kind": {label: sum(1 for r in records if label in r["kinds"]) for label in settings.labels},
        "closed_without_approval": count_finding(closed, "closed_without_approval", configured),
        "approved_after_close": count_finding(closed, "approved_after_close", configured),
        "median_days_to_close": median_days([r["days_to_close"] for r in closed]),
        "truncated": truncated,
    }
    return records, summary


def main() -> int:
    return run_issue_fetcher(NAME, "access_tickets", read_settings, collect)


if __name__ == "__main__":
    sys.exit(main())
