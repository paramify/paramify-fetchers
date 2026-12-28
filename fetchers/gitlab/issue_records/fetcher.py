#!/usr/bin/env python3
"""GitLab issue records: tracked issues by label, with due dates, late closes, approvals and closing merge requests."""

import os
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "_shared"))

from gitlab_api import (  # noqa: E402
    IssueReader,
    approval,
    env_int,
    env_list,
    has_label,
    issue_record,
    median_days,
    parse_datetime,
    run_issue_fetcher,
    severity,
    state_counts,
)
from gitlab_sections import read_sections  # noqa: E402

NAME = "gitlab_issue_records"
# The issues list is read by last update. An open issue nobody touched is the one most likely to be overdue, so open
# issues are read again without that limit.
ANY_TIME = "1970-01-01T00:00:00Z"


class Settings(NamedTuple):
    labels: List[str]
    approval_label: str
    severity_label_prefix: str
    days_allowed_by_severity: Dict[str, int]
    days_back: int
    max_results: int
    section_headings: List[str]
    section_max_chars: int


def read_windows(name: str) -> Dict[str, int]:
    """`critical=15,high=30` as {severity: days}. Raises RuntimeError, naming the variable, for a value it can't use."""
    windows: Dict[str, int] = {}
    for item in env_list(name):
        level, _, days = (part.strip() for part in item.partition("="))
        if not level or not days.isdigit() or int(days) < 1:
            raise RuntimeError(f"{name} must be a list of severity=days with days above 0, not {item!r}")
        if level.lower() in windows:
            raise RuntimeError(f"{name} names {level!r} twice")
        windows[level.lower()] = int(days)
    return windows


def read_settings() -> Settings:
    """Raises RuntimeError, naming the variable, for a value it can't use."""
    labels = env_list("GITLAB_ISSUE_LABELS")
    if not labels:
        raise RuntimeError("Missing required env var: GITLAB_ISSUE_LABELS (one or more labels, comma-separated)")
    prefix = os.environ.get("GITLAB_ISSUE_SEVERITY_LABEL_PREFIX", "").strip()
    windows = read_windows("GITLAB_ISSUE_DAYS_ALLOWED_BY_SEVERITY")
    if windows and not prefix:
        raise RuntimeError("GITLAB_ISSUE_DAYS_ALLOWED_BY_SEVERITY needs GITLAB_ISSUE_SEVERITY_LABEL_PREFIX, "
                           "which says where the severity of an issue is")
    return Settings(
        labels=labels,
        approval_label=os.environ.get("GITLAB_ISSUE_APPROVAL_LABEL", "").strip(),
        severity_label_prefix=prefix,
        days_allowed_by_severity=windows,
        days_back=env_int("GITLAB_ISSUE_DAYS_BACK", 90),
        max_results=env_int("GITLAB_ISSUE_MAX_RESULTS", 200),
        section_headings=env_list("GITLAB_ISSUE_SECTION_HEADINGS"),
        section_max_chars=env_int("GITLAB_ISSUE_SECTION_MAX_CHARS", 2000),
    )


def utc_date(value: Optional[str]) -> Optional[date]:
    parsed = parse_datetime(value)
    return parsed.astimezone(timezone.utc).date() if parsed else None


def due(issue: Dict[str, Any], level: Optional[str], windows: Dict[str, int]) -> Tuple[Optional[str], Optional[str]]:
    """The day the issue must be closed by, and its source: the earlier of the issue's own due date and the days its
    severity allows after it was created. A due date later than the window does not extend it."""
    dates = []
    if issue.get("due_date"):
        dates.append((str(issue["due_date"])[:10], "due_date"))
    created = utc_date(issue.get("created_at"))
    if level in windows and created:
        dates.append(((created + timedelta(days=windows[level])).isoformat(), "severity_window"))
    return min(dates) if dates else (None, None)


def tracked_issue(reader: IssueReader, issue: Dict[str, Any], settings: Settings, today: str) -> Dict[str, Any]:
    record = issue_record(issue)
    iid = record["iid"]
    if record["confidential"]:  # its title can name a weakness that is not fixed yet
        record["title"] = None
    record["kinds"] = [label for label in settings.labels if has_label(record["labels"], label)]
    record["severity"], record["severity_source"] = severity(issue, settings.severity_label_prefix)
    record["due_date"] = issue.get("due_date")
    record["due_by"], record["due_by_source"] = due(issue, record["severity"], settings.days_allowed_by_severity)
    closed_on = utc_date(record["closed_at"])
    is_closed = record["state"] == "closed"
    record["closed_late"] = (closed_on.isoformat() > record["due_by"]
                             if is_closed and closed_on and record["due_by"] else None)
    record["past_due"] = today > record["due_by"] if not is_closed and record["due_by"] else None

    events = reader.label_events(iid) if settings.approval_label else []  # only the approval label needs a date
    fields, approval_unknown = approval(events, record["closed_at"], settings.approval_label, record["labels"])
    record.update(fields)
    record["self_approved"] = (None if not settings.approval_label or events is None or approval_unknown
                               else record["approved_by"] is not None and record["approved_by"] == record["author"])
    links = reader.linked_issues(iid)
    # A linked issue can be confidential in another project, and the link does not say so here: no title is kept.
    record["linked_issues"] = None if links is None else [{k: v for k, v in link.items() if k != "title"} for link in links]
    record["closing_merge_requests"] = reader.closing_merge_requests(iid)
    record["sections"] = read_sections(issue.get("description") or "", settings.section_headings,
                                       settings.section_max_chars)

    findings, unknown = [], []
    if record["closed_late"]:
        findings.append("closed_late")
    if record["past_due"]:
        findings.append("open_past_due")
    if is_closed and record["due_by"] and not closed_on:
        unknown.append("close_date_not_read")
    if settings.approval_label and events is None:
        unknown.append("approval_not_read")
    elif approval_unknown:
        unknown.append(approval_unknown)
    elif is_closed and record["approved_before_close"] is False:
        findings.append("approved_after_close" if record["approved_at"] else "closed_without_approval")
    if record["self_approved"]:
        findings.append("self_approved")
    for key in ("linked_issues", "closing_merge_requests"):
        if record[key] is None:
            unknown.append(f"{key}_not_read")
    record["findings"], record["unknown"] = findings, unknown
    return record


def tally(records: List[Dict[str, Any]], settings: Settings) -> Dict[str, Any]:
    """The counts of one set of records. An approval count is null when no approval label is set, or when the approval
    of any closed issue in the set is unknown."""
    closed = [r for r in records if r["state"] == "closed"]

    def found(finding: str) -> int:
        return sum(1 for r in records if finding in r["findings"])

    approvals_known = bool(settings.approval_label) and not any(
        u.startswith("approval_") for r in closed for u in r["unknown"])
    return {
        **state_counts(records),
        "open_past_due": found("open_past_due"),
        "closed_late": None if any("close_date_not_read" in r["unknown"] for r in closed) else found("closed_late"),
        "without_due_by": sum(1 for r in records if not r["due_by"]),
        "closed_without_approval": found("closed_without_approval") if approvals_known else None,
        "approved_after_close": found("approved_after_close") if approvals_known else None,
        "median_days_to_close": median_days([r["days_to_close"] for r in closed]),
    }


def collect(reader: IssueReader, settings: Settings) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    queries = [{"labels": label} for label in settings.labels]
    queries += [{"labels": label, "state": "opened", "updated_after": ANY_TIME} for label in settings.labels]
    issues, truncated = reader.list_issues(queries, settings.days_back, settings.max_results)
    reader.check_labels(settings.labels + ([settings.approval_label] if settings.approval_label else []))
    today = datetime.now(timezone.utc).date().isoformat()
    records = [tracked_issue(reader, issue, settings, today) for issue in issues]
    by_kind = {label: tally([r for r in records if label in r["kinds"]], settings) for label in settings.labels}
    summary = {
        **tally(records, settings),
        "by_kind": by_kind,
        "kinds_with_no_issues": [label for label, counts in by_kind.items() if not counts["total"]],
        "truncated": truncated,
    }
    return records, summary


def main() -> int:
    return run_issue_fetcher(NAME, "issue_records", read_settings, collect)


if __name__ == "__main__":
    sys.exit(main())
