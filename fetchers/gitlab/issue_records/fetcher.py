#!/usr/bin/env python3
"""GitLab issue records: tracked issues by label, with due dates, late closes, approvals and closing merge requests."""

import os
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional, Tuple

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "_shared"))

from gitlab_api import (  # noqa: E402
    IssueReader,
    approval,
    env_int,
    env_list,
    has_label,
    http_get,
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
MAX_WINDOW_DAYS = 3650
# GitLab shows every confidential issue to the Planner role (15) and above. A lower role gets a list without them, and
# nothing in the list says so.
SEES_CONFIDENTIAL_ISSUES = 15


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
        if not level or not (days.isascii() and days.isdigit()) or not 1 <= int(days) <= MAX_WINDOW_DAYS:
            raise RuntimeError(f"{name} must be a list of severity=days, with days from 1 to {MAX_WINDOW_DAYS}, "
                               f"not {item!r}")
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


def severity_labels(labels: List[str], prefix: str) -> List[str]:
    """Every severity the labels name, lower case. An issue can have several: only GitLab Premium keeps scoped labels
    to one, and a prefix without `::` is never scoped."""
    if not prefix:
        return []
    return [label[len(prefix):].strip().lower() for label in labels
            if label.lower().startswith(prefix.lower()) and label[len(prefix):].strip()]


def strictest(levels: List[str], windows: Dict[str, int]) -> Optional[str]:
    """The severity with the fewest days allowed, of those that have a window."""
    known = [level for level in levels if level in windows]
    return min(known, key=lambda level: windows[level]) if known else None


def severity_changes(events: Optional[List[Dict[str, Any]]], prefix: str) -> Optional[List[Dict[str, Any]]]:
    """Each severity label added or removed, oldest first. Null when the label events were not read."""
    if events is None:
        return None
    return [e for e in events if e["label"] and severity_labels([e["label"]], prefix)]


def confidential_issues_visible(reader: IssueReader) -> Optional[bool]:
    """Whether the token's role shows every confidential issue. Null when the project does not say what the role is.
    A lower role is a failure: security defects are the issues most likely to be confidential."""
    operation = "get project"
    try:
        response = http_get(reader.project_url, reader.headers, None, reader.deadline)
        if response.status_code != 200:
            reader.fail(operation, "HTTPError", f"{response.status_code} {response.text[:200]}")
            return None
        permissions = response.json().get("permissions") or {}
        levels = [access["access_level"] for access in permissions.values() if access]
    except (requests.exceptions.RequestException, ValueError, AttributeError, KeyError, TypeError) as e:
        reader.fail(operation, type(e).__name__, "the token's role on the project could not be read")
        return None
    if not levels:
        return None
    if max(levels) < SEES_CONFIDENTIAL_ISSUES:
        reader.fail("check role", "RoleTooLow", f"the token's access level is {max(levels)}, and GitLab leaves "
                    "confidential issues out of the list below Planner (15); use the Reporter role")
        return False
    return True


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
    windows = settings.days_allowed_by_severity
    record["severity"], record["severity_source"] = severity(issue, settings.severity_label_prefix)
    shortest = strictest(severity_labels(record["labels"], settings.severity_label_prefix), windows)
    if shortest:  # several severity labels: the one that allows the fewest days
        record["severity"] = shortest
    record["severity_window_found"] = record["severity"] in windows if windows else None
    record["due_date"] = issue.get("due_date")
    record["due_by"], record["due_by_source"] = due(issue, record["severity"], windows)
    closed_on = utc_date(record["closed_at"])
    is_closed = record["state"] == "closed"
    record["closed_late"] = (closed_on.isoformat() > record["due_by"]
                             if is_closed and closed_on and record["due_by"] else None)
    record["past_due"] = today > record["due_by"] if not is_closed and record["due_by"] else None

    # Moved and duplicate issues are closed too, and the work they track is not done here.
    record["moved"] = issue.get("moved_to_id") is not None
    record["duplicate"] = bool((issue.get("_links") or {}).get("closed_as_duplicate_of"))

    events = reader.label_events(iid) if settings.approval_label or windows else []  # else no label needs a date
    record["severity_changes"] = severity_changes(events, settings.severity_label_prefix) if windows else None
    fields, approval_unknown = approval(events, record["closed_at"], settings.approval_label, record["labels"])
    record.update(fields)
    if not settings.approval_label or events is None or approval_unknown:
        record["self_approved"] = None
    elif not record["approved_at"]:
        record["self_approved"] = False
    else:  # an approval by an unnamed (deleted) user is not known to be somebody else's
        record["self_approved"] = (record["approved_by"] == record["author"]
                                   if record["approved_by"] and record["author"] else None)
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
    if record["severity_changes"] and any(
        e["action"] == "remove" and windows.get(level, MAX_WINDOW_DAYS + 1) < windows.get(
            record["severity"] or "", MAX_WINDOW_DAYS + 1)
        for e in record["severity_changes"] for level in severity_labels([e["label"]], settings.severity_label_prefix)
    ):
        findings.append("severity_lowered")
    if is_closed and (record["moved"] or record["duplicate"]):
        findings.append("closed_as_moved_or_duplicate")
    if is_closed and record["closing_merge_requests"] is not None and not any(
            mr["state"] == "merged" for mr in record["closing_merge_requests"]):
        findings.append("closed_without_merged_merge_request")
    if windows and not record["severity_window_found"]:
        unknown.append("severity_window_not_found")
    if windows and events is None:
        unknown.append("severity_changes_not_read")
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
    elif record["self_approved"] is None and record["approved_at"]:
        unknown.append("self_approval_not_known")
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
        "without_severity_window": sum(1 for r in records if not r["severity_window_found"])
        if settings.days_allowed_by_severity else None,
        "severity_lowered": None if not settings.days_allowed_by_severity
        or any(r["severity_changes"] is None for r in records) else found("severity_lowered"),
        "closed_as_moved_or_duplicate": found("closed_as_moved_or_duplicate"),
        "closed_without_merged_merge_request": None if any(r["closing_merge_requests"] is None for r in closed)
        else found("closed_without_merged_merge_request"),
        "missing_sections": {
            heading: sum(1 for r in closed if not r["sections"][heading]["filled_in"])
            for heading in settings.section_headings
        },
        "closed_without_approval": found("closed_without_approval") if approvals_known else None,
        "approved_after_close": found("approved_after_close") if approvals_known else None,
        "self_approved": found("self_approved") if approvals_known and not any(
            "self_approval_not_known" in r["unknown"] or "approval_not_read" in r["unknown"] for r in records) else None,
        "median_days_to_close": median_days([r["days_to_close"] for r in closed]),
    }


def collect(reader: IssueReader, settings: Settings) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    queries = [{"labels": label} for label in settings.labels]
    queries += [{"labels": label, "state": "opened", "updated_after": ANY_TIME} for label in settings.labels]
    issues, truncated = reader.list_issues(queries, settings.days_back, settings.max_results)
    reader.check_labels(settings.labels, exact=True)
    reader.check_labels([settings.approval_label] if settings.approval_label else [])
    confidential = confidential_issues_visible(reader)
    today = datetime.now(timezone.utc).date().isoformat()
    records = [tracked_issue(reader, issue, settings, today) for issue in issues]
    by_kind = {label: tally([r for r in records if label in r["kinds"]], settings) for label in settings.labels}
    summary = {
        **tally(records, settings),
        "by_kind": by_kind,
        "kinds_with_no_issues": [label for label, counts in by_kind.items() if not counts["total"]],
        "confidential_issues_visible": confidential,
        "truncated": truncated,
    }
    return records, summary


def main() -> int:
    return run_issue_fetcher(NAME, "issue_records", read_settings, collect)


if __name__ == "__main__":
    sys.exit(main())
