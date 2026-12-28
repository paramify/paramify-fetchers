#!/usr/bin/env python3
"""
KSI-CMT-LMC: GitLab Merge Request Summary

Pulls recent merge requests for a single GitLab project with approval,
discussion, and timing metadata — evidence of change-management process. Each
merge request also carries its change record: linked issues, label dates,
approval dates, and the configured sections of its description.

Single-target per invocation; fanout across multiple projects happens at the
runner layer (see fetcher.yaml: supports_targets: true).
"""

import json
import logging
import os
import re
import sys
import time
from datetime import datetime, timedelta, timezone
from functools import partial
from pathlib import Path
from typing import Any, Dict, Iterator, List, NamedTuple, Optional, Tuple
from urllib.parse import quote, urlparse

import requests
from dotenv import load_dotenv

# The shared failure-reporting helper lives in fetchers/_lib/, and the GitLab helpers in the category's _shared/.
SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))

import gitlab_api  # noqa: E402
from fedramp_scn import CHECKBOX_RE, normalize, strip_comments  # noqa: E402
from fetcher_status import error_text, report_failure  # noqa: E402
from gitlab_sections import read_description_section  # noqa: E402

logger = logging.getLogger("gitlab_merge_request_summary")
# The rate-limit warning keeps this fetcher's logger name.
http_get = partial(gitlab_api.http_get, log=logger)

# The runner kills a fetcher at 600 seconds and its evidence is lost, so no call or wait starts after this.
COLLECTION_BUDGET_SECONDS = 480
MAX_PAGES = 50
MAX_UNDECIDED_DAYS = 3650
# A notification section that says nothing was sent, or repeats its instructions.
NOT_SENT = re.compile(r"\W*(?:no|not|none|never|pending|to be|will be)\b.*|.*\bnot (?:yet|sent|required|needed)\b.*",
                      re.IGNORECASE)
MAX_NOT_SENT_WORDS = 5


class Settings(NamedTuple):
    """How to read each merge request's change record. An empty heading or label is not configured."""

    collect_change_records: bool = True
    classification_heading: str = ""
    impact_analysis_heading: str = ""
    emergency_checkbox: str = ""
    emergency_justification_heading: str = ""
    post_approval_label: str = ""
    section_max_chars: int = 2000
    emergency_notification_heading: str = ""
    emergency_notification_label: str = ""
    undecided_after_days: int = 0


def current_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"Missing required env var: {name}")
    return value


def parse_datetime(s: str) -> Optional[datetime]:
    if not s:
        return None
    s = s.replace("Z", "+00:00")
    return datetime.fromisoformat(s)


def calculate_average(values: List[Optional[float]]) -> Optional[float]:
    valid = [v for v in values if v is not None]
    if not valid:
        return None
    return sum(valid) / len(valid)


def calculate_percentage(numerator: int, denominator: int) -> float:
    if denominator == 0:
        return 0.0
    return (numerator / denominator) * 100.0


def calculate_time_to_merge(mr: Dict[str, Any]) -> Optional[float]:
    if not mr.get("merged_at"):
        return None
    created = parse_datetime(mr.get("created_at"))
    merged = parse_datetime(mr.get("merged_at"))
    if not created or not merged:
        return None
    delta = merged - created
    return delta.total_seconds() / 3600.0


def check_approval_before_merge(
    mr: Dict[str, Any],
    approvals_data: Dict[str, Any],
    approval_state_data: Optional[Dict[str, Any]] = None,
) -> Optional[bool]:
    if not mr.get("merged_at"):
        return None
    approved_by = approvals_data.get("approved_by", []) or []
    if not approved_by:
        return False
    merge_time = parse_datetime(mr.get("merged_at"))
    times: List[datetime] = []

    if approval_state_data:
        rules = approval_state_data.get("rules", []) or []
        for rule in rules:
            for approver in (rule.get("approved_by", []) or []):
                approval_time = (
                    approver.get("created_at")
                    or approver.get("approved_at")
                    or approver.get("updated_at")
                )
                if approval_time:
                    try:
                        times.append(parse_datetime(approval_time))
                    except (ValueError, TypeError):
                        continue

    if not times:
        for entry in approved_by:
            approval_time = (
                entry.get("created_at")
                or entry.get("approved_at")
                or entry.get("updated_at")
            )
            if approval_time:
                try:
                    times.append(parse_datetime(approval_time))
                except (ValueError, TypeError):
                    continue

    if not times:
        return None
    return all(t < merge_time for t in times)


class ReadFailed(Exception):
    """A change-record read failed. The ledger already holds the reason."""


class ChangeRecordReader:
    """Reads the per-merge-request lists behind the change record, and keeps a ledger of failed reads."""

    def __init__(self, project_url: str, headers: Dict[str, str], deadline: float) -> None:
        self.project_url = project_url
        self.headers = headers
        self.deadline = deadline
        self.failures: List[Dict[str, Any]] = []
        self.out_of_time = False

    def fail(self, operation: str, kind: str, message: str) -> ReadFailed:
        self.failures.append({"operation": operation, "type": kind, "message": message})
        return ReadFailed(message)

    def pages(self, iid: Any, resource: str) -> Iterator[List[Dict[str, Any]]]:
        """Each page of merge_requests/:iid/<resource>. Raises ReadFailed on the first page that can't be read,
        and FileNotFoundError on a 404, which an older GitLab answers for a resource it doesn't have."""
        operation = f"list merge request {resource}"
        url = f"{self.project_url}/merge_requests/{iid}/{resource}"
        page = 1
        while True:
            if time.monotonic() >= self.deadline:
                if not self.out_of_time:  # one entry covers every read skipped from here on
                    self.out_of_time = True
                    self.fail("read change records", "TimeBudgetExceeded",
                              f"stopped at !{iid} {resource} after {COLLECTION_BUDGET_SECONDS} seconds; "
                              "lower max_results or days_back, or set collect_change_records to false")
                raise ReadFailed("time budget exceeded")
            if page > MAX_PAGES:
                raise self.fail(operation, "PageLimitExceeded", f"!{iid} has more than {MAX_PAGES} pages of {resource}")
            try:
                response = http_get(url, self.headers, {"per_page": 100, "page": page}, self.deadline)
                if response.status_code == 404 and page == 1:
                    raise FileNotFoundError(resource)
                if response.status_code != 200:
                    raise self.fail(operation, "HTTPError", f"!{iid}: {response.status_code} {response.text[:200]}")
                items = response.json()
            except (requests.exceptions.RequestException, ValueError) as e:
                raise self.fail(operation, type(e).__name__, f"!{iid}: {error_text(e)}") from e
            if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
                raise self.fail(operation, "TypeError", f"!{iid}: expected a list of objects")
            yield items
            next_page = response.headers.get("x-next-page") or response.headers.get("X-Next-Page")
            if not next_page:
                return
            page = int(next_page)

    def read(self, iid: Any, resource: str, optional: bool = False) -> Tuple[Optional[List[Dict[str, Any]]], str]:
        """(items, "read"), or (None, "failed"), or (None, "not_available") for an `optional` resource GitLab
        answers 404 for: this version doesn't have it."""
        try:
            return [item for page in self.pages(iid, resource) for item in page], "read"
        except ReadFailed:
            return None, "failed"
        except FileNotFoundError:
            if optional:
                return None, "not_available"
            self.fail(f"list merge request {resource}", "HTTPError", f"!{iid}: 404")
            return None, "failed"


def read_all_pages(
    reader: "ChangeRecordReader", url: str, operation: str, iid: Any
) -> Optional[List[Dict[str, Any]]]:
    """Every page of a list the old evidence uses. None, with a ledger entry, when a page can't be read."""
    items: List[Dict[str, Any]] = []
    page = 1
    while True:
        if page > MAX_PAGES:
            reader.fail(operation, "PageLimitExceeded", f"!{iid} has more than {MAX_PAGES} pages")
            return None
        response = http_get(url, reader.headers, {"per_page": 100, "page": page}, reader.deadline)
        if response.status_code != 200:
            reader.fail(operation, "HTTPError", f"!{iid}: {response.status_code} {response.text[:200]}")
            return None
        try:
            body = response.json()
        except ValueError as e:
            reader.fail(operation, "ValueError", f"!{iid}: {e}")
            return None
        if not isinstance(body, list):
            reader.fail(operation, "TypeError", f"!{iid}: expected a list")
            return None
        items.extend(body)
        next_page = response.headers.get("x-next-page") or response.headers.get("X-Next-Page")
        if not next_page:
            return items
        page = int(next_page)


def read_object(
    reader: "ChangeRecordReader", url: str, operation: str, iid: Any, optional: bool = False
) -> Optional[Dict[str, Any]]:
    """One object the old evidence uses. None, with a ledger entry, when it can't be read. With `optional`, a 403 or
    404 is not a failure: approval_state is a paid-tier endpoint, and GitLab Free refuses it."""
    response = http_get(url, reader.headers, deadline=reader.deadline)
    if response.status_code in (403, 404) and optional:
        return None
    if response.status_code != 200:
        reader.fail(operation, "HTTPError", f"!{iid}: {response.status_code} {response.text[:200]}")
        return None
    try:
        body = response.json()
    except ValueError as e:
        reader.fail(operation, "ValueError", f"!{iid}: {e}")
        return None
    if not isinstance(body, dict):
        reader.fail(operation, "TypeError", f"!{iid}: expected an object")
        return None
    return body


def describe_issue(issue: Dict[str, Any], base_path: str) -> Dict[str, Any]:
    """One linked issue by project path and iid. An external tracker's issue (Jira) has only an id and a title."""
    web_url = issue.get("web_url") or ""
    project_path = urlparse(web_url).path.partition("/-/")[0] if "/-/" in web_url else ""
    if base_path and project_path.startswith(base_path + "/"):
        project_path = project_path[len(base_path):]
    external = issue.get("iid") is None
    return {
        "project_path": project_path.strip("/") or None,
        "iid": issue.get("iid"),
        "external_id": str(issue.get("id")) if external else None,
        "title": issue.get("title"),
        "issue_state": issue.get("state"),
    }


def collect_linked_issues(reader: Optional[ChangeRecordReader], iid: Any, base_path: str) -> Dict[str, Any]:
    if reader is None:
        closing, closes_status, related, references_status = None, "not_collected", None, "not_collected"
    else:
        closing, closes_status = reader.read(iid, "closes_issues")
        related, references_status = reader.read(iid, "related_issues", optional=True)
        if related is not None:
            # GitLab lists a closing issue as related too. With the closing list unread, the two can't be told apart.
            if closing is None:
                related, references_status = None, "failed"
            else:
                closing_ids = {issue.get("id") for issue in closing}
                related = [issue for issue in related if issue.get("id") not in closing_ids]
    if closing or related:
        has_linked_issue: Optional[bool] = True
    else:
        has_linked_issue = None if closing is None or related is None else False
    return {
        "has_linked_issue": has_linked_issue,
        "has_closing_issue": None if closing is None else bool(closing),
        "closes": None if closing is None else [describe_issue(i, base_path) for i in closing],
        "closes_status": closes_status,
        "references": None if related is None else [describe_issue(i, base_path) for i in related],
        "references_status": references_status,
    }


def is_after(value: Optional[str], reference: Optional[str]) -> Optional[bool]:
    """True when `value` is later than `reference`; None when either date is missing."""
    later, earlier = parse_datetime(value or ""), parse_datetime(reference or "")
    return later > earlier if later and earlier else None


def collect_labels(reader: Optional[ChangeRecordReader], mr: Dict[str, Any]) -> Dict[str, Any]:
    """The labels on the merge request now, each with its latest "add" event. The names come from the merge request."""
    names = mr.get("labels") or []
    added: Dict[str, Dict[str, Any]] = {}
    if reader is None:
        status = "not_collected"
    elif not names:
        status = "read"  # no label to date, so no call
    else:
        events, status = reader.read(mr.get("iid"), "resource_label_events")
        for event in sorted(events or [], key=lambda e: e.get("created_at") or ""):
            name = (event.get("label") or {}).get("name")  # GitLab sends a null label once the label is deleted
            if name and event.get("action") == "add":
                added[name] = event
    return {
        "dates_status": status,
        "items": [
            {
                "name": name,
                "added_at": added.get(name, {}).get("created_at"),
                "added_by": (added.get(name, {}).get("user") or {}).get("username"),
                "added_after_merge": is_after(added.get(name, {}).get("created_at"), mr.get("merged_at")),
            }
            for name in names
        ],
    }


def approval_note_dates(reader: ChangeRecordReader, iid: Any, usernames: List[str]) -> Dict[str, str]:
    """Each user's latest "approved this merge request" system note. Notes come newest first, so this stops early."""
    dates: Dict[str, str] = {}
    for page in reader.pages(iid, "notes"):
        for note in page:
            username = (note.get("author") or {}).get("username")
            body = (note.get("body") or "").strip().lower()
            if note.get("system") and body == "approved this merge request" and username in usernames:
                dates.setdefault(username, note.get("created_at"))
        if len(dates) == len(usernames):
            break
    return dates


def collect_approval_records(
    reader: Optional[ChangeRecordReader], mr: Dict[str, Any], approvals_data: Optional[Dict[str, Any]]
) -> Dict[str, Any]:
    """Who approved, when, and which source gave the date. GitLab 18.4 and later date the approval in the approvals
    API; before that, only the system note has it. `approvals_data` is None when the approvals call failed."""
    if approvals_data is None:
        return {"dates_status": "failed", "items": None}
    items = []
    for entry in approvals_data.get("approved_by") or []:
        user = entry.get("user") or {}
        approved_at = entry.get("approved_at") or entry.get("created_at")
        items.append({
            "name": user.get("name"),
            "username": user.get("username"),
            "approved_at": approved_at,
            "approved_at_source": "approvals_api" if approved_at else None,
        })
    undated = [i for i in items if not i["approved_at"] and i["username"]]
    status = "read"
    if undated and reader is None:
        status = "not_collected"
    elif undated and reader is not None:
        try:
            dates = approval_note_dates(reader, mr.get("iid"), [i["username"] for i in undated])
        except ReadFailed:
            dates, status = {}, "failed"
        except FileNotFoundError:
            reader.fail("list merge request notes", "HTTPError", f"!{mr.get('iid')}: 404")
            dates, status = {}, "failed"
        for item in undated:
            if dates.get(item["username"]):
                item["approved_at"], item["approved_at_source"] = dates[item["username"]], "system_note"
    for item in items:
        item["approved_after_merge"] = is_after(item["approved_at"], mr.get("merged_at"))
    return {"dates_status": status, "items": items}


def find_approval_after_merge(
    mr: Dict[str, Any], approvals: Dict[str, Any], labels: Dict[str, Any], post_approval_label: str
) -> Dict[str, Any]:
    """Whether an approval is recorded after the merge: a GitLab approval, or the configured label."""
    if not mr.get("merged_at"):
        return {"recorded": None, "source": None}
    if approvals["items"] is None:
        by_approval: List[Optional[bool]] = [None]
    else:
        by_approval = [item["approved_after_merge"] for item in approvals["items"]]
    by_label = [
        item["added_after_merge"] for item in labels["items"]
        if post_approval_label and item["name"].lower() == post_approval_label.lower()
    ]
    if True in by_approval:
        return {"recorded": True, "source": "approval"}
    if True in by_label:
        return {"recorded": True, "source": "label"}
    return {"recorded": None if None in by_approval + by_label else False, "source": None}


def read_description(description: str, settings: Settings) -> Dict[str, Any]:
    """The configured sections only. The rest of the description is not kept."""
    description = strip_comments(description)
    headings = {
        "classification": settings.classification_heading,
        "security_impact_analysis": settings.impact_analysis_heading,
        "emergency_justification": settings.emergency_justification_heading,
    }
    sections = {
        key: read_description_section(
            description, heading, settings.section_max_chars,
            [h for k, h in headings.items() if k != key] + [settings.emergency_notification_heading],
            none_is_answer=key != "classification",
        )
        for key, heading in headings.items()
    }
    if settings.emergency_checkbox:
        marker = normalize(settings.emergency_checkbox)
        boxes = [m for m in map(CHECKBOX_RE.match, description.splitlines()) if m and marker in normalize(m.group("label"))]
        emergency: Dict[str, Any] = {
            "configured": True,
            "checkbox_present": bool(boxes),
            "declared": any(m.group("mark").lower() == "x" for m in boxes),
        }
    else:
        emergency = {"configured": False}
    return {
        "classification": sections["classification"],
        "security_impact_analysis": sections["security_impact_analysis"],
        "emergency_change": {**emergency, "justification": sections["emergency_justification"]},
    }


def select_merge_requests(mrs: List[Dict[str, Any]], answers: List[Optional[bool]], state: str) -> Dict[str, Any]:
    """The merge requests whose answer is True. The count is null while any answer is unknown."""
    if state != "evaluated":
        return {"evaluation": state, "count": None, "iids": None, "unknown_iids": None}
    iids = [mr["iid"] for mr, answer in zip(mrs, answers) if answer]
    unknown = [mr["iid"] for mr, answer in zip(mrs, answers) if answer is None]
    return {
        "evaluation": "incomplete" if unknown else "evaluated",
        "count": None if unknown else len(iids),
        "iids": iids,
        "unknown_iids": unknown,
    }


def invert(value: Optional[bool]) -> Optional[bool]:
    return None if value is None else not value


def usernames(users: Optional[List[Dict[str, Any]]]) -> List[Optional[str]]:
    return [u.get("username") for u in users or []]


def describe_approval_rules(state_data: Optional[Dict[str, Any]], failed: bool) -> Dict[str, Any]:
    """Each approval rule of the merge request, with who can satisfy it. `not_available` when GitLab refused the call,
    as it does on the Free tier."""
    if state_data is None:
        return {"status": "failed" if failed else "not_available", "items": None}
    if not isinstance(state_data.get("rules"), list):
        raise TypeError("expected a list of rules")
    return {
        "status": "read",
        "items": [
            {
                "name": rule.get("name"),
                "rule_type": rule.get("rule_type"),
                "approvals_required": rule.get("approvals_required"),
                "approved": rule.get("approved"),
                "eligible_approvers": usernames(rule.get("eligible_approvers")),
                "approved_by": usernames(rule.get("approved_by")),
                # A private group's members are left out of eligible_approvers.
                "contains_hidden_groups": rule.get("contains_hidden_groups"),
            }
            for rule in state_data["rules"]
        ],
    }


def read_emergency_notification(mr: Dict[str, Any], labels: Dict[str, Any], settings: Settings) -> Dict[str, Any]:
    """Where the merge request records the notifications sent after an emergency change: the configured section, or the
    configured label with the date it was added."""
    # "Emergency Change (complete Notifications Sent below)" is the emergency checkbox, not a record of notifications.
    marker = normalize(settings.emergency_checkbox)
    description = "\n".join(
        line for line in strip_comments(mr.get("description") or "").splitlines()
        if not (marker and CHECKBOX_RE.match(line) and marker in normalize(line)))
    others = [settings.classification_heading, settings.impact_analysis_heading,
              settings.emergency_justification_heading]
    section = read_description_section(
        description, settings.emergency_notification_heading,
        settings.section_max_chars, others)
    wanted = settings.emergency_notification_label.lower()
    label = next((item for item in labels["items"] if wanted and item["name"].lower() == wanted), None)
    said = [line for line in (section.get("text") or "").splitlines() if line.strip()] + (section.get("selected") or [])
    # Only a short answer is read as "nothing was sent": longer text can hold a "no" and still name what was sent.
    in_section = bool(section.get("filled_in")) and not all(
        (len(line.split()) <= MAX_NOT_SENT_WORDS and NOT_SENT.fullmatch(line.strip()))
        or (line.strip().startswith("(") and line.strip().endswith(")")) for line in said)
    # A label added before the merge records no notification sent after it. One with no date is unknown.
    by_label = label["added_after_merge"] if label else False
    configured = bool(settings.emergency_notification_heading or wanted)
    return {
        "configured": configured,
        "recorded": (True if in_section else by_label) if configured else None,
        "section": section,
        "label": label,
    }


UNDECIDED_NOT_CONFIGURED: Dict[str, Any] = {
    "after_days": None, "evaluation": "not_configured", "count": None, "items": None, "unknown_iids": None,
    "drafts_excluded": None, "truncated": None,
}


def collect_undecided(
    reader: ChangeRecordReader, mr_url: str, settings: Settings, max_results: int, now: datetime
) -> Dict[str, Any]:
    """Every open merge request, not a draft, created more than `undecided_after_days` ago and not approved. This is a
    list of its own: `state` and `days_back` leave out the open merge requests that nobody touched, which are the ones
    this looks for."""
    result = {**UNDECIDED_NOT_CONFIGURED, "after_days": settings.undecided_after_days or None}
    if not settings.undecided_after_days:
        return result
    before = (now - timedelta(days=settings.undecided_after_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    old: List[Dict[str, Any]] = []
    page, truncated = 1, False
    while page:
        operation = "list open merge requests"
        if time.monotonic() >= reader.deadline:
            reader.fail(operation, "TimeBudgetExceeded", f"stopped after {COLLECTION_BUDGET_SECONDS} seconds")
            return {**result, "evaluation": "failed"}
        try:
            response = http_get(mr_url, reader.headers, {
                "state": "opened", "created_before": before, "order_by": "created_at", "sort": "asc",
                "per_page": 100, "page": page}, reader.deadline)
            if response.status_code != 200:
                raise reader.fail(operation, "HTTPError", f"{response.status_code} {response.text[:200]}")
            body = response.json()
            if not isinstance(body, list) or not all(isinstance(item, dict) for item in body):
                raise reader.fail(operation, "TypeError", "expected a list of objects")
        except ReadFailed:
            return {**result, "evaluation": "failed"}
        except (requests.exceptions.RequestException, ValueError) as e:
            reader.fail(operation, type(e).__name__, error_text(e))
            return {**result, "evaluation": "failed"}
        old.extend(body)
        next_page = response.headers.get("x-next-page") or response.headers.get("X-Next-Page")
        page = int(next_page) if next_page else 0
    ready = [mr for mr in old if not (mr.get("draft") or mr.get("work_in_progress"))]
    truncated = len(ready) > max_results
    items: List[Dict[str, Any]] = []
    unknown: List[Any] = []
    for mr in ready[:max_results]:  # the oldest first, so a cut leaves out the newest
        iid = mr.get("iid")
        approvals = None
        if time.monotonic() < reader.deadline:
            try:
                approvals = read_object(reader, f"{mr_url}/{iid}/approvals", "get merge request approvals", iid)
            except requests.exceptions.RequestException as e:
                reader.fail("get merge request approvals", type(e).__name__, f"!{iid}: {error_text(e)}")
        elif not reader.out_of_time:
            reader.out_of_time = True
            reader.fail("get merge request approvals", "TimeBudgetExceeded",
                        f"stopped at !{iid} after {COLLECTION_BUDGET_SECONDS} seconds; lower max_results")
        if approvals is None:
            unknown.append(iid)
            continue
        # GitLab answers approved: true when no approval is required, so an approval must be there too.
        if approvals.get("approved") and approvals.get("approved_by"):
            continue
        created = parse_datetime(mr.get("created_at") or "")
        items.append({
            "iid": iid,
            "title": mr.get("title"),
            "web_url": mr.get("web_url"),
            "author_username": (mr.get("author") or {}).get("username"),
            "target_branch": mr.get("target_branch"),
            "created_at": mr.get("created_at"),
            "days_open": (now - created).days if created else None,
            "approvals_received": len(approvals.get("approved_by") or []),
            "reviewers": usernames(mr.get("reviewers")),
            "assignees": usernames(mr.get("assignees")),
        })
    complete = not unknown and not truncated
    return {**result, "evaluation": "evaluated" if complete else "incomplete",
            "count": len(items) if complete else None, "items": items, "unknown_iids": unknown,
            "drafts_excluded": len(old) - len(ready), "truncated": truncated}


def lacks_any_approval(mr: Dict[str, Any], post_approval_label: str) -> Optional[bool]:
    """True when the merge request has no GitLab approval, before or after the merge, and does not carry the
    post-approval label. None when the approvals could not be read."""
    if post_approval_label and any(
        item["name"].lower() == post_approval_label.lower() for item in mr["label_records"]["items"]
    ):
        return False
    items = mr["approval_records"]["items"]
    return None if items is None else not items


def summarize_change_records(merged: List[Dict[str, Any]], settings: Settings) -> Dict[str, Any]:
    """Which merged merge requests lack each part of a change record."""
    issues = "evaluated" if settings.collect_change_records else "not_collected"

    def configured(*names: str) -> str:
        return "evaluated" if all(getattr(settings, n) for n in names) else "not_configured"

    def unfilled(key: str) -> List[Optional[bool]]:
        return [not mr["description_sections"][key].get("filled_in") for mr in merged]

    def emergency(answer: Any) -> List[Optional[bool]]:
        return [
            answer(mr) if mr["description_sections"]["emergency_change"].get("declared") else False for mr in merged
        ]

    return {
        "without_linked_issue": select_merge_requests(
            merged, [invert(mr["linked_issues"]["has_linked_issue"]) for mr in merged], issues),
        "without_closing_issue": select_merge_requests(
            merged, [invert(mr["linked_issues"]["has_closing_issue"]) for mr in merged], issues),
        "without_classification": select_merge_requests(
            merged, unfilled("classification"), configured("classification_heading")),
        "without_security_impact_analysis": select_merge_requests(
            merged, unfilled("security_impact_analysis"), configured("impact_analysis_heading")),
        "emergency_changes": select_merge_requests(
            merged, emergency(lambda mr: True), configured("emergency_checkbox")),
        "emergency_without_justification": select_merge_requests(
            merged,
            emergency(lambda mr: not mr["description_sections"]["emergency_change"]["justification"].get("filled_in")),
            configured("emergency_checkbox", "emergency_justification_heading")),
        "emergency_without_approval_after_merge": select_merge_requests(
            merged, emergency(lambda mr: invert(mr["approval_after_merge"]["recorded"])),
            configured("emergency_checkbox")),
        "emergency_without_any_approval": select_merge_requests(
            merged, emergency(lambda mr: lacks_any_approval(mr, settings.post_approval_label)),
            configured("emergency_checkbox")),
        "emergency_without_notification": select_merge_requests(
            merged, emergency(lambda mr: invert(mr["emergency_notification"]["recorded"])),
            configured("emergency_checkbox")
            if settings.emergency_notification_heading or settings.emergency_notification_label
            else "not_configured"),
    }


def get_merge_requests_summary(
    gitlab_url: str,
    api_token: str,
    project_id: str,
    state: str,
    days_back: int,
    max_results: int,
    settings: Settings = Settings(),
) -> Dict[str, Any]:
    deadline = time.monotonic() + COLLECTION_BUDGET_SECONDS
    api_endpoint = f"{gitlab_url.rstrip('/')}/api/v4"
    headers = {
        "PRIVATE-TOKEN": api_token,
        "Content-Type": "application/json",
    }

    encoded_project = quote(project_id, safe="")
    end_date = datetime.now(timezone.utc)
    start_date = end_date - timedelta(days=days_back)

    mr_url = f"{api_endpoint}/projects/{encoded_project}/merge_requests"
    params: Dict[str, Any] = {
        "state": state,
        "order_by": "updated_at",
        "sort": "desc",
        "per_page": 100,
        "page": 1,
        "updated_after": start_date.isoformat() + "Z",
    }

    try:
        all_mrs: List[Dict[str, Any]] = []
        while len(all_mrs) < max_results:
            response = http_get(mr_url, headers=headers, params=params, deadline=deadline)
            if response.status_code != 200:
                raise RuntimeError(f"API Error: {response.status_code} {response.text}")
            page_mrs = response.json()
            all_mrs.extend(page_mrs)
            if len(page_mrs) < 100 or len(all_mrs) >= max_results:
                break
            next_page = response.headers.get("x-next-page") or response.headers.get("X-Next-Page")
            if next_page:
                params["page"] = int(next_page)
            else:
                break

        all_mrs = all_mrs[:max_results]

        enriched_mrs: List[Dict[str, Any]] = []
        approvals_by_mr: List[Optional[Dict[str, Any]]] = []
        reader = ChangeRecordReader(f"{api_endpoint}/projects/{encoded_project}", headers, deadline)
        for mr in all_mrs:
            iid = mr.get("iid")
            approvals_url = f"{api_endpoint}/projects/{encoded_project}/merge_requests/{iid}/approvals"
            approval_state_url = f"{api_endpoint}/projects/{encoded_project}/merge_requests/{iid}/approval_state"
            discussions_url = f"{api_endpoint}/projects/{encoded_project}/merge_requests/{iid}/discussions"
            changes_url = f"{api_endpoint}/projects/{encoded_project}/merge_requests/{iid}/changes"

            approvals_read = read_object(reader, approvals_url, "get merge request approvals", iid)
            approvals_by_mr.append(approvals_read)
            approvals_data = approvals_read or {}
            # A failed approvals read makes the approval fields below null, not "no approvals".
            approvals_known = approvals_read is not None

            failures_before = len(reader.failures)
            approval_state_read = read_object(
                reader, approval_state_url, "get merge request approval state", iid, optional=True)
            try:
                approval_rules = describe_approval_rules(approval_state_read, len(reader.failures) > failures_before)
            except (AttributeError, TypeError) as e:  # an unexpected shape must not cost the rest of the evidence
                reader.fail("get merge request approval state", type(e).__name__, f"!{iid}: {e}")
                approval_rules = {"status": "failed", "items": None}
            approval_state_data = approval_state_read or {}
            discussions = read_all_pages(reader, discussions_url, "list merge request discussions", iid) or []
            changes_data = read_object(reader, changes_url, "get merge request changes", iid) or {}

            enriched = {
                "iid": iid,
                "title": mr.get("title"),
                "state": mr.get("state"),
                "author": (mr.get("author") or {}).get("name"),
                "author_username": (mr.get("author") or {}).get("username"),
                "created_at": mr.get("created_at"),
                "updated_at": mr.get("updated_at"),
                "merged_at": mr.get("merged_at"),
                "merged_by": (mr.get("merged_by") or {}).get("name") if mr.get("merged_by") else None,
                "source_branch": mr.get("source_branch"),
                "target_branch": mr.get("target_branch"),
                "web_url": mr.get("web_url"),
                "draft": mr.get("draft"),
                "reviewers": usernames(mr.get("reviewers")),
                "assignees": usernames(mr.get("assignees")),
                "approval_rules": approval_rules,
                "approvals": {
                    "required": approvals_data.get("approvals_required", 0) if approvals_known else None,
                    "received": len(approvals_data.get("approved_by", []) or []) if approvals_known else None,
                    "approvers": [a.get("user", {}).get("name") for a in (approvals_data.get("approved_by", []) or [])]
                    if approvals_known else None,
                    "approved": approvals_data.get("approved", False) if approvals_known else None,
                },
                "discussions": {
                    "count": len(discussions),
                    "resolved": sum(1 for d in discussions if any(n.get("resolved") for n in d.get("notes", []))),
                },
                "changes": {
                    "files_changed": len(changes_data.get("changes", []) or []),
                    "additions": sum(c.get("additions", 0) for c in (changes_data.get("changes", []) or [])),
                    "deletions": sum(c.get("deletions", 0) for c in (changes_data.get("changes", []) or [])),
                },
                "compliance_checks": {
                    "has_approvals": len(approvals_data.get("approved_by", []) or []) > 0 if approvals_known else None,
                    "has_discussion": len(discussions) > 0,
                    "approved_before_merge": check_approval_before_merge(mr, approvals_data, approval_state_data)
                    if approvals_known else None,
                    "time_to_merge_hours": calculate_time_to_merge(mr) if mr.get("merged_at") else None,
                },
            }
            enriched_mrs.append(enriched)

        # After the loop above, so a slow or rate-limited change record can't cost any of that evidence.
        base_path = urlparse(gitlab_url).path.rstrip("/")
        optional_reader = reader if settings.collect_change_records else None
        for mr, approvals_read, enriched in zip(all_mrs, approvals_by_mr, enriched_mrs):
            enriched["linked_issues"] = collect_linked_issues(optional_reader, mr.get("iid"), base_path)
            enriched["label_records"] = collect_labels(optional_reader, mr)
            enriched["approval_records"] = collect_approval_records(optional_reader, mr, approvals_read)
            enriched["approval_after_merge"] = find_approval_after_merge(
                mr, enriched["approval_records"], enriched["label_records"], settings.post_approval_label)
            enriched["description_sections"] = read_description(mr.get("description") or "", settings)
            enriched["emergency_notification"] = read_emergency_notification(mr, enriched["label_records"], settings)
        try:
            undecided = collect_undecided(reader, mr_url, settings, max_results, end_date)
        except Exception as e:  # it runs last, and must not cost the evidence collected before it
            reader.fail("list open merge requests", type(e).__name__, error_text(e))
            undecided = {**UNDECIDED_NOT_CONFIGURED, "after_days": settings.undecided_after_days, "evaluation": "failed"}

        merged_mrs = [mr for mr in enriched_mrs if mr.get("state") == "merged"]
        mrs_with_known_approval_timing = [
            mr for mr in merged_mrs
            if mr["compliance_checks"]["approved_before_merge"] is not None
        ]
        if mrs_with_known_approval_timing:
            compliance_rate = calculate_percentage(
                sum(1 for mr in mrs_with_known_approval_timing if mr["compliance_checks"]["approved_before_merge"] is True),
                len(mrs_with_known_approval_timing),
            )
        else:
            compliance_rate = None

        # A merge request whose approvals could not be read counts in neither rate.
        mrs_with_known_approvals = [mr for mr in enriched_mrs if mr["compliance_checks"]["has_approvals"] is not None]
        if mrs_with_known_approvals or not enriched_mrs:
            approval_rate: Optional[float] = calculate_percentage(
                sum(1 for mr in mrs_with_known_approvals if mr["compliance_checks"]["has_approvals"]),
                len(mrs_with_known_approvals),
            )
        else:
            approval_rate = None
        metrics = {
            "total_mrs": len(enriched_mrs),
            "merged_count": len(merged_mrs),
            "average_approvals": calculate_average([mr["approvals"]["received"] for mr in enriched_mrs]),
            "average_time_to_merge_hours": calculate_average([
                mr["compliance_checks"]["time_to_merge_hours"]
                for mr in merged_mrs
                if mr["compliance_checks"]["time_to_merge_hours"] is not None
            ]),
            "mrs_with_approvals": sum(1 for mr in enriched_mrs if mr["compliance_checks"]["has_approvals"]),
            "mrs_with_discussion": sum(1 for mr in enriched_mrs if mr["compliance_checks"]["has_discussion"]),
            "approval_rate": approval_rate,
            "compliance_rate": compliance_rate,
        }

        findings: List[Dict[str, Any]] = []
        if approval_rate is not None and approval_rate < 80:
            findings.append({
                "severity": "warning",
                "message": f"Only {metrics.get('approval_rate', 0):.1f}% of MRs have approvals",
                "recommendation": "Ensure all merge requests receive proper review and approval",
            })
        if metrics.get("compliance_rate") is not None and metrics.get("compliance_rate", 0) < 100 and metrics.get("merged_count", 0) > 0:
            findings.append({
                "severity": "info",
                "message": f"{metrics.get('compliance_rate', 0):.1f}% of merged MRs had approvals before merge",
                "recommendation": "Enforce approval requirements before merging",
            })
        avg_time = metrics.get("average_time_to_merge_hours")
        if avg_time is not None and avg_time < 1:
            findings.append({
                "severity": "warning",
                "message": "Average time to merge is very short (< 1 hour)",
                "recommendation": "Ensure adequate review time for changes",
            })

        return {
            "status": "success",
            "project_id": project_id,
            "date_range": {
                "start": start_date.isoformat() + "Z",
                "end": end_date.isoformat() + "Z",
                "days": days_back,
            },
            "state_filter": state,
            "metrics": metrics,
            "merge_requests": enriched_mrs,
            "compliance_summary": {
                "change_management_active": len(merged_mrs) > 0,
                "approval_process_enabled": None if approval_rate is None else approval_rate > 0,
                "review_process_active": metrics["mrs_with_discussion"] > 0,
                "meets_minimum_review": None if approval_rate is None else approval_rate >= 80,
                "findings": findings,
            },
            "change_records": summarize_change_records(merged_mrs, settings),
            "undecided_changes": undecided,
            "change_record_settings": settings._asdict(),
            "api_failures": reader.failures,
            "retrieved_at": current_timestamp(),
        }
    except Exception as e:
        return {
            "status": "error",
            "message": error_text(e),
            "project_id": project_id,
            "retrieved_at": current_timestamp(),
        }


def sanitize_for_filename(value: str) -> str:
    sanitized = value.replace("/", "_").replace(" ", "_")
    return re.sub(r"[^a-zA-Z0-9_-]", "_", sanitized)


def read_settings() -> Settings:
    """Raises RuntimeError, naming the variable, for a value it can't use."""
    collect = os.environ.get("GITLAB_MR_COLLECT_CHANGE_RECORDS", "").strip().lower() or "true"
    if collect not in ("true", "false"):
        raise RuntimeError(f"GITLAB_MR_COLLECT_CHANGE_RECORDS must be true or false, not {collect!r}")
    max_chars = os.environ.get("GITLAB_MR_SECTION_MAX_CHARS", "").strip() or "2000"
    if not max_chars.isdigit() or int(max_chars) < 1:
        raise RuntimeError(f"GITLAB_MR_SECTION_MAX_CHARS must be a whole number above 0, not {max_chars!r}")
    undecided = os.environ.get("GITLAB_MR_UNDECIDED_AFTER_DAYS", "").strip() or "0"
    if not (undecided.isascii() and undecided.isdigit()) or int(undecided) > MAX_UNDECIDED_DAYS:
        raise RuntimeError(f"GITLAB_MR_UNDECIDED_AFTER_DAYS must be a whole number from 0 to {MAX_UNDECIDED_DAYS}, "
                           f"not {undecided!r}")
    return Settings(
        collect_change_records=collect == "true",
        classification_heading=os.environ.get("GITLAB_MR_CLASSIFICATION_HEADING", "").strip(),
        impact_analysis_heading=os.environ.get("GITLAB_MR_IMPACT_ANALYSIS_HEADING", "").strip(),
        emergency_checkbox=os.environ.get("GITLAB_MR_EMERGENCY_CHECKBOX", "").strip(),
        emergency_justification_heading=os.environ.get("GITLAB_MR_EMERGENCY_JUSTIFICATION_HEADING", "").strip(),
        post_approval_label=os.environ.get("GITLAB_MR_POST_APPROVAL_LABEL", "").strip(),
        section_max_chars=int(max_chars),
        emergency_notification_heading=os.environ.get("GITLAB_MR_EMERGENCY_NOTIFICATION_HEADING", "").strip(),
        emergency_notification_label=os.environ.get("GITLAB_MR_EMERGENCY_NOTIFICATION_LABEL", "").strip(),
        undecided_after_days=int(undecided),
    )


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    # Interim v0.x: fetcher loads .env itself. The framework's runner +
    # secret resolver will pass resolved values in and this block goes away.
    load_dotenv()

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    output_dir.mkdir(parents=True, exist_ok=True)

    try:
        gitlab_url = get_env("GITLAB_URL")
        api_token = get_env("GITLAB_API_TOKEN")
        project_id = get_env("GITLAB_PROJECT_ID")
        settings = read_settings()
    except RuntimeError as e:
        report_failure(str(e), "bad_config")
        return 1

    state = os.environ.get("GITLAB_MR_STATE", "merged")
    days_back = int(os.environ.get("GITLAB_MR_DAYS_BACK", "30"))
    max_results = int(os.environ.get("GITLAB_MR_MAX_RESULTS", "50"))

    result = get_merge_requests_summary(gitlab_url, api_token, project_id, state, days_back, max_results, settings)
    api_failures = result.pop("api_failures", [])

    result_with_metadata = {
        "metadata": {
            "project_id": project_id,
            "project_name": project_id.split("/")[-1] if "/" in project_id else project_id,
            "project_group": project_id.split("/")[0] if "/" in project_id else "unknown",
            "gitlab_url": gitlab_url,
            "scan_timestamp": current_timestamp(),
            "partial_failure": bool(api_failures),
            "api_failures": api_failures,
        },
        **result,
    }

    output_path = output_dir / f"gitlab_merge_request_summary_{sanitize_for_filename(project_id)}.json"
    with open(output_path, "w") as f:
        json.dump(result_with_metadata, f, indent=2, default=str)

    logger.info("Evidence saved to %s", output_path)
    # Last line on stderr wins: the runner reads its tail into the envelope's metadata.error.
    if result.get("status") != "success":
        reason = result.get("message", "unknown error")
        report_failure(reason)
        return 1
    if api_failures:
        first = api_failures[0]
        report_failure(
            f"{len(api_failures)} change-record read(s) failed; the first: {first['operation']}, {first['message']}",
            "partial_failure",
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
