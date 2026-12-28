"""GitLab REST helpers: a GET that waits out a rate limit, and a reader of one project's issues and their lists."""

import json
import logging
import os
import re
import statistics
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Tuple
from urllib.parse import quote, urlparse

import requests
from dotenv import load_dotenv

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "_lib"))
from fetcher_status import error_text, report_failure  # noqa: E402

logger = logging.getLogger("gitlab_api")

RATE_LIMIT_RETRIES = 3
# The runner kills a fetcher at 600 seconds and its evidence is lost, so no per-issue call starts after this.
COLLECTION_BUDGET_SECONDS = 480
MAX_PAGES = 50
STATUS_CODES = {401: "auth_failed", 403: "not_authorized", 404: "not_authorized", 429: "rate_limited"}


def retry_after_seconds(response: requests.Response, attempt: int) -> float:
    """GitLab's Retry-After in seconds, else 5, 10, 20... when the header is absent or not a number."""
    try:
        return max(0.0, float(response.headers.get("Retry-After", "")))
    except ValueError:
        return 5.0 * 2 ** attempt


def http_get(
    url: str,
    headers: Dict[str, str],
    params: Optional[Dict[str, Any]] = None,
    deadline: Optional[float] = None,
    log: logging.Logger = logger,
) -> requests.Response:
    """GET, waiting out a 429 while the wait ends before `deadline`. The last 429 is returned, not raised."""
    for attempt in range(RATE_LIMIT_RETRIES + 1):
        response = requests.get(url, headers=headers, params=params, timeout=30)
        if response.status_code != 429 or attempt == RATE_LIMIT_RETRIES or deadline is None:
            break
        wait = retry_after_seconds(response, attempt)
        if time.monotonic() + wait >= deadline:
            break
        log.warning("GitLab rate limit reached; retrying in %.0fs", wait)
        time.sleep(wait)
    return response


# --- settings -------------------------------------------------------------------


def env_list(name: str, default: str = "") -> List[str]:
    """A comma-separated setting as a list, without empty items."""
    return [item.strip() for item in os.environ.get(name, default).split(",") if item.strip()]


def env_int(name: str, default: int) -> int:
    """A whole-number setting above 0. Raises RuntimeError, naming the variable, for a value it can't use."""
    value = os.environ.get(name, "").strip() or str(default)
    if not value.isdigit() or int(value) < 1:
        raise RuntimeError(f"{name} must be a whole number above 0, not {value!r}")
    return int(value)


# --- dates ----------------------------------------------------------------------


def current_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_datetime(value: Optional[str]) -> Optional[datetime]:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")) if value else None
    except ValueError:
        return None


def days_between(start: Optional[str], end: Optional[str]) -> Optional[float]:
    first, last = parse_datetime(start), parse_datetime(end)
    return round((last - first).total_seconds() / 86400, 2) if first and last else None


def median_days(values: List[Optional[float]]) -> Optional[float]:
    known = [v for v in values if v is not None]
    return round(statistics.median(known), 2) if known else None


# --- records --------------------------------------------------------------------


def project_path(web_url: Optional[str], base_path: str) -> Optional[str]:
    """The project path in an issue or merge request URL, without the instance's relative URL root."""
    path = urlparse(web_url or "").path.partition("/-/")[0] if "/-/" in (web_url or "") else ""
    if base_path and path.startswith(base_path + "/"):
        path = path[len(base_path):]
    return path.strip("/") or None


def has_label(labels: Optional[List[str]], name: str) -> bool:
    """GitLab label names are unique without regard to case."""
    return bool(name) and name.lower() in {label.lower() for label in labels or []}


def username(user: Optional[Dict[str, Any]]) -> Optional[str]:
    return (user or {}).get("username")


def issue_record(issue: Dict[str, Any]) -> Dict[str, Any]:
    """The issue's own fields. Its description and comments are not kept."""
    return {
        "iid": issue.get("iid"),
        "web_url": issue.get("web_url"),
        "title": issue.get("title"),
        "state": issue.get("state"),
        "issue_type": issue.get("issue_type"),
        "confidential": issue.get("confidential"),
        "author": username(issue.get("author")),
        "assignees": [username(a) for a in issue.get("assignees") or []],
        "created_at": issue.get("created_at"),
        "closed_at": issue.get("closed_at"),
        "closed_by": username(issue.get("closed_by")),
        "labels": list(issue.get("labels") or []),
        "note_count": issue.get("user_notes_count"),
        "days_to_close": days_between(issue.get("created_at"), issue.get("closed_at")),
    }


def add_in_place(events: List[Dict[str, Any]], label: str) -> Optional[Dict[str, Any]]:
    """The add event of `label` that is still in place after `events`, or None when the last one removed it.
    `events` are in date order. A later add replaces an earlier one only after a remove."""
    in_place: Optional[Dict[str, Any]] = None
    for e in events:
        if not e["label"] or e["label"].lower() != label.lower():
            continue
        if e["action"] == "remove":
            in_place = None
        elif e["action"] == "add" and in_place is None:
            in_place = e
    return in_place


def approval(
    events: Optional[List[Dict[str, Any]]], closed_at: Optional[str], label: str, labels_now: List[str]
) -> Tuple[Dict[str, Any], Optional[str]]:
    """The approval fields and, when the approval is unknown, the reason. The add and remove events of the approval
    label are replayed in order. The approval is the add event that was in place at the close, or now for an open
    ticket. When the label was not in place at the close, approved_before_close is false, and approved_at is the add
    after the close that is in place now, or null. approved_before_close is null for an open ticket. All are null
    when no approval label is set or the label events could not be read."""
    nulls = {"approved_at": None, "approved_by": None, "approved_before_close": None}
    if not label or events is None:
        return nulls, None
    mine = [e for e in events if e["label"] and e["label"].lower() == label.lower()]
    now = add_in_place(mine, label)
    if closed_at:
        closed, dates = parse_datetime(closed_at), [parse_datetime(e["created_at"]) for e in mine]
        if not closed or None in dates:
            return nulls, "approval_date_not_read"
        at_close = add_in_place([e for e, at in zip(mine, dates) if at <= closed], label)
    else:
        at_close = None
    if not at_close and not now and has_label(labels_now, label):
        # The ticket has the label, but no event adds it (a label renamed since, for example): when it was added, and
        # by whom, is not known.
        return nulls, "approval_event_missing"
    approval_event = at_close or now or {}
    return {"approved_at": approval_event.get("created_at"), "approved_by": approval_event.get("user"),
            "approved_before_close": bool(at_close) if closed_at else None}, None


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


def labels_added(events: List[Dict[str, Any]], labels: List[str]) -> List[Dict[str, Any]]:
    """Each label on the issue now, with its latest add event: when it was added and by whom."""
    latest = {e["label"].lower(): e for e in events if e["action"] == "add" and e["label"]}
    return [
        {"name": name, "added_at": latest.get(name.lower(), {}).get("created_at"),
         "added_by": latest.get(name.lower(), {}).get("user")}
        for name in labels
    ]


def state_counts(records: List[Dict[str, Any]]) -> Dict[str, int]:
    return {
        "total": len(records),
        "open": sum(1 for r in records if r["state"] == "opened"),
        "closed": sum(1 for r in records if r["state"] == "closed"),
    }


# --- reading --------------------------------------------------------------------


class ListFailed(Exception):
    """The issues list could not be read, so the run has no records."""

    def __init__(self, failure: Dict[str, str], code: Optional[str]) -> None:
        super().__init__(failure["message"])
        self.failure, self.code = failure, code


class IssueReader:
    """Reads one project's issues and the lists of each issue, and keeps a ledger of failed reads."""

    def __init__(self, gitlab_url: str, api_token: str, project_id: str) -> None:
        self.project_url = f"{gitlab_url.rstrip('/')}/api/v4/projects/{quote(project_id, safe='')}"
        self.base_path = urlparse(gitlab_url).path.rstrip("/")
        self.headers = {"PRIVATE-TOKEN": api_token}
        self.deadline = time.monotonic() + COLLECTION_BUDGET_SECONDS
        self.failures: List[Dict[str, str]] = []
        self.out_of_time = False

    def fail(self, operation: str, kind: str, message: str) -> None:
        self.failures.append({"operation": operation, "type": kind, "message": message})

    def list_issues(
        self, queries: List[Dict[str, str]], days_back: int, max_results: int
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """The issues that any query matches, updated in the last `days_back` days, newest update first, each once.
        One query per label, because GitLab's labels filter needs every label it names. True when more issues
        matched than `max_results`. Raises ListFailed when a page can't be read."""
        updated_after = (datetime.now(timezone.utc) - timedelta(days=days_back)).strftime("%Y-%m-%dT%H:%M:%SZ")
        by_iid: Dict[Any, Dict[str, Any]] = {}
        truncated = False
        for query in queries:
            params: Dict[str, Any] = {"state": "all", "updated_after": updated_after, "order_by": "updated_at",
                                      "sort": "desc", "per_page": 100, **query}
            read, page = 0, 1
            while page:
                params["page"] = page
                operation = "list issues" + "".join(f" {k}={v}" for k, v in query.items())
                try:
                    response = http_get(f"{self.project_url}/issues", self.headers, dict(params), self.deadline)
                except requests.exceptions.RequestException as e:
                    raise ListFailed({"operation": operation, "type": type(e).__name__, "message": error_text(e)},
                                     "target_unreachable") from e
                body = self._list_body(response, operation, f"page {page}")
                if body is None:
                    raise ListFailed(self.failures.pop(), STATUS_CODES.get(response.status_code))
                for issue in body:
                    if read == max_results:
                        truncated = True
                        break
                    read += 1
                    by_iid.setdefault(issue.get("iid"), issue)
                next_page = response.headers.get("x-next-page") or response.headers.get("X-Next-Page")
                if read == max_results and next_page:
                    truncated = True
                page = int(next_page) if next_page and read < max_results else 0
        issues = sorted(by_iid.values(), key=lambda i: i.get("updated_at") or "", reverse=True)
        return issues[:max_results], truncated or len(issues) > max_results

    def _list_body(self, response: requests.Response, operation: str, ref: str) -> Optional[List[Dict[str, Any]]]:
        """The response's list of objects, or None with a ledger entry."""
        if response.status_code != 200:
            self.fail(operation, "HTTPError", f"{ref}: {response.status_code} {response.text[:200]}")
            return None
        try:
            body = response.json()
        except ValueError as e:
            self.fail(operation, "ValueError", f"{ref}: {e}")
            return None
        if not isinstance(body, list) or not all(isinstance(item, dict) for item in body):
            self.fail(operation, "TypeError", f"{ref}: expected a list of objects")
            return None
        return body

    def read_list(self, iid: Any, resource: str) -> Optional[List[Dict[str, Any]]]:
        """Every page of issues/:iid/<resource>. None, with a ledger entry, when a page can't be read."""
        return self._read_pages(f"{self.project_url}/issues/{iid}/{resource}", f"list issue {resource}",
                                f"#{iid}", resource)

    def missing_labels(self, names: List[str], exact: bool = False) -> Optional[List[str]]:
        """The names in `names` that no label of the project or its groups has, without regard to case unless `exact`.
        None, with a ledger entry, when the labels can't be read."""
        labels = self._read_pages(f"{self.project_url}/labels", "list labels", "project", "labels",
                                  {"include_ancestor_groups": "true"})
        if labels is None:
            return None
        existing = [label.get("name") for label in labels]
        return [name for name in dict.fromkeys(names)
                if not (name in existing if exact else has_label(existing, name))]

    def check_labels(self, names: List[str], exact: bool = False) -> None:
        """Records a LabelNotFound failure for each configured label that does not exist. A misspelt label matches no
        issue, and then its count is 0 with no other sign of the mistake. Use `exact` for a label that the issues list
        is filtered by: GitLab compares that one with regard to case."""
        missing = self.missing_labels(names, exact) if names else []
        for name in missing or []:
            self.fail("check labels", "LabelNotFound",
                      f"no label named {name!r} in the project or its groups; check the spelling"
                      + (" and the upper and lower case letters" if exact else ""))

    def _read_pages(
        self, url: str, operation: str, ref: str, resource: str, params: Optional[Dict[str, Any]] = None
    ) -> Optional[List[Dict[str, Any]]]:
        """Every page of a list. None, with a ledger entry, when a page can't be read."""
        items: List[Dict[str, Any]] = []
        page = 1
        while True:
            if time.monotonic() >= self.deadline:
                if not self.out_of_time:  # one entry covers every read skipped from here on
                    self.out_of_time = True
                    self.fail("read issue lists", "TimeBudgetExceeded",
                              f"stopped at {ref} {resource} after {COLLECTION_BUDGET_SECONDS} seconds; "
                              "lower max_results or days_back")
                return None
            if page > MAX_PAGES:
                self.fail(operation, "PageLimitExceeded", f"{ref} has more than {MAX_PAGES} pages of {resource}")
                return None
            try:
                response = http_get(url, self.headers, {**(params or {}), "per_page": 100, "page": page},
                                    self.deadline)
            except requests.exceptions.RequestException as e:
                self.fail(operation, type(e).__name__, f"{ref}: {error_text(e)}")
                return None
            body = self._list_body(response, operation, ref)
            if body is None:
                return None
            items.extend(body)
            next_page = response.headers.get("x-next-page") or response.headers.get("X-Next-Page")
            if not next_page:
                return items
            page = int(next_page)

    def label_events(self, iid: Any) -> Optional[List[Dict[str, Any]]]:
        """Each label added to or removed from the issue, oldest first. A deleted label has a null name."""
        events = self.read_list(iid, "resource_label_events")
        if events is None:
            return None
        return [
            {"label": (e.get("label") or {}).get("name"), "action": e.get("action"),
             "user": username(e.get("user")), "created_at": e.get("created_at")}
            for e in sorted(events, key=lambda e: e.get("created_at") or "")
        ]

    def linked_issues(self, iid: Any) -> Optional[List[Dict[str, Any]]]:
        """The issues linked to the issue. Their descriptions are not kept."""
        links = self.read_list(iid, "links")
        if links is None:
            return None
        return [
            {"project_path": project_path(link.get("web_url"), self.base_path), "iid": link.get("iid"),
             "title": link.get("title"), "state": link.get("state"), "labels": list(link.get("labels") or []),
             "link_type": link.get("link_type"), "due_date": link.get("due_date"), "closed_at": link.get("closed_at")}
            for link in links
        ]

    def closing_merge_requests(self, iid: Any) -> Optional[List[Dict[str, Any]]]:
        """The merge requests that close the issue when they merge."""
        mrs = self.read_list(iid, "closed_by")
        if mrs is None:
            return None
        return [
            {"project_path": project_path(mr.get("web_url"), self.base_path), "iid": mr.get("iid"),
             "state": mr.get("state"), "merged_at": mr.get("merged_at")}
            for mr in mrs
        ]


# --- the run --------------------------------------------------------------------


def sanitize_for_filename(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_-]", "_", value.replace("/", "_").replace(" ", "_"))


def get_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"Missing required env var: {name}")
    return value


def run_issue_fetcher(
    name: str,
    records_key: str,
    read_settings: Callable[[], NamedTuple],
    collect: Callable[[IssueReader, Any], Tuple[List[Dict[str, Any]], Dict[str, Any]]],
) -> int:
    """Reads the settings, collects, and writes the evidence. `collect` returns the records and the summary, and
    raises ListFailed when the issues list can't be read: then the records and summary are null."""
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(name)s %(message)s")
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

    reader = IssueReader(gitlab_url, api_token, project_id)
    end = datetime.now(timezone.utc)
    code: Optional[str] = None
    try:
        records, summary = collect(reader, settings)
        status: Dict[str, Any] = {"status": "success"}
    except ListFailed as e:
        reader.failures.insert(0, e.failure)
        records, summary, code = None, None, e.code
        status = {"status": "error", "message": f"{e.failure['operation']}: {e.failure['message']}"}

    evidence = {
        "metadata": {
            "project_id": project_id,
            "gitlab_url": gitlab_url,
            "scan_timestamp": current_timestamp(),
            "partial_failure": bool(reader.failures),
            "api_failures": reader.failures,
        },
        **status,
        "project_id": project_id,
        "date_range": {
            "start": (end - timedelta(days=settings.days_back)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "end": end.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "days": settings.days_back,
        },
        "settings": settings._asdict(),
        "summary": summary,
        records_key: records,
        "retrieved_at": current_timestamp(),
    }
    output_path = output_dir / f"{name}_{sanitize_for_filename(project_id)}.json"
    output_path.write_text(json.dumps(evidence, indent=2, default=str))
    logging.getLogger(name).info("Evidence saved to %s", output_path)
    # Last line on stderr wins: the runner reads its tail into the envelope's metadata.error.
    if records is None:
        report_failure(status["message"], code)
        return 1
    if reader.failures:
        first = reader.failures[0]
        report_failure(f"{len(reader.failures)} read(s) failed; the first: {first['operation']}, {first['message']}",
                       "partial_failure")
        return 1
    return 0
