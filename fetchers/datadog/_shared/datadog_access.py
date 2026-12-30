"""Reads, settings and dates shared by the fetchers of Datadog's own settings, people, keys and audit trail.

`Reads` runs a fetcher's calls and keeps the failure ledger: a read that fails returns None or a
list with `.error` set, never an empty list, and `finish` turns the ledger into the run's status.
"""

from __future__ import annotations

import os
import re
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

import requests
from datadog_paging import (
    PagedRecords,
    PagingError,
    ShortWalk,
    records_at,
    request_json,
    walk,
    with_paging_status,
)
from fetcher_status import error_text

PAGE_SIZE = 100  # Datadog's maximum for these lists
NEVER_EMPTY = "the list came back empty, and it always holds at least one record"

ADMIN_ROLE = "Datadog Admin Role"
MANAGED_ROLES = (ADMIN_ROLE, "Datadog Standard Role", "Datadog Read Only Role")

ORG_CONFIGS_PATH = "/api/v2/org_configs"
AUDIT_SEARCH_PATH = "/api/v2/audit/events/search"
NONE_LISTED = "none listed"
# The permission each read needs, from Datadog's API reference, which lists none for the organization settings.
PERMISSIONS = {
    ORG_CONFIGS_PATH: NONE_LISTED,
    AUDIT_SEARCH_PATH: "audit_logs_read",
    "/api/v1/org": "org_management",
    "/api/v2/ip_allowlist": "org_management",
    "/api/v2/domain_allowlist": "org_management",
    "/api/v2/api_keys": "api_keys_read",
    "/api/v2/application_keys": "org_app_keys_read",
    "/api/v2/personal_access_tokens": "org_app_keys_read",
    "/api/v2/users": "user_access_read",
    "/api/v2/roles": "user_access_read",
    "/api/v2/permissions": "user_access_read",
    "/api/v2/authn_mappings": "user_access_read",
}

# The shapes of a Datadog API key, application key or access token value, also inside a longer name.
SECRET_SHAPE = re.compile(r"[0-9a-f]{32,}|dd(?:app|pat|sat)_\w+", re.IGNORECASE)

# What `related` gives when the response leaves the relationship out. Datadog sends null for "none".
MISSING = object()


class SettingError(ValueError):
    """A setting holds a value the fetcher can't use."""


def int_setting(env: str, default: Optional[int], minimum: int, maximum: int) -> Optional[int]:
    raw = (os.environ.get(env) or "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise SettingError(f"{env} must be a whole number, got {raw!r}") from None
    if not minimum <= value <= maximum:
        raise SettingError(f"{env} must be from {minimum} to {maximum}, got {value}")
    return value


def bool_setting(env: str, default: bool) -> bool:
    raw = (os.environ.get(env) or "").strip().lower()
    if not raw:
        return default
    if raw in ("true", "1", "yes"):
        return True
    if raw in ("false", "0", "no"):
        return False
    raise SettingError(f"{env} must be true or false, got {raw!r}")


def list_setting(env: str) -> List[str]:
    """Comma-separated values, without blanks or repeats."""
    return list(dict.fromkeys(v.strip() for v in (os.environ.get(env) or "").split(",") if v.strip()))


def parse_time(value: Any) -> Optional[datetime]:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def days_since(value: Any, now: datetime) -> Optional[int]:
    """Whole days from an API timestamp to `now`; None when there is no readable timestamp."""
    then = parse_time(value)
    return None if then is None else (now - then).days


def without_keys(text: Any) -> Optional[str]:
    """Text a person typed, with anything shaped like a key value replaced."""
    return SECRET_SHAPE.sub("<withheld>", text) if isinstance(text, str) else None


def changed_within(attrs: Dict[str, Any], fields: Iterable[str], days: int, now: datetime) -> Optional[bool]:
    """Whether a date in `fields` is in the last `days`; None when one is missing or unreadable, not null."""
    ages = {f: days_since(attrs.get(f), now) for f in fields}
    if any(age is not None and age <= days for age in ages.values()):
        return True
    return None if any(age is None and attrs.get(f, MISSING) is not None for f, age in ages.items()) else False


def account_state(attrs: Dict[str, Any]) -> Optional[str]:
    """active, pending or disabled; None when Datadog's answer doesn't say."""
    status, disabled = str(attrs.get("status") or "").lower(), attrs.get("disabled")
    if disabled is True or status == "disabled":
        return "disabled"
    if status in ("active", "pending"):
        return status
    return "active" if disabled is False and not status else None


def count_true(values: Iterable[Any]) -> Optional[int]:
    """How many are true; None when any is unknown."""
    seen = list(values)
    return None if any(not isinstance(v, bool) for v in seen) else sum(seen)


def attributes(item: Dict[str, Any]) -> Dict[str, Any]:
    found = item.get("attributes")
    return found if isinstance(found, dict) else {}


def related(item: Dict[str, Any], name: str) -> Any:
    """`relationships.<name>.data`, or MISSING."""
    found = (item.get("relationships") or {}).get(name, MISSING)
    return found.get("data", MISSING) if isinstance(found, dict) else found


def related_id(item: Dict[str, Any], name: str) -> Optional[str]:
    """The id at `relationships.<name>.data`, or None."""
    data = related(item, name)
    return data.get("id") if isinstance(data, dict) else None


def related_ids(item: Dict[str, Any], name: str) -> Optional[List[str]]:
    """The ids at `relationships.<name>.data`; None when the response has no such list."""
    data = related(item, name)
    if not isinstance(data, list) or not all(isinstance(d, dict) and d.get("id") for d in data):
        return None
    return [d["id"] for d in data]


def datadog_404(error: Exception) -> bool:
    """A 404 in Datadog's own error format, so not a proxy's page."""
    response: Any = getattr(error, "response", None)
    if getattr(response, "status_code", None) != 404:
        return False
    try:
        body = response.json()
    except ValueError:
        return False
    return isinstance(body, dict) and isinstance(body.get("errors"), list)


def complete(records: Optional[PagedRecords]) -> bool:
    """True when the list was read to its end."""
    return records is not None and records.error is None


class Reads:
    """One run's calls to Datadog and the ledger of those that failed.

    `without` says, for a permission, which setting leaves out the reads that need it."""

    def __init__(self, base_url: str, headers: Dict[str, str], without: Optional[Dict[str, str]] = None) -> None:
        self.base_url, self.headers, self.without = base_url, headers, without or {}
        self.failures: List[Dict[str, Any]] = []
        self.codes: List[Optional[str]] = []
        self.absent: Set[str] = set()  # the operations whose 404 means that Datadog has no such record
        self.answered = 0

    def _record(self, error: PagingError, path: Optional[str] = None) -> None:
        entry = error.api_failure()
        entry["message"] = error_text(error.cause)
        if path and error.status_code == 403:
            entry["permission"] = PERMISSIONS[path]
        self.failures.append(entry)
        self.codes.append(error.code)

    def add_failure(self, operation: str, why: str) -> None:
        """A response that answered but didn't hold what the evidence needs."""
        self._record(PagingError(operation, "response", 0, [], ValueError(why)))

    def failure(self, operation: str) -> Optional[Dict[str, Any]]:
        return next((f for f in self.failures if f["operation"] == operation), None)

    def reason(self, operation: str) -> Optional[str]:
        """Why a read failed, for the evidence: `refused (403)`, or the error's type."""
        failure = self.failure(operation)
        if failure is None:
            return None
        if failure["status_code"] in (401, 403):
            return f"Datadog refused this read ({failure['status_code']})"
        if failure["type"] in ("ValueError", "ShortWalk"):
            return f"this read failed: {failure['message']}"
        return f"this read failed ({failure['status_code'] or failure['type']})"

    def one(self, operation: str, path: str, key: str, shape: type, *, method: str = "GET",
            body: Optional[Dict[str, Any]] = None, never_empty: bool = False,
            may_be_absent: bool = False) -> Optional[Dict[str, Any]]:
        """One response holding a `shape` at `key`, or None with an entry in the ledger.

        With `may_be_absent`, Datadog's 404 is an answer: None, with the operation in `absent` instead."""
        try:
            payload = request_json(method, f"{self.base_url}{path}", self.headers, body=body)
            found = payload.get(key) if isinstance(payload, dict) else None
            if not isinstance(found, shape):
                raise ValueError(f"expected {'a list' if shape is list else 'an object'} at {key}, "
                                 f"got {type(found).__name__}")
            if isinstance(found, list) and not all(isinstance(r, dict) for r in found):
                raise ValueError(f"a record in {key} is not an object")
            if never_empty and not found:
                raise ValueError(NEVER_EMPTY)
        except (requests.exceptions.RequestException, ValueError) as exc:
            if may_be_absent and datadog_404(exc):
                self.absent.add(operation)
                self.answered += 1
            else:
                self._record(PagingError(operation, "single request", 0, [], exc), path)
            return None
        self.answered += 1
        return payload

    def every(self, operation: str, path: str, *, never_empty: bool = False) -> Optional[PagedRecords]:
        """Every record of a page[number] list, once each; None when its first page failed.

        The list comes back with `.error` set when a later page failed, when it ended with fewer records
        than `meta.page.total_filtered_count` reports, or when records repeat and there is no such total."""
        last: Dict[str, Any] = {"page": 0, "total": None}
        seen: Set[str] = set()

        def fetch(page: int) -> Tuple[List[Dict[str, Any]], Optional[int]]:
            query = {"page[size]": PAGE_SIZE, "page[number]": page}
            payload = request_json("GET", f"{self.base_url}{path}", self.headers, params=query)
            data = records_at(payload, "data")
            if not all(isinstance(r, dict) and r.get("id") for r in data):
                raise ValueError("a record in data is not an object with an id")
            if never_empty and page == 0 and not data:
                raise ValueError(NEVER_EMPTY)
            new = {r["id"] for r in data} - seen
            seen.update(new)
            total = ((payload.get("meta") or {}).get("page") or {}).get("total_filtered_count")
            last.update(page=page, total=total if type(total) is int else last["total"])
            return data, (page + 1 if len(data) >= PAGE_SIZE and new else None)

        try:
            records = walk(operation, fetch, 0, lambda page: f"page {page}")
        except PagingError as exc:
            self._record(exc, path)
            return None
        unique = PagedRecords({r["id"]: r for r in records}.values())
        unique.error = records.error
        short = None
        if last["total"] is None and len(unique) < len(records):
            short = f"{len(records) - len(unique)} records came twice, with no total to show that none is missing"
        elif last["total"] is not None and len(unique) < last["total"]:
            short = f"the list ended with {len(unique)} of the {last['total']} records total_filtered_count reports"
        if unique.error is None and short:
            unique.error = PagingError(operation, f"page {last['page'] + 1}", last["page"] + 1, list(unique),
                                       ShortWalk(short))
        self.answered += 1
        if unique.error is not None:
            self._record(unique.error, path)
        return unique

    def search(self, operation: str, path: str, body: Dict[str, Any], page_size: int,
               keep: Callable[[Dict[str, Any]], Dict[str, Any]]) -> Optional[PagedRecords]:
        """Every event of a cursor search, cut down by `keep` as it is read; None when the first page failed.

        A page that Datadog marks as timed out or possibly partial is a failed page."""
        pages = {"read": 0}

        def fetch(cursor: str) -> Tuple[List[Dict[str, Any]], Optional[str]]:
            page = {"limit": page_size, **({"cursor": cursor} if cursor else {})}
            payload = request_json("POST", f"{self.base_url}{path}", self.headers, body={**body, "page": page})
            data = records_at(payload, "data")
            if not all(isinstance(event, dict) for event in data):
                raise ValueError("an event in data is not an object")
            meta = payload.get("meta") or {}
            if meta.get("status") == "timeout" or meta.get("warnings"):
                raise ValueError("Datadog marked this page as timed out or possibly partial")
            after = (meta.get("page") or {}).get("after")
            if after and after == cursor:
                raise ValueError("Datadog returned the same cursor twice")
            pages["read"] += 1
            return [keep(event) for event in data], (after if after and data else None)

        try:
            records = walk(operation, fetch, "", lambda _cursor: f"page {pages['read']}")
        except PagingError as exc:
            self._record(exc, path)
            return None
        self.answered += 1
        if records.error is not None:
            self._record(records.error, path)
        return records

    def refused(self) -> List[str]:
        """What to check after a 403: the permissions behind it, the key's scopes, and a setting that skips the read."""
        needed = list(dict.fromkeys(f["permission"] for f in self.failures if "permission" in f))
        named = [p for p in needed if p != NONE_LISTED]
        return [
            *([f"Datadog refused (403) reads that need {', '.join(named)}: check the role of the key's account, and "
               "the application key's scopes if it has any."] if named else []),
            *([f"Datadog refused (403) {ORG_CONFIGS_PATH}, for which it lists no permission: check whether the "
               "application key has scopes."] if NONE_LISTED in needed else []),
            *(self.without[p] for p in named if p in self.without),
        ]

    def finish(self, result: Dict[str, Any]) -> Dict[str, Any]:
        """Set the status from the ledger. The caller has already set the figures it can't know to null."""
        summary: Iterable[str] = result.get("summary") or {}
        result = with_paging_status(result, other_failures=self.failures, keep_summary=tuple(summary))
        if self.refused():  # first, because the status file cuts a long message
            result["message"] = " ".join([*self.refused(), result["message"]])
        if self.failures and not self.answered:
            result["status"] = "error"
            result["error_code"] = self.codes[0]
            result["metadata"]["partial_failure"] = False
        return result


def audit_event(reads: Reads, operation: str, since: str, until: str = "now", *,
                oldest: bool = False) -> Tuple[Optional[str], bool]:
    """(time of the newest, or oldest, audit event of any type in the window, whether Datadog answered).

    `(None, True)` is a search that found no event. It does not mean that Audit Trail is off."""
    body = {"filter": {"query": "*", "from": since, "to": until}, "sort": "timestamp" if oldest else "-timestamp",
            "page": {"limit": 1}}
    payload = reads.one(operation, AUDIT_SEARCH_PATH, "data", list, method="POST", body=body)
    if payload is None:
        return None, False
    meta = payload.get("meta") or {}
    at = attributes(payload["data"][0]).get("timestamp") if payload["data"] else None
    if meta.get("status") == "timeout" or meta.get("warnings"):
        reads.add_failure(operation, "Datadog marked this search as timed out or possibly partial")
    elif payload["data"] and parse_time(at) is None:
        reads.add_failure(operation, "the event came back without a readable time")
    else:
        return at, True
    return None, False


def event_older_than_7_days(reads: Reads, operation: str, now: datetime) -> Tuple[Optional[str], bool]:
    """The oldest audit event from 8 to 90 days ago, as `audit_event` gives it.

    With Audit Trail disabled Datadog keeps events for 7 days, so only an enabled trail holds one."""
    at, answered = audit_event(reads, operation, "now-90d", "now-8d", oldest=True)
    if at and (days_since(at, now) or 0) < 7:
        reads.add_failure(operation, "the event Datadog returned is not from the window asked for")
        return None, False
    return at, answered
