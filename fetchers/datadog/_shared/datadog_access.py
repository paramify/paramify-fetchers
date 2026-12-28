"""Reads, settings and dates shared by the fetchers of Datadog's own settings, people, keys and audit trail.

`Reads` runs a fetcher's calls and keeps the failure ledger: a read that fails returns None or a
list with `.error` set, never an empty list, and `finish` turns the ledger into the run's status.
"""

from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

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

ADMIN_ROLE = "Datadog Admin Role"
MANAGED_ROLES = (ADMIN_ROLE, "Datadog Standard Role", "Datadog Read Only Role")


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


def count_true(values: Iterable[Any]) -> Optional[int]:
    """How many are true; None when any is unknown."""
    seen = list(values)
    return None if any(not isinstance(v, bool) for v in seen) else sum(seen)


def attributes(item: Dict[str, Any]) -> Dict[str, Any]:
    found = item.get("attributes")
    return found if isinstance(found, dict) else {}


def related_id(item: Dict[str, Any], name: str) -> Optional[str]:
    """The id at `relationships.<name>.data`, or None."""
    data = ((item.get("relationships") or {}).get(name) or {}).get("data")
    return data.get("id") if isinstance(data, dict) else None


def related_ids(item: Dict[str, Any], name: str) -> Optional[List[str]]:
    """The ids at `relationships.<name>.data`; None when the response has no such list."""
    data = ((item.get("relationships") or {}).get(name) or {}).get("data")
    if not isinstance(data, list):
        return None
    return [d["id"] for d in data if isinstance(d, dict) and d.get("id")]


def complete(records: Optional[PagedRecords]) -> bool:
    """True when the list was read to its end."""
    return records is not None and records.error is None


class Reads:
    """One run's calls to Datadog and the ledger of those that failed."""

    def __init__(self, base_url: str, headers: Dict[str, str]) -> None:
        self.base_url, self.headers = base_url, headers
        self.failures: List[Dict[str, Any]] = []
        self.codes: List[Optional[str]] = []
        self.answered = 0

    def _record(self, error: PagingError) -> None:
        entry = error.api_failure()
        entry["message"] = error_text(error.cause)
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
        return f"this read failed ({failure['status_code'] or failure['type']})"

    def one(self, operation: str, path: str, key: str, shape: type, *, method: str = "GET",
            body: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
        """One response holding a `shape` at `key`, or None with an entry in the ledger."""
        try:
            payload = request_json(method, f"{self.base_url}{path}", self.headers, body=body)
            found = payload.get(key) if isinstance(payload, dict) else None
            if not isinstance(found, shape):
                raise ValueError(f"expected {'a list' if shape is list else 'an object'} at {key}, "
                                 f"got {type(found).__name__}")
        except (requests.exceptions.RequestException, ValueError) as exc:
            self._record(PagingError(operation, "single request", 0, [], exc))
            return None
        self.answered += 1
        return payload

    def every(self, operation: str, path: str, params: Optional[Dict[str, Any]] = None) -> Optional[PagedRecords]:
        """Every record of a page[number] list, once each; None when its first page failed.

        The list comes back with `.error` set when a later page failed or when it ended with fewer
        records than `meta.page.total_filtered_count` reports."""
        last: Dict[str, Any] = {"page": 0, "total": None}

        def fetch(page: int) -> Tuple[List[Dict[str, Any]], Optional[int]]:
            query = {**(params or {}), "page[size]": PAGE_SIZE, "page[number]": page}
            payload = request_json("GET", f"{self.base_url}{path}", self.headers, params=query)
            data = records_at(payload, "data")
            if not all(isinstance(r, dict) for r in data):
                raise ValueError("a record in data is not an object")
            total = ((payload.get("meta") or {}).get("page") or {}).get("total_filtered_count")
            last.update(page=page, total=total if type(total) is int else last["total"])
            return data, (page + 1 if len(data) >= PAGE_SIZE else None)

        try:
            records = walk(operation, fetch, 0, lambda page: f"page {page}")
        except PagingError as exc:
            self._record(exc)
            return None
        unique = PagedRecords({(r.get("id") or f"#{i}"): r for i, r in enumerate(records)}.values())
        unique.error = records.error
        if unique.error is None and last["total"] is not None and len(unique) < last["total"]:
            unique.error = PagingError(operation, f"page {last['page'] + 1}", last["page"] + 1, list(unique), ShortWalk(
                f"the list ended with {len(unique)} of the {last['total']} records total_filtered_count reports"))
        self.answered += 1
        if unique.error is not None:
            self._record(unique.error)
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
            self._record(exc)
            return None
        self.answered += 1
        if records.error is not None:
            self._record(records.error)
        return records

    def finish(self, result: Dict[str, Any]) -> Dict[str, Any]:
        """Set the status from the ledger. The caller has already set the figures it can't know to null."""
        summary: Iterable[str] = result.get("summary") or {}
        result = with_paging_status(result, other_failures=self.failures, keep_summary=tuple(summary))
        if self.failures and not self.answered:
            result["status"] = "error"
            result["error_code"] = self.codes[0]
            result["metadata"]["partial_failure"] = False
        return result


AUDIT_SEARCH_PATH = "/api/v2/audit/events/search"


def latest_audit_event(reads: Reads, operation: str, since: str) -> Tuple[Optional[str], bool]:
    """(timestamp of the newest audit event of any type since `since`, whether Datadog answered).

    `(None, True)` is a search that found no event. It does not mean that Audit Trail is off."""
    body = {"filter": {"query": "*", "from": since, "to": "now"}, "sort": "-timestamp", "page": {"limit": 1}}
    payload = reads.one(operation, AUDIT_SEARCH_PATH, "data", list, method="POST", body=body)
    if payload is None:
        return None, False
    if payload["data"]:
        return attributes(payload["data"][0]).get("timestamp"), True
    if (payload.get("meta") or {}).get("status") == "timeout":
        reads.add_failure(operation, "the search timed out before it found an event")
        return None, False
    return None, True
