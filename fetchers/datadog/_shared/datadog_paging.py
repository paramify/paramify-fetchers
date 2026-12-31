"""Paging for the Datadog fetchers, in one place.

Import it from a fetcher the same way as the other categories' `_shared` code:

    sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
    from datadog_paging import PagingError, paginate_page_number  # noqa: E402

The rule this module enforces: a failed request never ends a walk quietly.

- A request error on the FIRST page raises `PagingError` with nothing
  collected. The fetcher reports that as a failure, so a 401 or 403 can never
  read as "no monitors" or "no hosts".
- A request error on a LATER page does not raise. The walk returns the records
  it has, as a `PagedRecords` list whose `.error` holds the `PagingError` (the
  page reached, the pages completed and the cause). The fetcher passes the list
  to `with_paging_status`, which marks the evidence `partial_failure`, never
  `success`.
- A 200 page whose record list is missing or null is a failed page, on either
  rule above. An empty list is "none"; a missing list means the response didn't
  have the shape the fetcher reads (an error body sent with a 200, a proxy page,
  a renamed field), so it can't say "none". `records_at` reads the list, for a
  walk's pages and for a fetcher's single reads alike.

A 429 (rate limited) is retried: the helper waits for the number of seconds in
the `X-RateLimit-Reset` header (at most `MAX_RATE_LIMIT_WAIT`), up to
`RATE_LIMIT_RETRIES` times, before it raises.

A walk that ends with fewer records than the API says match is incomplete too.
`paginate_offset` with `total_key` (the hosts API's `total_matching`) reads that
count from every page. If the walk ends short of the count the last page gave,
with no request error, the list comes back with `.error` set (cause `ShortWalk`),
exactly like a failed later page: it names the offset where the missing records
begin, and counts the pages read. A walk that ends with more records than the
count is not checked. With `dedupe_keys`, a record read twice (offset paging on
a list that shifts between pages) is dropped first, so the check counts unique
records and a repeat can't hide a record the walk skipped.

When a walk stops early, `with_paging_status` also sets the summary figures to
null (all but the ones the fetcher names in `keep_summary`, such as the
lookback window). A count built from an incomplete list is a lower bound, not
a total, and a validator must not read it as complete. The records collected
stay in `data`.

A 403 or 404 that means "this product is not enabled" (Cloud SIEM, for
example) is the fetcher's call to make, on the first page only. It reads
`PagingError.status_code` and decides; this module treats every error the same.

Pagination schemes, as the Datadog API reference documents them:

- `paginate_page_number`: `page[size]` + `page[number]` (service definitions,
  security rules). Pages are counted from 0. The walk stops on an empty page or
  a page shorter than the page size. The monitors fetcher has its own fetch
  step, by the last id read.
- `paginate_offset`: `page[size]` + `page[offset]` (incidents) and
  `count` + `start` (hosts). The offset moves by the number of records
  returned. The walk stops on an empty or short page; with `total_key`, it
  then checks the records read against the reported count.
- `paginate_cursor`: a POST body with `page.limit` + `page.cursor`, with the
  next cursor read from `meta.page.after` (security signals search). The walk
  stops when the cursor is absent or a page is empty.
"""

from __future__ import annotations

import logging
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "_lib"))
from fetcher_status import error_text  # noqa: E402

logger = logging.getLogger("datadog_paging")

DEFAULT_TIMEOUT = 30
# A guard against a server that ignores the paging parameters and returns the
# same full page forever. 10,000 pages of 100 is a million records, far above
# any real estate; reaching it is reported as a partial failure, not success.
MAX_PAGES = 10_000

# A 429 is retried this many times. Each wait is the X-RateLimit-Reset header
# (seconds until the limit resets), or a short backoff when it is absent, and
# never more than MAX_RATE_LIMIT_WAIT seconds.
RATE_LIMIT_RETRIES = 3
MAX_RATE_LIMIT_WAIT = 60.0

# `report_failure` codes (fetchers/_lib/fetcher_status.py) for a failed request.
_HTTP_CODES = {401: "auth_failed", 403: "not_authorized", 429: "rate_limited"}

Records = List[Dict[str, Any]]
# One page request: takes the paging state, returns the page's records and the
# next state, or None when this was the last page.
PageFetch = Callable[[Any], Tuple[Records, Any]]


class PagingError(Exception):
    """A page request failed. Carries where the walk stopped and what it had."""

    def __init__(
        self,
        operation: str,
        page: str,
        pages_completed: int,
        records: Records,
        cause: BaseException,
    ) -> None:
        self.operation = operation
        self.page = page
        self.pages_completed = pages_completed
        self.records = records
        self.cause = cause
        response = getattr(cause, "response", None)
        self.status_code: Optional[int] = getattr(response, "status_code", None)
        reason = error_text(cause)
        if reason == str(cause):  # otherwise error_text has named the type
            reason = f"{type(cause).__name__}: {reason}"
        super().__init__(
            f"{operation} failed at {page} after {pages_completed} complete "
            f"page(s) and {len(records)} record(s): {reason}"
        )

    @property
    def code(self) -> Optional[str]:
        """The `report_failure` code that fits the cause, if one does."""
        if self.status_code in _HTTP_CODES:
            return _HTTP_CODES[self.status_code]
        if isinstance(self.cause, (requests.exceptions.ConnectionError, requests.exceptions.Timeout)):
            return "target_unreachable"
        return None

    def api_failure(self) -> Dict[str, Any]:
        """One `api_failures[]` entry, in the contract's shape."""
        return {
            "operation": self.operation,
            "type": type(self.cause).__name__,
            "message": error_text(self.cause),
            "status_code": self.status_code,
            "page": self.page,
            "pages_completed": self.pages_completed,
        }


class ShortWalk(Exception):
    """A walk ended, with no request error, before it read every record the API counted."""


class PagedRecords(List[Dict[str, Any]]):
    """The records a walk collected. `.error` is set when the walk stopped early."""

    error: Optional[PagingError] = None


def request_json(
    method: str,
    url: str,
    headers: Dict[str, str],
    *,
    params: Optional[Dict[str, Any]] = None,
    body: Optional[Dict[str, Any]] = None,
    timeout: int = DEFAULT_TIMEOUT,
) -> Any:
    """One request. Raises on a transport error, an HTTP error or a body that is not JSON.

    A 429 is retried up to RATE_LIMIT_RETRIES times (see `rate_limit_wait`);
    the last 429 raises like any other HTTP error.
    """
    attempt = 0
    while True:
        response = requests.request(method, url, headers=headers, params=params, json=body, timeout=timeout)
        if response.status_code == 429 and attempt < RATE_LIMIT_RETRIES:
            wait = rate_limit_wait(response, attempt)
            logger.warning("%s %s: rate limited (429), retry %d in %.0fs", method, url, attempt + 1, wait)
            time.sleep(wait)
            attempt += 1
            continue
        response.raise_for_status()
        return response.json()


def rate_limit_wait(response: Any, attempt: int) -> float:
    """Seconds to wait before retrying a 429.

    Datadog sends `X-RateLimit-Reset`, the seconds until the limit resets. With
    no usable header the wait is 2, 4, 8... seconds. Never more than
    MAX_RATE_LIMIT_WAIT.
    """
    headers = getattr(response, "headers", None) or {}
    raw = headers.get("X-RateLimit-Reset")
    wait = float(2 ** (attempt + 1))
    if raw is not None:
        try:
            wait = float(raw)
        except (TypeError, ValueError):
            pass
    return min(max(wait, 1.0), MAX_RATE_LIMIT_WAIT)


def walk(operation: str, fetch: PageFetch, start: Any, describe: Callable[[Any], str]) -> PagedRecords:
    """Follow pages from `start` until `fetch` says there are no more.

    Raises `PagingError` if the first page fails. A later failure stops the walk
    and is returned on `.error` with the records collected so far.
    """
    records = PagedRecords()
    state: Any = start
    pages = 0
    while state is not None:
        if pages >= MAX_PAGES:
            records.error = PagingError(
                operation, describe(state), pages, list(records),
                RuntimeError(f"stopped after {MAX_PAGES} pages; the server may be ignoring the paging parameters"),
            )
            break
        try:
            page_records, next_state = fetch(state)
        except (requests.exceptions.RequestException, ValueError) as exc:
            error = PagingError(operation, describe(state), pages, list(records), exc)
            if pages == 0:
                raise error from exc
            logger.warning("%s", error)
            records.error = error
            break
        records.extend(page_records)
        pages += 1
        state = next_state
    return records


def records_at(payload: Any, key: Optional[str]) -> Records:
    """The record list from a response body: `payload[key]`, or the body itself when key is None.

    Raises ValueError, so a walk treats the page as failed, when the list is missing or null: an
    empty list is "no records", a missing one is a response without the shape the fetcher reads."""
    found = payload if key is None else (payload.get(key) if isinstance(payload, dict) else None)
    if found is None:
        raise ValueError(f"no list at {key}: the key is missing or null" if key else "no list: the response body is null")
    if not isinstance(found, list):
        raise ValueError(f"expected a list at {key or 'the response body'}, got {type(found).__name__}")
    return found


def _count_at(payload: Any, key: str) -> int:
    """The record count a page reports at `payload[key]`. Raises ValueError, a failed page, when
    the count is missing or not an integer: the walk can't be checked against it."""
    found = payload.get(key) if isinstance(payload, dict) else None
    if not isinstance(found, int) or isinstance(found, bool):
        raise ValueError(f"no integer count at {key}: got {found!r}")
    return found


def paginate_page_number(
    url: str,
    headers: Dict[str, str],
    *,
    operation: str,
    page_size: int,
    size_param: str = "page[size]",
    number_param: str = "page[number]",
    records_key: Optional[str] = "data",
    params: Optional[Dict[str, Any]] = None,
    timeout: int = DEFAULT_TIMEOUT,
) -> PagedRecords:
    """Pages counted from 0. Stops on an empty page or one shorter than `page_size`."""

    def fetch(page: int) -> Tuple[Records, Optional[int]]:
        query = dict(params or {})
        query[size_param] = page_size
        query[number_param] = page
        data = records_at(request_json("GET", url, headers, params=query, timeout=timeout), records_key)
        return data, (page + 1 if len(data) >= page_size else None)

    return walk(operation, fetch, 0, lambda page: f"page {page}")


def paginate_offset(
    url: str,
    headers: Dict[str, str],
    *,
    operation: str,
    page_size: int,
    size_param: str = "page[size]",
    offset_param: str = "page[offset]",
    records_key: Optional[str] = "data",
    total_key: Optional[str] = None,
    dedupe_keys: Sequence[str] = (),
    params: Optional[Dict[str, Any]] = None,
    timeout: int = DEFAULT_TIMEOUT,
) -> PagedRecords:
    """Offsets from 0, moved by the records returned. Stops on an empty or short page.

    With `dedupe_keys`, a record whose identity (see `_drop_repeats`) was already read is dropped
    once the walk ends. With `total_key`, every page must carry an integer count there (a page
    without one is a failed page), and a walk that ends with fewer (unique) records than the last
    page's count, with no request error, returns with `.error` set to a `ShortWalk` `PagingError`
    naming the next offset, as a failed request names the page it didn't read."""
    last: Dict[str, Any] = {"next": 0, "pages": 0, "total": None}

    def describe(offset: int) -> str:
        return f"{offset_param}={offset}"

    def fetch(offset: int) -> Tuple[Records, Optional[int]]:
        query = dict(params or {})
        query[size_param] = page_size
        query[offset_param] = offset
        payload = request_json("GET", url, headers, params=query, timeout=timeout)
        data = records_at(payload, records_key)
        if total_key is not None:
            last["total"] = _count_at(payload, total_key)
        last["next"], last["pages"] = offset + len(data), last["pages"] + 1
        return data, (offset + len(data) if len(data) >= page_size else None)

    records, repeats = _drop_repeats(walk(operation, fetch, 0, describe), dedupe_keys)
    total = last["total"]
    if records.error is None and total is not None and len(records) < total:
        why = (f"{repeats} record(s) read twice were dropped, so the list moved between pages" if repeats
               else "a page came back short with no error")
        records.error = PagingError(
            operation, describe(last["next"]), last["pages"], list(records),
            ShortWalk(f"the walk ended with {len(records)} of the {total} records {total_key} reports; {why}"),
        )
        logger.warning("%s", records.error)
    return records


def _is_id(value: Any) -> bool:
    """An integer or a non-empty string: a blank or a bool can't tell two records apart."""
    return (isinstance(value, int) and not isinstance(value, bool)) or (isinstance(value, str) and value != "")


def _drop_repeats(records: PagedRecords, keys: Sequence[str]) -> Tuple[PagedRecords, int]:
    """`records` without the later reads of a record already read, and how many were dropped.

    A record's identity is its first of `keys` holding a non-empty string or an integer (not a bool);
    a record with none is always kept, since nothing shows it is a repeat. With no `keys`, nothing is
    dropped."""
    if not keys:
        return records, 0
    unique = PagedRecords()
    unique.error = records.error
    seen: set[Tuple[str, Any]] = set()
    for record in records:
        identity = next(((k, record[k]) for k in keys if isinstance(record, dict) and _is_id(record.get(k))), None)
        if identity is not None:
            if identity in seen:
                continue
            seen.add(identity)
        unique.append(record)
    repeats = len(records) - len(unique)
    if repeats:
        logger.warning("dropped %d record(s) read twice; the list moved between pages", repeats)
    return unique, repeats


def paginate_cursor(
    url: str,
    headers: Dict[str, str],
    *,
    operation: str,
    body: Dict[str, Any],
    page_size: int,
    records_key: str = "data",
    timeout: int = DEFAULT_TIMEOUT,
) -> PagedRecords:
    """POST search pages: `page.limit` / `page.cursor` in, `meta.page.after` out."""
    counter = {"page": 0}

    def fetch(cursor: str) -> Tuple[Records, Optional[str]]:
        request_body = dict(body)
        page: Dict[str, Any] = {"limit": page_size}
        if cursor:
            page["cursor"] = cursor
        request_body["page"] = page
        payload = request_json("POST", url, headers, body=request_body, timeout=timeout)
        data = records_at(payload, records_key)
        counter["page"] += 1
        after = ((payload.get("meta") or {}).get("page") or {}).get("after") if isinstance(payload, dict) else None
        return data, (after if after and data else None)

    # "" is the first page (no cursor); None ends the walk.
    return walk(operation, fetch, "", lambda _cursor: f"page {counter['page']}")


def request_failure(operation: str, cause: BaseException, **extra: Any) -> Dict[str, Any]:
    """One `api_failures[]` entry for a single request that is not part of a walk."""
    entry = PagingError(operation, "single request", 0, [], cause).api_failure()
    entry.update(extra)
    return entry


def with_paging_status(
    result: Dict[str, Any],
    *walks: Iterable[Any],
    keep_summary: Sequence[str] = (),
    other_failures: Sequence[Dict[str, Any]] = (),
) -> Dict[str, Any]:
    """Record the paging outcome on a fetcher's result.

    Adds `metadata.partial_failure` and `metadata.api_failures` to every result.
    If any walk stopped early, or `other_failures` has an entry (a failed
    request outside a walk, in the `request_failure` shape), the status becomes
    `partial_failure` and the message names what failed, whatever status the
    fetcher computed. Every summary figure except the keys in `keep_summary`
    then becomes null: it was counted from an incomplete list. The records
    collected stay in `data`.
    """
    errors = [w.error for w in walks if isinstance(w, PagedRecords) and w.error is not None]
    failures = [e.api_failure() for e in errors] + [dict(f) for f in other_failures]
    metadata = dict(result.get("metadata") or {})
    metadata["partial_failure"] = bool(failures)
    metadata["api_failures"] = failures
    result["metadata"] = metadata
    if failures:
        result["status"] = "partial_failure"
        result["error_code"] = "partial_failure"
        reasons = [str(e) for e in errors] + [f"{f.get('operation')}: {f.get('message')}" for f in other_failures]
        result["message"] = "Incomplete collection: " + "; ".join(reasons)
        summary = result.get("summary")
        if isinstance(summary, dict):
            result["summary"] = {k: (v if k in keep_summary else None) for k, v in summary.items()}
    return result


def failure_result(error: PagingError, endpoint: str, timestamp: str) -> Dict[str, Any]:
    """The result for a walk that failed on its first page: nothing was collected.

    `partial_failure` is false on purpose: the run is a full failure, not a partial one. The
    status is `error`, `api_failures` has the entry, and the run exits 1, so the shared
    collection-succeeded validator fails it. A validator must not read `partial_failure: false`
    alone as a good run."""
    return {
        "status": "error",
        "error_code": error.code,
        "message": str(error),
        "api_endpoint": endpoint,
        "metadata": {"partial_failure": False, "api_failures": [error.api_failure()]},
        "retrieved_at": timestamp,
    }


def error_result(message: str, timestamp: str, error_code: Optional[str] = None) -> Dict[str, Any]:
    """The result for a run that failed before any request, for example on a
    missing environment variable (`error_code: bad_config`)."""
    return {
        "status": "error",
        "error_code": error_code,
        "message": message,
        "metadata": {"partial_failure": False, "api_failures": []},
        "retrieved_at": timestamp,
    }
