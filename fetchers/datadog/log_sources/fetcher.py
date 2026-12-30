#!/usr/bin/env python3
"""Datadog log sources: installed integrations, and each source's indexed log count and last log in a window."""

import logging
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

import requests

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))

from datadog_client import current_timestamp, get_base_url, get_dd_headers  # noqa: E402
from datadog_paging import (  # noqa: E402
    PagedRecords,
    PagingError,
    error_result,
    records_at,
    request_json,
    walk,
    with_paging_status,
)
from datadog_records import OddRecord, in_shape, read_each, switch, text, texts  # noqa: E402
from fetcher_run import run_fetcher  # noqa: E402

logger = logging.getLogger("datadog_log_sources")

INTEGRATIONS_PATH = "/api/v2/integrations"
AGGREGATE_PATH = "/api/v2/logs/analytics/aggregate"
INDEXES_PATH = "/api/v1/logs/config/indexes"

MAX_SOURCES = 1000  # Datadog: "at most 1000 results can be paged"
NO_SOURCE = "(no source)"
COUNT_READ = "Datadog count logs by source"
HOURLY_READ = "Datadog count logs by source and hour"
LOG_COLLECTION_CATEGORY = "Category::Log Collection"
HOUR = timedelta(hours=1)


def int_setting(name: str, default: int, low: int, high: int) -> int:
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return default
    if not raw.isdecimal() or not low <= int(raw) <= high:
        raise RuntimeError(f"{name} must be a whole number from {low} to {high}, not {raw!r}")
    return int(raw)


def name_list(raw: Optional[str]) -> List[str]:
    return list(dict.fromkeys(part for part in re.split(r"[\s,]+", raw or "") if part))


def iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(value: Any) -> datetime:
    try:
        moment = datetime.fromisoformat(value)
    except (TypeError, ValueError) as e:
        raise OddRecord("an hourly count has no time that can be read") from e
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def computed(bucket: Dict[str, Any], kind: Any) -> Tuple[Optional[str], Any]:
    """The bucket's source, and its one computed value of this kind."""
    values = (bucket.get("computes") or {}).values()
    return (text((bucket.get("by") or {}).get("source")),
            next((v for v in values if isinstance(v, kind) and not isinstance(v, bool)), None))


def read_total(bucket: Dict[str, Any]) -> Dict[str, Any]:
    source, total = computed(bucket, (int, float))
    if not source or total is None:
        raise OddRecord("a source came back without its name or its count")
    return {"source": source, "log_events": int(total)}


def read_hours(bucket: Dict[str, Any]) -> Dict[str, Any]:
    """One source's logs by hour: how many in all, the hours that have one, and the steps between the counts."""
    source, series = computed(bucket, list)
    if not source or series is None:
        raise OddRecord("a source came back without its name or its hourly counts")
    points = sorted((parse_time(point.get("time")), point.get("value") or 0) for point in series)
    times = [moment for moment, _ in points]
    return {"source": source, "log_events": int(sum(value for _, value in points)),
            "hours": [moment for moment, value in points if value],
            "steps": {later - earlier for earlier, later in zip(times, times[1:])}}


# Two requests: Datadog answers 400 to a total and a timeseries in one.
LOG_COUNTS: Dict[str, Tuple[Dict[str, str], Callable[[Dict[str, Any]], Dict[str, Any]]]] = {
    COUNT_READ: ({"type": "total"}, read_total),
    HOURLY_READ: ({"type": "timeseries", "interval": "1h"}, read_hours),
}


def buckets_in(payload: Any) -> List[Dict[str, Any]]:
    """The page's buckets. A query that didn't finish, or came with a warning, holds partial counts: a failed page."""
    body = payload if isinstance(payload, dict) else {}
    meta = body.get("meta") or {}
    if meta.get("status") != "done":
        raise ValueError("the query timed out in Datadog, so its counts are partial" if meta.get("status") == "timeout"
                         else "Datadog didn't say that the query finished, so its counts may be partial")
    warnings = [str(w.get("title") or w.get("code")) for w in meta.get("warnings") or []]
    if warnings:
        raise ValueError("Datadog warned that the counts may be partial: " + "; ".join(warnings))
    return records_at(body.get("data"), "buckets")


def fetch_sources(base_url: str, headers: Dict[str, str], start: datetime, end: datetime, operation: str,
                  odd: List[Dict[str, Any]]) -> PagedRecords:
    """Every source with an indexed log in the window. Raises PagingError if the first page fails."""
    compute, read = LOG_COUNTS[operation]
    query: Dict[str, Any] = {
        "filter": {"query": "*", "from": iso(start), "to": iso(end), "indexes": ["*"], "storage_tier": "indexes"},
        "compute": [{"aggregation": "count", **compute}],
        "group_by": [{"facet": "source", "limit": MAX_SOURCES, "missing": NO_SOURCE}],
    }
    seen: Set[str] = set()

    def read_page(payload: Any) -> Tuple[List[Dict[str, Any]], Optional[str]]:
        rows = read_each(operation, buckets_in(payload), read, odd)
        page = [r for r in rows if r is not None]
        after = ((payload.get("meta") or {}).get("page") or {}).get("after")
        if after and not rows:
            raise ValueError("an empty page still offers a next one, so sources may be missing")
        for record in page:
            if record["source"] in seen:
                raise ValueError("a source came back twice, so the pages overlap and its count is split or repeated")
            seen.add(record["source"])
        return page, after or None

    def fetch(cursor: str) -> Tuple[List[Dict[str, Any]], Optional[str]]:
        body = {**query, "page": {"cursor": cursor}} if cursor else query
        return in_shape(read_page, request_json("POST", f"{base_url}{AGGREGATE_PATH}", headers, body=body))

    sources = walk(operation, fetch, "", lambda cursor: "a later page" if cursor else "the first page")
    if sources.error is None and len(sources) >= MAX_SOURCES:
        sources.error = PagingError(
            operation, "the whole list", 1, list(sources),
            RuntimeError(f"Datadog lists at most {MAX_SOURCES} sources, so there may be more"))
    return sources


def counted_by_hour(sources: List[Dict[str, Any]]) -> bool:
    """Whether the counts are known to be an hour apart. Wider steps are a wider interval, or hours without a log left out."""
    steps = set().union(*(s["steps"] for s in sources))
    return not steps or (min(steps) == HOUR and not any(step % HOUR for step in steps))


def source_record(total: Dict[str, Any], hourly: Optional[Dict[str, Any]], end: datetime, quiet_hours: int) -> Dict[str, Any]:
    """One source. The hourly counts are read second, so they can pass the total, but fewer are an incomplete answer."""
    whole = hourly is not None and hourly["log_events"] >= total["log_events"]
    last = max(hourly["hours"], default=None) if hourly and whole else None
    idle = None if last is None else max(0, int((end - last - HOUR) / HOUR))
    return {
        "source": total["source"],
        "log_events": total["log_events"],
        "last_log_hour": iso(last) if last else None,
        "hours_since_last_log": idle,
        "hours_with_logs": len(hourly["hours"]) if hourly and last else None,
        "quiet": None if idle is None else idle >= quiet_hours,
    }


def source_records(totals: List[Dict[str, Any]], hourly: List[Dict[str, Any]], hourly_whole: bool, end: datetime,
                   quiet_hours: int) -> List[Dict[str, Any]]:
    """Every source in the totals, and one whose first log arrived after them, counted from its hourly counts.

    Hourly counts that stopped short add no source: they could name some of the late ones and not others."""
    by_hour = {h["source"]: h for h in hourly} if counted_by_hour(hourly) else {}
    counted = {t["source"] for t in totals}
    late = [h for h in hourly if hourly_whole and h["source"] not in counted and h["log_events"]]
    return [source_record(t, by_hour.get(t["source"]), end, quiet_hours) for t in [*totals, *late]]


def integration_record(item: Dict[str, Any]) -> Dict[str, Any]:
    attrs = item.get("attributes") or {}
    if not isinstance(attrs.get("installed"), bool):
        raise OddRecord("an integration doesn't say whether it is installed")
    categories = texts(attrs.get("categories"))
    return {"id": item.get("id"), "name": attrs.get("title"), "installed": attrs["installed"],
            "able_to_collect_logs": None if categories is None else LOG_COLLECTION_CATEGORY in categories}


def catalog_records(payload: Any) -> List[Dict[str, Any]]:
    listed = records_at(payload, "data")
    if not listed:  # the catalog lists every integration Datadog offers, installed or not
        raise ValueError("the integrations catalog came back empty")
    return listed


def index_record(index: Dict[str, Any], lookback_days: int) -> Dict[str, Any]:
    """How much of the window the counts cover for this index: they read the Standard Tier only."""
    standard, total = index.get("num_retention_days"), index.get("num_flex_logs_retention_days")
    if standard:
        counted = "full_window" if standard >= lookback_days else "part_of_window"
    else:
        counted = "not_counted" if standard == 0 or total else "unknown"
    return {
        "name": index.get("name"),
        "standard_retention_days": standard,
        "counted": counted,
        "is_rate_limited": switch(index.get("is_rate_limited")),
    }


def coverage_message(total_events: Optional[int], lookback_days: int, last_logs_known: bool) -> str:
    window = f"in the last {lookback_days} day(s)"
    if total_events is None:
        return f"Unknown: the logs {window} could not be counted."
    if total_events == 0:
        return (f"This account read no indexed logs {window}. An organization that doesn't use Datadog Log Management "
                "looks like this, and so does an account that isn't allowed to read its logs. "
                "This evidence shows no log coverage.")
    unknown = "" if last_logs_known else (
        " When a source last sent a log is unknown for at least one: its hourly counts are missing, "
        "fall short of its total or are not an hour apart.")
    return f"Datadog indexed logs {window}. A source that sent none in that time is not listed.{unknown}"


def get_log_sources() -> Dict[str, Any]:
    try:
        base_url, headers = get_base_url(), get_dd_headers()
        lookback_days = int_setting("DATADOG_LOG_SOURCES_LOOKBACK_DAYS", 7, 1, 90)
        quiet_hours = int_setting("DATADOG_LOG_SOURCES_QUIET_HOURS", 24, 1, 90 * 24)
        if quiet_hours >= lookback_days * 24:
            raise RuntimeError("DATADOG_LOG_SOURCES_QUIET_HOURS must be shorter than the lookback window")
    except RuntimeError as e:
        return error_result(str(e), current_timestamp(), "bad_config")
    expected = name_list(os.environ.get("DATADOG_EXPECTED_LOG_SOURCES"))
    end = datetime.now(timezone.utc).replace(microsecond=0)
    start = end - timedelta(days=lookback_days)
    # Up to the next whole hour, so the hourly counts line up whether Datadog counts from the window's start or by the clock.
    start += timedelta(seconds=-(start.minute * 60 + start.second) % 3600)

    failed: List[PagingError] = []
    odd: List[Dict[str, Any]] = []

    def single(operation: str, path: str, listed_in: Callable[[Any], List[Dict[str, Any]]],
               read: Callable[[Dict[str, Any]], Dict[str, Any]]) -> Tuple[Optional[List[Dict[str, Any]]], bool]:
        """The records of one read, and whether that is all of them. None when there is nothing to show."""
        try:
            items = listed_in(request_json("GET", f"{base_url}{path}", headers))
        except (requests.exceptions.RequestException, ValueError) as e:
            failed.append(PagingError(operation, "single request", 0, [], e))
            return None, False
        records = [r for r in read_each(operation, items, read, odd) if r is not None]
        whole = len(records) == len(items)
        return (records if whole else records or None), whole

    catalog, catalog_whole = single("Datadog list integrations", INTEGRATIONS_PATH, catalog_records, integration_record)
    indexes, indexes_whole = single("Datadog list log indexes", INDEXES_PATH, lambda body: records_at(body, "indexes"),
                                    lambda index: index_record(index, lookback_days))
    totals: Optional[PagedRecords] = None
    hourly: Optional[PagedRecords] = None
    odd_totals: List[Dict[str, Any]] = []
    odd_hourly: List[Dict[str, Any]] = []
    try:
        totals = fetch_sources(base_url, headers, start, end, COUNT_READ, odd_totals)
        hourly = fetch_sources(base_url, headers, start, end, HOURLY_READ, odd_hourly)
    except PagingError as e:
        failed.append(e)

    installed = None if catalog is None else [
        {k: v for k, v in i.items() if k != "installed"} for i in catalog if i["installed"]]
    counted = totals is not None and totals.error is None and not odd_totals
    counted_hourly = hourly is not None and hourly.error is None and not odd_hourly
    sources = None if totals is None else source_records(totals, hourly or [], counted_hourly, end, quiet_hours)
    known = sources if counted else None
    total_events = None if known is None else sum(s["log_events"] for s in known)
    named = None if known is None else [s for s in known if s["source"] != NO_SOURCE]
    last_logs_known = counted_hourly and all(s["quiet"] is not None for s in known or [])
    all_installed = installed if catalog_whole else None
    all_indexes = indexes if indexes_whole else None
    abilities = [i["able_to_collect_logs"] for i in all_installed or []]
    limits = [i["is_rate_limited"] for i in all_indexes or []]

    summary: Dict[str, Any] = {
        "log_management_state": (None if total_events is None
                                 else "logs_in_window" if total_events else "no_logs_in_window"),
        "window_start": iso(start),
        "window_end": iso(end),
        "total_log_events": total_events,
        "total_sources": None if named is None else len(named),
        "log_events_without_source": (None if known is None
                                      else sum(s["log_events"] for s in known if s["source"] == NO_SOURCE)),
        "quiet_after_hours": quiet_hours,
        "quiet_sources": [s["source"] for s in named if s["quiet"]] if named and last_logs_known else None,
        "expected_sources": expected,
        "expected_sources_missing": (
            None if named is None or not expected
            else [n for n in expected if n.casefold() not in {s["source"].casefold() for s in named}]),
        "integrations_listed": len(catalog) if catalog and catalog_whole else None,
        "integrations_installed": None if all_installed is None else len(all_installed),
        "installed_integrations_able_to_collect_logs": (
            None if all_installed is None or None in abilities else sum(abilities)),
        "total_indexes": None if all_indexes is None else len(all_indexes),
        "indexes_rate_limited": (
            None if all_indexes is None or None in limits else [i["name"] for i in all_indexes if i["is_rate_limited"]]),
        "indexes_not_fully_counted": (
            None if all_indexes is None else [i["name"] for i in all_indexes if i["counted"] != "full_window"]),
    }
    result = with_paging_status(
        {
            "status": "success" if sources or installed else "partial_or_empty",
            "message": coverage_message(total_events, lookback_days, last_logs_known),
            "api_endpoint": f"{base_url}{AGGREGATE_PATH}",
            "api_endpoints_additional": [f"{base_url}{INTEGRATIONS_PATH}", f"{base_url}{INDEXES_PATH}"],
            "record_count": len(sources or []),
            "data": {"log_sources": sources, "integrations": installed, "indexes": indexes},
            "summary": summary,
            "retrieved_at": current_timestamp(),
        },
        *(read for read in (totals, hourly) if read is not None),
        keep_summary=tuple(summary),  # a figure that depends on a failed read is already null
        other_failures=[*(e.api_failure() for e in failed), *odd_totals, *odd_hourly, *odd],
    )
    if totals is None and len(failed) == 3:
        result.update(status="error", error_code=failed[-1].code or failed[0].code)
        result["metadata"]["partial_failure"] = False  # nothing was read, as in datadog_paging.failure_result
    return result


def main() -> int:
    return run_fetcher("datadog_log_sources.json", get_log_sources, logger)


if __name__ == "__main__":
    sys.exit(main())
