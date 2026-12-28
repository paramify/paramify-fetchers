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
from fetcher_run import run_fetcher  # noqa: E402

logger = logging.getLogger("datadog_log_sources")

INTEGRATIONS_PATH = "/api/v2/integrations"
AGGREGATE_PATH = "/api/v2/logs/analytics/aggregate"
INDEXES_PATH = "/api/v1/logs/config/indexes"

MAX_SOURCES = 1000  # Datadog: "at most 1000 results can be paged"
NO_SOURCE = "(no source)"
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
    moment = datetime.fromisoformat(value) if isinstance(value, str) else None
    if moment is None:
        raise ValueError(f"an hourly count has no time: {value!r}")
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def read_bucket(bucket: Dict[str, Any]) -> Dict[str, Any]:
    """One source's count and the start of the last hour that has a log."""
    source = (bucket.get("by") or {}).get("source")
    computes = list((bucket.get("computes") or {}).values())
    total = next((v for v in computes if isinstance(v, (int, float)) and not isinstance(v, bool)), None)
    series = next((v for v in computes if isinstance(v, list)), None)
    if not source or total is None or series is None:
        raise ValueError("a source came back without its name, its count or its hourly counts")
    hours = [parse_time(point.get("time")) for point in series if point.get("value")]
    if total and not hours:
        raise ValueError(f"source {source} has a count and no hourly counts")
    return {"source": str(source), "log_events": int(total), "hours": hours}


def buckets_in(payload: Any) -> List[Dict[str, Any]]:
    """The page's buckets. A timed-out query or one with warnings holds partial counts, so it is a failed page."""
    body = payload if isinstance(payload, dict) else {}
    meta = body.get("meta") or {}
    if meta.get("status") == "timeout":
        raise ValueError("the query timed out in Datadog, so its counts are partial")
    warnings = [str(w.get("title") or w.get("code")) for w in meta.get("warnings") or []]
    if warnings:
        raise ValueError("Datadog warned that the counts may be partial: " + "; ".join(warnings))
    return records_at(body.get("data"), "buckets")


def fetch_sources(base_url: str, headers: Dict[str, str], start: datetime, end: datetime) -> PagedRecords:
    """Every source with an indexed log in the window. Raises PagingError if the first page fails."""
    operation = "Datadog count logs by source"
    query: Dict[str, Any] = {
        "filter": {"query": "*", "from": iso(start), "to": iso(end), "indexes": ["*"], "storage_tier": "indexes"},
        "compute": [{"aggregation": "count", "type": "total"},
                    {"aggregation": "count", "type": "timeseries", "interval": "1h"}],
        "group_by": [{"facet": "source", "limit": MAX_SOURCES, "missing": NO_SOURCE}],
    }
    seen: Set[str] = set()

    def fetch(cursor: str) -> Tuple[List[Dict[str, Any]], Optional[str]]:
        body = {**query, "page": {"cursor": cursor}} if cursor else query
        payload = request_json("POST", f"{base_url}{AGGREGATE_PATH}", headers, body=body)
        new = [r for r in map(read_bucket, buckets_in(payload)) if r["source"] not in seen]
        seen.update(r["source"] for r in new)
        after = ((payload.get("meta") or {}).get("page") or {}).get("after")
        return new, (after if after and new else None)

    sources = walk(operation, fetch, "", lambda cursor: "a later page" if cursor else "the first page")
    if sources.error is None and len(sources) >= MAX_SOURCES:
        sources.error = PagingError(
            operation, "the source limit", 1, list(sources),
            RuntimeError(f"Datadog lists at most {MAX_SOURCES} sources, so there may be more"))
    return sources


def source_record(raw: Dict[str, Any], end: datetime, quiet_hours: int) -> Dict[str, Any]:
    last = max(raw["hours"], default=None)
    idle = None if last is None else max(0, int((end - last - HOUR) / HOUR))
    return {
        "source": raw["source"],
        "log_events": raw["log_events"],
        "last_log_hour": iso(last) if last else None,
        "hours_since_last_log": idle,
        "hours_with_logs": len(raw["hours"]),
        "quiet": None if idle is None else idle >= quiet_hours,
    }


def read_integrations(payload: Any) -> Tuple[int, List[Dict[str, Any]]]:
    """How many integrations Datadog lists, and the installed ones."""
    listed = records_at(payload, "data")
    if not listed:  # the catalog lists every integration Datadog offers, installed or not
        raise ValueError("the integrations catalog came back empty")
    installed = []
    for item in listed:
        attrs = item.get("attributes") or {}
        if not isinstance(attrs.get("installed"), bool):
            raise ValueError(f"integration {item.get('id')} doesn't say whether it is installed")
        if attrs["installed"]:
            categories = attrs.get("categories") or []
            installed.append({"id": item.get("id"), "name": attrs.get("title"),
                              "collects_logs": LOG_COLLECTION_CATEGORY in categories})
    return len(listed), installed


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
        "is_rate_limited": index.get("is_rate_limited"),
    }


def coverage_message(total_events: Optional[int], lookback_days: int) -> str:
    window = f"in the last {lookback_days} day(s)"
    if total_events is None:
        return f"Unknown: the logs {window} could not be counted."
    if total_events == 0:
        return (f"This account read no indexed logs {window}. An organization that doesn't use Datadog Log Management "
                "looks like this, and so does an account that isn't allowed to read its logs. "
                "This evidence shows no log coverage.")
    return f"Datadog indexed logs {window}. A source that sent none in that time is not listed."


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

    failed: List[PagingError] = []

    def single(operation: str, path: str, read: Callable[[Any], Any]) -> Any:
        try:
            return read(request_json("GET", f"{base_url}{path}", headers))
        except (requests.exceptions.RequestException, ValueError) as e:
            failed.append(PagingError(operation, "single request", 0, [], e))
            return None

    catalog = single("Datadog list integrations", INTEGRATIONS_PATH, read_integrations)
    raw_indexes = single("Datadog list log indexes", INDEXES_PATH, lambda body: records_at(body, "indexes"))
    raw_sources: Optional[PagedRecords] = None
    try:
        raw_sources = fetch_sources(base_url, headers, start, end)
    except PagingError as e:
        failed.append(e)

    sources = None if raw_sources is None else [source_record(r, end, quiet_hours) for r in raw_sources]
    indexes = None if raw_indexes is None else [index_record(i, lookback_days) for i in raw_indexes]
    listed, installed = catalog or (None, None)
    known = sources if raw_sources is not None and raw_sources.error is None else None
    total_events = None if known is None else sum(s["log_events"] for s in known)
    named = None if known is None else [s for s in known if s["source"] != NO_SOURCE]

    summary: Dict[str, Any] = {
        "log_management_state": (None if total_events is None
                                 else "receiving_logs" if total_events else "no_logs_in_window"),
        "window_start": iso(start),
        "window_end": iso(end),
        "total_log_events": total_events,
        "total_sources": None if named is None else len(named),
        "log_events_without_source": (None if known is None
                                      else sum(s["log_events"] for s in known if s["source"] == NO_SOURCE)),
        "quiet_after_hours": quiet_hours,
        "quiet_sources": [s["source"] for s in named if s["quiet"]] if named else None,
        "expected_sources": expected,
        "expected_sources_missing": (
            None if named is None or not expected
            else [n for n in expected if n.casefold() not in {s["source"].casefold() for s in named}]),
        "integrations_listed": listed,
        "integrations_installed": None if installed is None else len(installed),
        "installed_integrations_collecting_logs": (
            None if installed is None else sum(1 for i in installed if i["collects_logs"])),
        "total_indexes": None if indexes is None else len(indexes),
        "indexes_rate_limited": None if indexes is None else [i["name"] for i in indexes if i["is_rate_limited"]],
        "indexes_not_fully_counted": (
            None if indexes is None else [i["name"] for i in indexes if i["counted"] != "full_window"]),
    }
    result = with_paging_status(
        {
            "status": "success" if sources or installed else "partial_or_empty",
            "message": coverage_message(total_events, lookback_days),
            "api_endpoint": f"{base_url}{AGGREGATE_PATH}",
            "api_endpoints_additional": [f"{base_url}{INTEGRATIONS_PATH}", f"{base_url}{INDEXES_PATH}"],
            "record_count": len(sources or []),
            "data": {"log_sources": sources, "integrations": installed, "indexes": indexes},
            "summary": summary,
            "retrieved_at": current_timestamp(),
        },
        raw_sources or [],
        keep_summary=tuple(summary),  # a figure that depends on a failed read is already null
        other_failures=[e.api_failure() for e in failed],
    )
    if len(failed) == 3:
        result.update(status="error", error_code=failed[-1].code or failed[0].code)
    return result


def main() -> int:
    return run_fetcher("datadog_log_sources.json", get_log_sources, logger)


if __name__ == "__main__":
    sys.exit(main())
