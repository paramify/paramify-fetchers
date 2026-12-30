#!/usr/bin/env python3
"""
DataDog Log Indexes Retrieval

Purpose: Retrieve log index retention configs to prove what data is retained and for how long.

Inherited rules (shared code; see each module):
- datadog_paging: a failed read is a failure, coded 401 auth_failed, 403
  not_authorized, 429 rate_limited (after 3 retries), connection error or
  timeout target_unreachable, anything else no code. A 200 body with no
  `indexes` list is a failed read, never "no indexes"; an empty list still is.
- datadog_records: one exclusion filter in an unexpected shape fails the run as partial;
  the figures that need it are null, and everything else stays.
- fetcher_run / failure_rules: exit 0 only for success or partial_or_empty with
  nothing failed; otherwise exit 1, with that code (if any) in the status file.
"""

import logging
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests

# The shared run step (fetcher_run) lives in fetchers/_lib/ — the same import
# mechanism as a category `_shared` module, one directory up.
SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
# Connection settings and request handling shared by the Datadog fetchers live in the category's _shared/.
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))

from datadog_client import current_timestamp, get_base_url, get_dd_headers  # noqa: E402
from datadog_paging import (  # noqa: E402
    PagingError,
    error_result,
    failure_result,
    records_at,
    request_json,
    with_paging_status,
)
from datadog_records import read_each, switch, text  # noqa: E402
from fetcher_run import run_fetcher  # noqa: E402
from fetcher_status import error_text  # noqa: E402

logger = logging.getLogger("datadog_log_indexes")


def _first_present(mapping: Dict[str, Any], *keys: str) -> Any:
    """The value of the first key that is present, so a real 0 is kept."""
    for key in keys:
        if key in mapping:
            return mapping[key]
    return None


def standard_tier_days(index: Dict[str, Any]) -> Optional[int]:
    """Days in the Standard Tier: 0 for an index held only in the Flex Tier, None when Datadog gave no retention at all."""
    if index["numRetentionDays"] is None and index["numFlexLogsRetentionDays"]:
        return 0
    return index["numRetentionDays"]


def retention_figures(indexes: List[Dict[str, Any]]) -> Tuple[Optional[int], Optional[int], Optional[int]]:
    """The lowest and highest Standard Tier retention, and how many are under 90 days: None when one isn't known."""
    days = [standard_tier_days(idx) for idx in indexes]
    known = [d for d in days if d is not None]
    if len(known) < len(days):
        return None, None, None
    return min(known, default=None), max(known, default=None), sum(1 for d in known if d < 90)


def extract_exclusion_filters(index: Dict[str, Any]) -> Optional[List[Dict[str, Any]]]:
    """The index's exclusion filters in order, or None when the response leaves them out."""
    filters = index.get("exclusion_filters")
    if not isinstance(filters, list):
        return None
    records = []
    for item in filters:
        rule = item.get("filter") or {}
        records.append({
            "name": item.get("name"),
            "is_enabled": switch(item.get("is_enabled")),
            "query": text(rule.get("query")),
            "sample_rate": rule.get("sample_rate"),
            "sample_attribute": rule.get("sample_attribute"),
        })
    return records


def summarize_exclusion_filters(extracted: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The exclusion filter figures, null when they can't be known.

    That is all of them when an index left its filters out, and each one that needs a switch or a
    sample rate that Datadog didn't give."""
    keys = ("total_exclusion_filters", "active_exclusion_filters", "inactive_exclusion_filters",
            "active_filters_dropping_every_match", "indexes_with_active_exclusion_filters",
            "indexes_with_catch_all_exclusion", "exclusion_filters_summary")
    if any(idx["exclusion_filters"] is None for idx in extracted):
        return dict.fromkeys(keys)
    pairs = [(idx["name"], f) for idx in extracted for f in idx["exclusion_filters"]]
    active = [(name, f) for name, f in pairs if f["is_enabled"]]
    full = [(name, f) for name, f in active if f["sample_rate"] == 1]
    switches_known = all(f["is_enabled"] is not None for _, f in pairs)
    rates_known = switches_known and all(isinstance(f["sample_rate"], (int, float)) for _, f in active)
    return dict(zip(keys, (
        len(pairs),
        len(active) if switches_known else None,
        len(pairs) - len(active) if switches_known else None,
        len(full) if rates_known else None,
        list(dict.fromkeys(name for name, _ in active)) if switches_known else None,
        list(dict.fromkeys(
            name for name, f in full if (f["query"] or "*").strip() == "*")) if rates_known else None,
        [{"index": name, **f} for name, f in pairs],
    ), strict=True))


def extract_index_fields(index: Dict[str, Any]) -> Dict[str, Any]:
    # Real API returns snake_case; mocks use camelCase — handle both
    retention = _first_present(index, "num_retention_days", "numRetentionDays")
    flex_retention = _first_present(index, "num_flex_logs_retention_days", "numFlexLogsRetentionDays")
    daily_limit = index.get("daily_limit") or index.get("dailyLimit")
    is_rate_limited = index.get("is_rate_limited") if "is_rate_limited" in index else index.get("isRateLimited")
    return {
        "name": index.get("name"),
        "numRetentionDays": retention,
        "numFlexLogsRetentionDays": flex_retention,
        "filter_query": (index.get("filter") or {}).get("query"),
        "dailyLimit": daily_limit,
        "isRateLimited": is_rate_limited,
        "tags": index.get("tags") or [],
    }


AUDIT_INDEXES_ENV = "DATADOG_AUDIT_INDEXES"


def parse_audit_index_names(raw: Optional[str]) -> List[str]:
    """Index names from the audit_indexes config: comma- or space-separated."""
    names: List[str] = []
    for part in re.split(r"[\s,]+", raw or ""):
        if part and part not in names:
            names.append(part)
    return names


def summarize_audit_indexes(extracted: List[Dict[str, Any]], audit_names: List[str]) -> Dict[str, Any]:
    """Which indexes hold audit logs, and their retention.

    Datadog has no field that marks an index as holding audit logs, so the
    fetcher does not guess one from the filter query. With no audit_indexes
    configured, every index counts as an audit index, so a short retention is
    never left out. With names configured, only those indexes count, and a
    configured name with no matching index is listed in
    audit_indexes_not_found. Sets ``is_audit_index`` on each record.
    """
    configured = bool(audit_names)
    wanted = set(audit_names)
    for idx in extracted:
        idx["is_audit_index"] = (idx.get("name") in wanted) if configured else True

    audit = [idx for idx in extracted if idx["is_audit_index"]]
    shortest, _, below_90 = retention_figures(audit)
    present = {idx.get("name") for idx in extracted}
    return {
        "audit_index_selection": "configured" if configured else "all_indexes",
        "audit_indexes": [idx.get("name") for idx in audit],
        "audit_indexes_not_found": [n for n in audit_names if n not in present],
        "min_retention_days_audit_indexes": shortest,
        # Null, not 0, when no audit index has a retention to check (none
        # matched, or the organization has no indexes): 0 would read as "all
        # audit indexes keep logs 90 days or more".
        "audit_indexes_below_90_days": below_90 if audit else None,
    }


def get_log_indexes() -> Dict[str, Any]:
    try:
        base_url = get_base_url()
        headers = get_dd_headers()
    except RuntimeError as e:
        return error_result(str(e), current_timestamp(), "bad_config")
    endpoint = f"{base_url}/api/v1/logs/config/indexes"

    try:
        payload = request_json("GET", endpoint, headers)
        # The API wraps the list in `indexes`; a bare list is read as it is.
        indexes = records_at(payload, "indexes" if isinstance(payload, dict) else None)
    except (requests.exceptions.RequestException, ValueError) as e:
        error = PagingError("Datadog list log indexes", "single request", 0, [], e)
        return failure_result(error, endpoint, current_timestamp())

    try:
        extracted = [extract_index_fields(idx) for idx in indexes]
        failures: List[Dict[str, Any]] = []
        filters = read_each("Datadog read each index's exclusion filters", indexes, extract_exclusion_filters, failures)
        for record, found in zip(extracted, filters, strict=True):
            record["exclusion_filters"] = found

        min_retention, max_retention, indexes_below_90 = retention_figures(extracted)

        audit = summarize_audit_indexes(extracted, parse_audit_index_names(os.environ.get(AUDIT_INDEXES_ENV)))
        min_retention_audit = audit["min_retention_days_audit_indexes"]
        audit_below_90 = audit["audit_indexes_below_90_days"]

        indexes_summary = [
            {
                "name": idx["name"],
                "retention_days": idx["numRetentionDays"],
                "flex_retention_days": idx["numFlexLogsRetentionDays"],
                "filter": idx["filter_query"],
                "daily_limit_gb": round(idx["dailyLimit"] / 1_000_000_000, 2) if idx.get("dailyLimit") else None,
                "is_audit_index": idx["is_audit_index"],
            }
            for idx in extracted
        ]

        summary: Dict[str, Any] = {
            "total_indexes": len(extracted),
            "min_retention_days": min_retention,
            "max_retention_days": max_retention,
            "indexes_below_90_days": indexes_below_90,
            "min_retention_days_audit_indexes": min_retention_audit,
            "audit_indexes_below_90_days": audit_below_90,
            "audit_index_selection": audit["audit_index_selection"],
            "audit_indexes": audit["audit_indexes"],
            "audit_indexes_not_found": audit["audit_indexes_not_found"],
            "indexes_summary": indexes_summary,
            **summarize_exclusion_filters(extracted),
        }
        return with_paging_status({
            "status": "success" if extracted else "partial_or_empty",
            "api_endpoint": endpoint,
            "record_count": len(extracted),
            "data": extracted,
            "summary": summary,
            "retrieved_at": current_timestamp(),
        }, keep_summary=tuple(summary), other_failures=failures)  # an odd filter nulls only its own figures

    except Exception as e:
        return error_result(error_text(e), current_timestamp())


def main() -> int:
    return run_fetcher("datadog_log_indexes.json", get_log_indexes, logger)


if __name__ == "__main__":
    sys.exit(main())
