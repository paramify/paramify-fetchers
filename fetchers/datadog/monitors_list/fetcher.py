#!/usr/bin/env python3
"""
DataDog Monitors Retrieval

Purpose: Retrieve monitor configurations to prove persistent alerting is defined for infrastructure and security events.

Inherited rules (shared code; see each module):
- datadog_paging: a failure on the first page is a failure, coded 401
  auth_failed, 403 not_authorized, 429 rate_limited (after 3 retries),
  connection error or timeout target_unreachable, anything else no code. A
  failure on a later page is partial_failure: the records read are kept and the
  summary counts are null. A page whose body is null (no monitor list) is a
  failed page, never "no monitors".
- fetcher_run / failure_rules: exit 0 only for success or partial_or_empty with
  nothing failed; otherwise exit 1, with that code (if any) in the status file.
"""

import logging
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List

# The shared run step (fetcher_run) lives in fetchers/_lib/ — the same import
# mechanism as a category `_shared` module, one directory up.
SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
# Paging shared by the Datadog fetchers lives in the category's _shared/.
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))

from datadog_client import current_timestamp, get_base_url, get_dd_headers  # noqa: E402
from datadog_paging import (  # noqa: E402
    PagingError,
    error_result,
    failure_result,
    paginate_page_number,
    with_paging_status,
)
from fetcher_run import run_fetcher  # noqa: E402
from fetcher_status import error_text  # noqa: E402

logger = logging.getLogger("datadog_monitors_list")


def fetch_all_monitors(base_url: str, headers: Dict[str, str]) -> List[Dict[str, Any]]:
    """Every monitor. GET /api/v1/monitor pages with `page` (from 0) and
    `page_size` and returns a bare JSON list. Raises PagingError if the first
    page fails; a later failure comes back on the returned list's `.error`."""
    return paginate_page_number(
        f"{base_url}/api/v1/monitor",
        headers,
        operation="Datadog list monitors",
        page_size=100,
        size_param="page_size",
        number_param="page",
        records_key=None,
    )


# An @-mention in a monitor message names a notification target, for example
# @pagerduty-Service, @slack-channel, @webhook-name or @user@example.com. Often
# it sits inside a template block, as in {{#is_alert}}@pagerduty-Infra{{/is_alert}}.
# The @ must not follow a word character or an email local-part character, so
# the domain of a plain email address in the text is not read as a target.
_MENTION = re.compile(r"(?<![\w@.+\-])@([^\s{}()<>\[\],;'\"`]+)")
_MENTION_TRAILING = ".:!?"


def extract_notification_targets(message: str) -> List[str]:
    """The distinct @-mentions in a monitor message, in the order they appear."""
    targets: List[str] = []
    for match in _MENTION.finditer(message or ""):
        target = match.group(1).rstrip(_MENTION_TRAILING)
        if target and target not in targets:
            targets.append(target)
    return targets


def _option(monitor: Dict[str, Any], key: str) -> Any:
    """A v1 monitor option. The API nests these under ``options``; a top-level
    key is read only as a fallback for older payloads."""
    options = monitor.get("options") or {}
    if key in options:
        return options[key]
    return monitor.get(key)


def extract_monitor_fields(monitor: Dict[str, Any]) -> Dict[str, Any]:
    message = monitor.get("message", "") or ""
    return {
        "id": monitor.get("id"),
        "name": monitor.get("name"),
        "type": monitor.get("type"),
        "overall_state": monitor.get("overall_state"),
        # Kept whole: a cut message drops the @-mentions that name who is paged.
        "query": monitor.get("query") or "",
        "message": message,
        "notification_targets": extract_notification_targets(message),
        "tags": monitor.get("tags", []),
        "thresholds": _option(monitor, "thresholds"),
        "notify_no_data": _option(monitor, "notify_no_data"),
        "no_data_timeframe": _option(monitor, "no_data_timeframe"),
    }


def get_monitors_list() -> Dict[str, Any]:
    try:
        base_url = get_base_url()
        headers = get_dd_headers()
    except RuntimeError as e:
        return error_result(str(e), current_timestamp(), "bad_config")
    endpoint = f"{base_url}/api/v1/monitor"

    try:
        monitors = fetch_all_monitors(base_url, headers)
        extracted = [extract_monitor_fields(m) for m in monitors]

        status_counts: Dict[str, int] = dict(Counter(
            m.get("overall_state", "Unknown") or "Unknown" for m in extracted
        ))
        type_counts: Dict[str, int] = dict(Counter(
            m.get("type", "unknown") or "unknown" for m in extracted
        ))

        monitors_in_alert = sum(1 for m in extracted if m.get("overall_state") == "Alert")

        return with_paging_status({
            "status": "success" if extracted else "partial_or_empty",
            "api_endpoint": endpoint,
            "record_count": len(extracted),
            "data": extracted,
            "summary": {
                "total_monitors": len(extracted),
                "monitors_by_status": status_counts,
                "monitors_by_type": type_counts,
                "monitors_in_alert_count": monitors_in_alert,
            },
            "retrieved_at": current_timestamp(),
        }, monitors)

    except PagingError as e:
        return failure_result(e, endpoint, current_timestamp())
    except Exception as e:
        return error_result(error_text(e), current_timestamp())


def main() -> int:
    return run_fetcher("datadog_monitors_list.json", get_monitors_list, logger)


if __name__ == "__main__":
    sys.exit(main())
