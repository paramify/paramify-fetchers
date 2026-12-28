"""fetchers/_lib/failure_rules.py on the results Datadog's shared code really builds.

The rows are built by datadog_paging and checked against the rules, not written by
hand, so a shape that tests/test_lib_failure_rules.py's hand-written rows miss still
gets a row (the first-page 500 and bad-JSON rows caught a bug that way).

One file per system: tests/test_lib_failure_rules.py stays vendor-free, and a second
system that moves onto failure_rules adds its own test_failure_rules_<system>.py.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, Optional

import pytest

FETCHERS = Path(__file__).resolve().parent.parent / "fetchers"
sys.path.insert(0, str(FETCHERS / "_lib"))
sys.path.insert(0, str(FETCHERS / "datadog" / "_shared"))

import datadog_paging  # noqa: E402
import failure_rules  # noqa: E402
import requests  # noqa: E402


class _Response:
    def __init__(self, status: int) -> None:
        self.status_code = status


def _first_page(status: Optional[int] = None, exc: Optional[Exception] = None) -> Dict[str, Any]:
    cause = exc or requests.exceptions.HTTPError(f"{status} Error", response=_Response(status or 500))
    error = datadog_paging.PagingError("Datadog list hosts", "start=0", 0, [], cause)
    return datadog_paging.failure_result(error, "https://api.example.invalid/api/v1/hosts", "t")


def _later_page_failed() -> Dict[str, Any]:
    records = datadog_paging.PagedRecords([{"id": 1}])
    records.error = datadog_paging.PagingError(
        "Datadog list hosts", "start=1000", 1, [{"id": 1}], requests.exceptions.ConnectionError("reset"))
    return datadog_paging.with_paging_status({"status": "success", "summary": {"total": 1}}, records)


def _walk_ended_short() -> Dict[str, Any]:
    records = datadog_paging.PagedRecords([{"id": 1}])
    records.error = datadog_paging.PagingError(
        "Datadog list hosts", "start=0", 1, [{"id": 1}],
        datadog_paging.ShortWalk("the walk ended with 1 of the 2 records total_matching reports"))
    return datadog_paging.with_paging_status({"status": "success", "summary": {"total": 1}}, records)


def _other_request_failed() -> Dict[str, Any]:
    failure = datadog_paging.request_failure("Datadog get settings", requests.exceptions.Timeout("timed out"))
    return datadog_paging.with_paging_status({"status": "success"}, datadog_paging.PagedRecords([{"id": 1}]),
                                             other_failures=[failure])


PRODUCED = {
    # name: (result, exit code, status-file code)
    "first page 401": (_first_page(401), 1, "auth_failed"),
    "first page 403": (_first_page(403), 1, "not_authorized"),
    "first page 429 after retries": (_first_page(429), 1, "rate_limited"),
    "first page unreachable": (_first_page(exc=requests.exceptions.ConnectionError("refused")), 1,
                               "target_unreachable"),
    "first page timeout": (_first_page(exc=requests.exceptions.ReadTimeout("timed out")), 1, "target_unreachable"),
    "first page 500": (_first_page(500), 1, None),  # nothing collected: a failure, not partial
    "first page bad JSON": (_first_page(exc=ValueError("Expecting value")), 1, None),
    "missing key": (datadog_paging.error_result("Missing required env var: X", "t", "bad_config"), 1, "bad_config"),
    "unexpected error": (datadog_paging.error_result("KeyError: 'x'", "t"), 1, None),
    "later page failed": (_later_page_failed(), 1, "partial_failure"),
    "walk ended short of the count": (_walk_ended_short(), 1, "partial_failure"),
    "another request failed": (_other_request_failed(), 1, "partial_failure"),
    "success": (datadog_paging.with_paging_status({"status": "success"}, datadog_paging.PagedRecords([{"id": 1}])),
                0, None),
    "empty": (datadog_paging.with_paging_status({"status": "partial_or_empty"}, datadog_paging.PagedRecords()),
              0, None),
}


@pytest.mark.parametrize("case", sorted(PRODUCED))
def test_rules_on_produced_results(case: str) -> None:
    result, exit_code, code = PRODUCED[case]
    assert failure_rules.exit_code(result) == exit_code
    if exit_code:
        assert failure_rules.failure_code(result) == code


@pytest.mark.parametrize("case", sorted(PRODUCED))
def test_rules_agree_with_the_old_datadog_main(case: str) -> None:
    """The rule each Datadog main() applied before it called run_fetcher(): exit 1 unless the
    status is success or partial_or_empty, and the status-file code is the result's error_code
    as is. failure_rules must agree on every result Datadog's code builds."""
    result = PRODUCED[case][0]
    old_exit = 0 if result.get("status") in {"success", "partial_or_empty"} else 1
    assert failure_rules.exit_code(result) == old_exit
    if old_exit:
        assert failure_rules.failure_code(result) == result.get("error_code")
