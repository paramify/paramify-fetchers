"""fetchers/_lib/failure_rules.py: one test per rule case.

Validators read what these decide, so every case is pinned here. No network.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, Optional

import pytest

LIB = Path(__file__).resolve().parent.parent / "fetchers" / "_lib"
sys.path.insert(0, str(LIB))

import failure_rules  # noqa: E402

OK = {"partial_failure": False, "api_failures": []}
FAILED_CALL = {"operation": "list things", "type": "HTTPError", "message": "500 Error"}


# --- exit_code ----------------------------------------------------------------

@pytest.mark.parametrize("result, expected", [
    ({"status": "success", "metadata": OK}, 0),
    ({"status": "partial_or_empty", "metadata": OK}, 0),
    ({"status": "success"}, 0),  # no ledger written: nothing recorded as failed
    ({"status": "error", "metadata": OK}, 1),
    ({"status": "partial_failure", "metadata": {"partial_failure": True, "api_failures": [FAILED_CALL]}}, 1),
    ({"status": "success", "metadata": {"partial_failure": True, "api_failures": []}}, 1),  # flag alone fails
    ({"status": "success", "metadata": {"partial_failure": False, "api_failures": [FAILED_CALL]}}, 1),  # entry alone
    ({"metadata": OK}, 1),  # no status
    ({"status": "Success", "metadata": OK}, 1),  # statuses are exact
    ({"status": "success", "metadata": "not a dict"}, 0),  # a malformed ledger reads as empty
    ({"status": "success", "metadata": {"api_failures": "not a list"}}, 0),
])
def test_exit_code(result: Dict[str, Any], expected: int) -> None:
    assert failure_rules.exit_code(result) == expected


def test_api_failures_skips_entries_that_are_not_objects() -> None:
    result = {"metadata": {"api_failures": [FAILED_CALL, "oops", None]}}
    assert failure_rules.api_failures(result) == [FAILED_CALL]


def test_partial_flag_must_be_true_not_truthy() -> None:
    assert failure_rules.is_partial({"metadata": {"partial_failure": "yes"}}) is False


def test_a_ledger_entry_alone_is_a_failure_but_not_partial() -> None:
    # A run that failed outright records its one failure too (datadog_paging.failure_result does).
    result = {"status": "error", "metadata": {"partial_failure": False, "api_failures": [FAILED_CALL]}}
    assert failure_rules.has_failures(result) is True
    assert failure_rules.is_partial(result) is False


# --- failure_code ---------------------------------------------------------------

@pytest.mark.parametrize("result, expected", [
    ({"status": "error", "error_code": "auth_failed"}, "auth_failed"),
    ({"status": "error", "error_code": "bad_config"}, "bad_config"),
    ({"status": "error", "error_code": "not_a_code"}, "not_a_code"),  # passed on; report_failure drops it, logged
    # What datadog_paging.failure_result writes for a first-page 500: a failure, not partial.
    ({"status": "error", "error_code": None, "metadata": {"partial_failure": False, "api_failures": [FAILED_CALL]}},
     None),
    ({"status": "error", "error_code": None}, None),
    ({"status": "error"}, None),
    ({"status": "partial_failure", "metadata": {"partial_failure": True, "api_failures": [FAILED_CALL]}},
     "partial_failure"),
    ({"status": "error", "error_code": "rate_limited", "metadata": {"partial_failure": True}}, "rate_limited"),
    ({"status": "partial_failure"}, "partial_failure"),  # the status alone says partial
    ({"status": "success", "metadata": {"partial_failure": True}}, "partial_failure"),  # the flag alone
])
def test_failure_code(result: Dict[str, Any], expected: Optional[str]) -> None:
    assert failure_rules.failure_code(result) == expected


# --- failure_reason ---------------------------------------------------------------

@pytest.mark.parametrize("result, expected", [
    ({"message": "Missing required env var: X"}, "Missing required env var: X"),
    ({"message": ""}, "collection failed"),
    ({}, "collection failed"),
    ({"message": 42}, "42"),
])
def test_failure_reason(result: Dict[str, Any], expected: str) -> None:
    assert failure_rules.failure_reason(result) == expected



# --- the rules on what fetchers really return -------------------------------------
# Built by the shared code the Datadog fetchers return through, not written by hand,
# so a shape the hand-written rows above miss still gets a row here.

sys.path.insert(0, str(LIB.parent / "datadog" / "_shared"))

import datadog_paging  # noqa: E402
import fetcher_run  # noqa: E402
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
    "another request failed": (_other_request_failed(), 1, "partial_failure"),
    "success": (datadog_paging.with_paging_status({"status": "success"}, datadog_paging.PagedRecords([{"id": 1}])),
                0, None),
    "empty": (datadog_paging.with_paging_status({"status": "partial_or_empty"}, datadog_paging.PagedRecords()),
              0, None),
    "collect raised": (fetcher_run.crash_result(KeyError("x"), None), 1, "internal_error"),
}


@pytest.mark.parametrize("case", sorted(PRODUCED))
def test_rules_on_produced_results(case: str) -> None:
    result, exit_code, code = PRODUCED[case]
    assert failure_rules.exit_code(result) == exit_code
    if exit_code:
        assert failure_rules.failure_code(result) == code
