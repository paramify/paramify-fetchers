"""fetchers/_lib/failure_rules.py: one test per rule case.

Validators read what these decide, so every case is pinned here. No network, and no
vendor code: the rules on results a system's shared code builds are in
tests/test_failure_rules_<system>.py.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, Optional

import pytest

LIB = Path(__file__).resolve().parent.parent / "fetchers" / "_lib"
sys.path.insert(0, str(LIB))

import failure_rules  # noqa: E402
import fetcher_run  # noqa: E402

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
    # The flag must be the boolean true: a string is ignored (no fetcher writes one), on purpose.
    ({"status": "success", "metadata": {"partial_failure": "true", "api_failures": []}}, 0),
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
    # An OK status with a ledger entry: records were written and a call failed, so the run is partial.
    ({"status": "success", "metadata": {"partial_failure": False, "api_failures": [FAILED_CALL]}}, "partial_failure"),
    ({"status": "partial_or_empty", "metadata": {"api_failures": [FAILED_CALL]}}, "partial_failure"),
])
def test_failure_code(result: Dict[str, Any], expected: Optional[str]) -> None:
    assert failure_rules.failure_code(result) == expected


# --- failure_reason ---------------------------------------------------------------

@pytest.mark.parametrize("result, expected", [
    ({"message": "Missing required env var: X"}, "Missing required env var: X"),
    ({"message": ""}, "collection failed"),
    ({}, "collection failed"),
    ({"message": 42}, "42"),
    # No message: the first ledger entry that has one says what failed.
    ({"status": "success", "metadata": {"api_failures": [FAILED_CALL]}}, "500 Error"),
    ({"message": "", "metadata": {"api_failures": [{"operation": "x"}, FAILED_CALL]}}, "500 Error"),
    ({"message": "Incomplete collection: page 2", "metadata": {"api_failures": [FAILED_CALL]}},
     "Incomplete collection: page 2"),
])
def test_failure_reason(result: Dict[str, Any], expected: str) -> None:
    assert failure_rules.failure_reason(result) == expected


def test_a_crash_from_fetcher_run_is_internal_error() -> None:
    result = fetcher_run.crash_result(KeyError("x"), None)
    assert failure_rules.exit_code(result) == 1
    assert failure_rules.failure_code(result) == "internal_error"
