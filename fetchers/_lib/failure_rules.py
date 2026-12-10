"""When a fetcher's result counts as failed, as pure functions.

Validators read exactly what these decide (`metadata.partial_failure`,
`metadata.api_failures`, the exit code), so a change here changes the evidence
of every fetcher that uses them. Change one only with a test for each case in
tests/test_lib_failure_rules.py. Stdlib only, like fetcher_status.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional

from fetcher_status import STATUS_CODES

__all__ = ["OK_STATUSES", "api_failures", "is_partial", "exit_code", "failure_code", "failure_reason"]

# A result whose status is one of these, with an empty ledger, exits 0.
OK_STATUSES = frozenset({"success", "partial_or_empty"})


def api_failures(result: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """The failure ledger: `metadata.api_failures`, or [] when it is absent or malformed."""
    metadata = result.get("metadata")
    failures = metadata.get("api_failures") if isinstance(metadata, Mapping) else None
    return [f for f in failures if isinstance(f, Mapping)] if isinstance(failures, list) else []


def is_partial(result: Mapping[str, Any]) -> bool:
    """True when some calls failed: the flag is set or the ledger has an entry."""
    metadata = result.get("metadata")
    flagged = isinstance(metadata, Mapping) and metadata.get("partial_failure") is True
    return flagged or bool(api_failures(result))


def exit_code(result: Mapping[str, Any]) -> int:
    """0 only for an OK status with nothing in the ledger; 1 otherwise."""
    return 0 if result.get("status") in OK_STATUSES and not is_partial(result) else 1


def failure_code(result: Mapping[str, Any]) -> Optional[str]:
    """The status-file `code`: the result's own `error_code` when the contract
    knows it, else `partial_failure` for a partial result, else None."""
    code = result.get("error_code")
    if code in STATUS_CODES:
        return code
    return "partial_failure" if is_partial(result) else None


def failure_reason(result: Mapping[str, Any]) -> str:
    """The status-file `error`: the result's message, or a fixed fallback."""
    message = result.get("message")
    return str(message) if message else "collection failed"
