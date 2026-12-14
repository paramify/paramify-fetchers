"""When a fetcher's result counts as failed, as pure functions.

Validators read exactly what these decide (`metadata.partial_failure`,
`metadata.api_failures`, the exit code), so a change here changes the evidence
of every fetcher that uses them. A change here needs all four checks:

1. a unit test for each case: rows in tests/test_lib_failure_rules.py, and
   `PRODUCED` rows built by each system's own code in
   tests/test_failure_rules_<system>.py;
2. the golden check (tools/evidence_diff.py) on every fetcher that has a fake;
3. a sandbox run, where the system has one;
4. a CHANGELOG line.

Versions: a fetcher bumps whenever its own files change how it collects
evidence, even when the golden check shows no difference. A change here that
changes no fetcher's evidence bumps nothing: a commit stamp in the evidence is
planned to say which code ran, and until it is built, the CHANGELOG line is the
only record. Each fetcher whose evidence it does change bumps. Minor if a
validator verdict can change, patch if not.

Stdlib only, like fetcher_status.
"""

from __future__ import annotations

from typing import Any, List, Mapping, Optional

__all__ = ["OK_STATUSES", "api_failures", "has_failures", "is_partial", "exit_code", "failure_code",
           "failure_reason"]

# A result whose status is one of these, with nothing in its ledger, exits 0.
OK_STATUSES = frozenset({"success", "partial_or_empty"})


def api_failures(result: Mapping[str, Any]) -> List[Mapping[str, Any]]:
    """The failure ledger: `metadata.api_failures`, or [] when it is absent or malformed."""
    metadata = result.get("metadata")
    failures = metadata.get("api_failures") if isinstance(metadata, Mapping) else None
    return [f for f in failures if isinstance(f, Mapping)] if isinstance(failures, list) else []


def is_partial(result: Mapping[str, Any]) -> bool:
    """True when the run collected some records but not all: the flag (the boolean true) or the
    status says so, or an OK status comes with a ledger entry (records written, and a call failed).
    A run that failed outright also records its failure in the ledger, so an entry with an error
    status isn't partial."""
    metadata = result.get("metadata")
    flagged = isinstance(metadata, Mapping) and metadata.get("partial_failure") is True
    status = result.get("status")
    return flagged or status == "partial_failure" or (status in OK_STATUSES and bool(api_failures(result)))


def has_failures(result: Mapping[str, Any]) -> bool:
    """True when anything failed: a partial result or any ledger entry."""
    return is_partial(result) or bool(api_failures(result))


def exit_code(result: Mapping[str, Any]) -> int:
    """0 only for an OK status with nothing failed; 1 otherwise."""
    return 0 if result.get("status") in OK_STATUSES and not has_failures(result) else 1


def failure_code(result: Mapping[str, Any]) -> Optional[str]:
    """The status-file `code`: the result's own `error_code`, else `partial_failure` for a
    partial result, else None. report_failure drops (and logs) a code outside the contract's set."""
    code = result.get("error_code")
    if isinstance(code, str) and code:
        return code
    return "partial_failure" if is_partial(result) else None


def failure_reason(result: Mapping[str, Any]) -> str:
    """The status-file `error`: the result's message, else the first ledger entry's message,
    else a fixed fallback."""
    message = result.get("message") or next((f["message"] for f in api_failures(result) if f.get("message")), None)
    return str(message) if message else "collection failed"
