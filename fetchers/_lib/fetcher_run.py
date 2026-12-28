"""The run step every Python fetcher repeats, built only from failure_rules.

A fetcher keeps its calls, fields and summary in `collect`; this writes the
evidence file and turns the result into the exit code and status file:

    sys.exit(run_fetcher("datadog_monitors_list.json", collect, logger))

`collect` takes no arguments: build the vendor client inside it. The only
vendor knowledge allowed here is `error_code_for`, which maps an exception that
escapes `collect` to a status code. A change here is a change to every fetcher
that calls it; see failure_rules.
"""

from __future__ import annotations

import json
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Optional

from dotenv import load_dotenv
from failure_rules import exit_code, failure_code, failure_reason
from fetcher_status import report_failure

__all__ = ["run_fetcher", "crash_result", "dotenv_path", "log_level"]

# Every name logging.basicConfig accepts.
_LEVELS = frozenset({"CRITICAL", "FATAL", "ERROR", "WARN", "WARNING", "INFO", "DEBUG", "NOTSET"})


def log_level() -> str:
    """LOG_LEVEL, or INFO when it is unset or unknown: a typo must not crash the run."""
    level = os.environ.get("LOG_LEVEL", "INFO").strip().upper()
    return level if level in _LEVELS else "INFO"


def dotenv_path(start: Optional[Path] = None) -> Optional[Path]:
    """The nearest .env at or above the entry script's directory: where the fetcher's own
    load_dotenv() looked. Called from here, load_dotenv() would start from fetchers/_lib/."""
    if start is None:
        entry = getattr(sys.modules.get("__main__"), "__file__", None) or sys.argv[0]
        start = Path(entry).resolve().parent
    for directory in (start, *start.parents):
        if (directory / ".env").is_file():
            return directory / ".env"
    return None


def crash_result(error: BaseException, code: Optional[str]) -> Dict[str, Any]:
    """The evidence for a `collect` that raised: an error, never a traceback.
    With no code from the vendor mapping, it is the contract's `internal_error`.

    The message names only the exception's type. Its text can hold a request URL or a response
    body, and the evidence and the status file both reach Paramify, so the text and the traceback
    go only to the run log (run_fetcher logs them)."""
    return {
        "status": "error",
        "error_code": code or "internal_error",
        "message": f"{type(error).__name__} (see the run log)",
        "metadata": {"partial_failure": False, "api_failures": []},
        "retrieved_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def _no_evidence(path: Path, error: OSError, logger: logging.Logger) -> int:
    """The evidence file can't be written: fail as internal_error, with a status file the runner reads."""
    logger.error("Could not write the evidence file %s: %s", path, error)
    report_failure(f"could not write the evidence file: {type(error).__name__}: {error}", "internal_error")
    return 1


def run_fetcher(
    output_name: str,
    collect: Callable[[], Dict[str, Any]],
    logger: logging.Logger,
    *,
    error_code_for: Optional[Callable[[BaseException], Optional[str]]] = None,
) -> int:
    """Collect, write `$EVIDENCE_DIR/<output_name>`, report any failure, return the exit code."""
    # .env first, so a LOG_LEVEL set there applies.
    env_file = dotenv_path()
    if env_file:
        load_dotenv(env_file)
    logging.basicConfig(level=log_level(), format="%(asctime)s %(levelname)s %(name)s %(message)s")

    output_path = Path(os.environ.get("EVIDENCE_DIR", "./evidence")) / output_name
    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        return _no_evidence(output_path, e, logger)

    try:
        result = collect()
    except Exception as e:  # noqa: BLE001 - the evidence file is written even on an unexpected fault
        logger.exception("collect raised")  # the text and the stack go only to the run log, not the evidence
        result = crash_result(e, error_code_for(e) if error_code_for else None)

    try:
        with open(output_path, "w") as f:
            json.dump(result, f, indent=2, default=str)
    except OSError as e:
        return _no_evidence(output_path, e, logger)
    logger.info("Evidence saved to %s", output_path)

    code = exit_code(result)
    if code:
        # Last line on stderr wins: the runner reads its tail into the envelope's metadata.error.
        report_failure(failure_reason(result), failure_code(result))
    return code
