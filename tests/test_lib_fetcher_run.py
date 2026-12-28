"""fetchers/_lib/fetcher_run.py: the run step writes evidence and reports failure by the rules.

No network. Each test runs `run_fetcher()` in-process with EVIDENCE_DIR and FETCHER_STATUS_FILE in tmp.
"""

from __future__ import annotations

import json
import logging
import os
import sys
from pathlib import Path
from typing import Any, Dict, Optional

import pytest

LIB = Path(__file__).resolve().parent.parent / "fetchers" / "_lib"
sys.path.insert(0, str(LIB))

import fetcher_run  # noqa: E402

OK = {"partial_failure": False, "api_failures": []}
FAILED_CALL = {"operation": "list things", "type": "HTTPError", "message": "500 Error"}


# --- run_fetcher --------------------------------------------------------------------

@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path / "evidence"))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
    monkeypatch.setenv("PYTHON_DOTENV_DISABLED", "1")
    # No .env, whatever python-dotenv is installed (before 1.2.0 it ignores the switch above).
    monkeypatch.setattr(fetcher_run, "dotenv_path", lambda: None)
    monkeypatch.delenv("LOG_LEVEL", raising=False)
    return tmp_path


def outcome(tmp_path: Path, name: str = "out.json"):
    evidence = json.loads((tmp_path / "evidence" / name).read_text())
    status_file = tmp_path / "status.json"
    return evidence, (json.loads(status_file.read_text()) if status_file.exists() else None)


LOG = logging.getLogger("test_fetcher")


def test_run_success_writes_evidence_and_exits_0(env: Path) -> None:
    result = {"status": "success", "data": [1, 2], "metadata": OK}
    assert fetcher_run.run_fetcher("out.json", lambda: result, LOG) == 0
    evidence, status = outcome(env)
    assert evidence == result
    assert status is None


def test_run_error_reports_code_and_reason(env: Path) -> None:
    result = {"status": "error", "error_code": "auth_failed", "message": "401 Error", "metadata": OK}
    assert fetcher_run.run_fetcher("out.json", lambda: result, LOG) == 1
    evidence, status = outcome(env)
    assert evidence == result
    assert status == {"code": "auth_failed", "error": "401 Error"}


def test_run_partial_result_exits_1_with_partial_failure(env: Path) -> None:
    result = {"status": "partial_failure", "message": "Incomplete collection: page 2",
              "metadata": {"partial_failure": True, "api_failures": [FAILED_CALL]}}
    assert fetcher_run.run_fetcher("out.json", lambda: result, LOG) == 1
    _evidence, status = outcome(env)
    assert status == {"code": "partial_failure", "error": "Incomplete collection: page 2"}


def test_run_ok_status_with_a_failed_call_is_partial_with_the_calls_message(env: Path) -> None:
    result = {"status": "success", "data": [1], "metadata": {"partial_failure": False, "api_failures": [FAILED_CALL]}}
    assert fetcher_run.run_fetcher("out.json", lambda: result, LOG) == 1
    _evidence, status = outcome(env)
    assert status == {"code": "partial_failure", "error": "500 Error"}


def test_run_collect_that_raises_still_writes_evidence(env: Path) -> None:
    def collect() -> Dict[str, Any]:
        raise KeyError("host_list")

    assert fetcher_run.run_fetcher("out.json", collect, LOG) == 1
    evidence, status = outcome(env)
    assert evidence["status"] == "error"
    assert evidence["error_code"] == "internal_error"  # nothing mapped it: the contract's code for this
    assert evidence["message"] == "KeyError (see the run log)"
    assert evidence["metadata"] == OK
    assert status == {"code": "internal_error", "error": "KeyError (see the run log)"}


def test_a_crash_keeps_the_exception_text_out_of_the_evidence(env: Path, caplog: pytest.LogCaptureFixture) -> None:
    """The text can hold a URL or a response body; it goes only to the run log."""
    def collect() -> Dict[str, Any]:
        raise RuntimeError("GET https://api.example.invalid/v1/things?token=abc123 returned <html>secret</html>")

    with caplog.at_level(logging.ERROR, logger=LOG.name):
        assert fetcher_run.run_fetcher("out.json", collect, LOG) == 1
    evidence, status = outcome(env)
    assert evidence["message"] == "RuntimeError (see the run log)"
    assert status == {"code": "internal_error", "error": "RuntimeError (see the run log)"}
    assert "abc123" not in json.dumps(evidence) and "abc123" not in json.dumps(status)
    assert "abc123" in caplog.text  # the traceback in the run log keeps it


def test_run_logs_the_traceback_when_collect_raises(env: Path, caplog: pytest.LogCaptureFixture) -> None:
    def collect() -> Dict[str, Any]:
        raise KeyError("host_list")

    with caplog.at_level(logging.ERROR, logger=LOG.name):
        assert fetcher_run.run_fetcher("out.json", collect, LOG) == 1
    [record] = [r for r in caplog.records if r.name == LOG.name and r.levelno == logging.ERROR]
    assert record.exc_info is not None and record.exc_info[0] is KeyError


@pytest.mark.parametrize("blocked", ["the evidence directory is a file", "the evidence file is a directory"])
def test_run_that_cannot_write_evidence_fails_as_internal_error(env: Path, blocked: str) -> None:
    if blocked == "the evidence directory is a file":
        (env / "evidence").write_text("")
    else:
        (env / "evidence" / "out.json").mkdir(parents=True)
    assert fetcher_run.run_fetcher("out.json", lambda: {"status": "success", "metadata": OK}, LOG) == 1
    status = json.loads((env / "status.json").read_text())
    assert status["code"] == "internal_error"
    assert status["error"].startswith("could not write the evidence file: ")


def test_run_passes_an_unknown_code_to_report_failure_which_drops_it(env: Path) -> None:
    result = {"status": "error", "error_code": "not_a_code", "message": "boom", "metadata": OK}
    assert fetcher_run.run_fetcher("out.json", lambda: result, LOG) == 1
    _evidence, status = outcome(env)
    assert status == {"error": "boom"}


def test_run_maps_an_escaped_exception_with_the_vendor_mapping(env: Path) -> None:
    class VendorAuthError(Exception):
        pass

    def collect() -> Dict[str, Any]:
        raise VendorAuthError("token expired")

    def codes(e: BaseException) -> Optional[str]:
        return "auth_failed" if isinstance(e, VendorAuthError) else None

    assert fetcher_run.run_fetcher("out.json", collect, LOG, error_code_for=codes) == 1
    evidence, status = outcome(env)
    assert evidence["error_code"] == "auth_failed"
    assert status == {"code": "auth_failed", "error": "VendorAuthError (see the run log)"}


@pytest.mark.parametrize("value, expected", [
    (None, "INFO"), ("debug", "DEBUG"), (" warning ", "WARNING"), ("WARN", "WARN"), ("fatal", "FATAL"),
    ("NOTSET", "NOTSET"), ("verbose", "INFO"), ("", "INFO"),
])
def test_log_level_falls_back_to_info(value: Optional[str], expected: str, monkeypatch: pytest.MonkeyPatch) -> None:
    if value is None:
        monkeypatch.delenv("LOG_LEVEL", raising=False)
    else:
        monkeypatch.setenv("LOG_LEVEL", value)
    assert fetcher_run.log_level() == expected


def test_run_with_an_unknown_log_level_does_not_crash(env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LOG_LEVEL", "verbose")
    assert fetcher_run.run_fetcher("out.json", lambda: {"status": "success", "metadata": OK}, LOG) == 0


def test_dotenv_path_is_the_nearest_one_at_or_above_the_entry(tmp_path: Path) -> None:
    fetcher_dir = tmp_path / "fetchers" / "datadog" / "agent_hosts"
    fetcher_dir.mkdir(parents=True)
    (tmp_path / ".env").write_text("A=root\n")
    assert fetcher_run.dotenv_path(fetcher_dir) == tmp_path / ".env"
    (tmp_path / "fetchers" / "datadog" / ".env").write_text("A=category\n")
    assert fetcher_run.dotenv_path(fetcher_dir) == tmp_path / "fetchers" / "datadog" / ".env"


# With no start, dotenv_path() finds the entry the way a real run does: `__main__.__file__`
# (python fetcher.py, runpy), else sys.argv[0].
def test_dotenv_path_starts_from_the_main_module_by_default(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fetcher_dir = tmp_path / "fetchers" / "datadog" / "agent_hosts"
    fetcher_dir.mkdir(parents=True)
    (tmp_path / "fetchers" / ".env").write_text("A=fetchers\n")
    monkeypatch.setattr(sys.modules["__main__"], "__file__", str(fetcher_dir / "fetcher.py"), raising=False)
    monkeypatch.setattr(sys, "argv", ["/somewhere/else.py"])
    assert fetcher_run.dotenv_path() == tmp_path / "fetchers" / ".env"


def test_dotenv_path_falls_back_to_argv0_without_a_main_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fetcher_dir = tmp_path / "fetchers" / "datadog" / "agent_hosts"
    fetcher_dir.mkdir(parents=True)
    (fetcher_dir / ".env").write_text("A=entry\n")
    monkeypatch.delattr(sys.modules["__main__"], "__file__", raising=False)
    monkeypatch.setattr(sys, "argv", [str(fetcher_dir / "fetcher.py")])
    assert fetcher_run.dotenv_path() == fetcher_dir / ".env"


def test_run_fetcher_loads_dotenv_before_logging(env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A LOG_LEVEL set only in .env reaches logging.basicConfig, so .env must load first."""
    dotenv = env / ".env"
    dotenv.write_text("LOG_LEVEL=DEBUG\nPILOT_RUN_TEST_VAR=from-dotenv\n")
    monkeypatch.delenv("PYTHON_DOTENV_DISABLED")
    for var in ("LOG_LEVEL", "PILOT_RUN_TEST_VAR"):  # set, then delete: the undo also clears what .env sets
        monkeypatch.setenv(var, "")
        monkeypatch.delenv(var)
    monkeypatch.setattr(fetcher_run, "dotenv_path", lambda: dotenv)
    levels = []
    monkeypatch.setattr(fetcher_run.logging, "basicConfig", lambda **kwargs: levels.append(kwargs["level"]))
    seen = {}

    def collect() -> Dict[str, Any]:
        seen["var"] = os.environ.get("PILOT_RUN_TEST_VAR")
        return {"status": "success", "metadata": OK}

    assert fetcher_run.run_fetcher("out.json", collect, LOG) == 0
    assert levels == ["DEBUG"]
    assert seen["var"] == "from-dotenv"
