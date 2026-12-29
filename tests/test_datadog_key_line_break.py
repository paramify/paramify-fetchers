"""A Datadog key with a line break in it fails the run, and the key is written nowhere.

`requests` and `http.client` refuse such a header and quote its value in the error. Each fetcher runs as a script,
like the runner starts it, against a closed local port, so nothing is sent. Every key here is made up. The fetchers
and files come from the directory listing, so a new Datadog fetcher is checked with no change here.
"""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import requests

DATADOG = Path(__file__).resolve().parent.parent / "fetchers" / "datadog"
sys.path.insert(0, str(DATADOG / "_shared"))

import datadog_paging  # noqa: E402

FETCHERS = sorted(p.parent.name for p in DATADOG.glob("*/fetcher.yaml"))
SOURCES = sorted(str(p.relative_to(DATADOG)) for p in DATADOG.glob("*/*.py"))
FIRST, SECOND = "fake-first-half", "fake-second-half"
# The types an `except` can name and catch a refused header with (ValueError also covers http.client's own error).
CATCHES_A_REFUSED_HEADER = {c.__name__ for c in requests.exceptions.InvalidHeader.__mro__}
KEYS = {"at its end": f"{FIRST}{SECOND}\n", "in the middle": f"{FIRST}\n{SECOND}"}


@pytest.mark.parametrize("where", KEYS)
@pytest.mark.parametrize("variable", ["DATADOG_API_KEY", "DATADOG_APP_KEY"])
@pytest.mark.parametrize("name", FETCHERS)
def test_a_key_with_a_line_break_is_written_nowhere(tmp_path, name, variable, where):
    evidence, status = tmp_path / "evidence", tmp_path / "status.json"
    env = {"PATH": os.environ["PATH"], "PYTHON_DOTENV_DISABLED": "1", "NO_PROXY": "*",
           "DATADOG_BASE_URL": "http://127.0.0.1:9", "DATADOG_API_KEY": "fake-api-key",
           "DATADOG_APP_KEY": "fake-app-key", variable: KEYS[where],
           "EVIDENCE_DIR": str(evidence), "FETCHER_STATUS_FILE": str(status)}
    ran = subprocess.run([sys.executable, "fetcher.py"], cwd=DATADOG / name, env=env, capture_output=True,
                         text=True, timeout=60)
    files = list(evidence.iterdir())
    assert ran.returncode == 1 and len(files) == 1, ran.stderr
    written = {"evidence": files[0].read_text(), "status": status.read_text(), "stdout": ran.stdout,
               "stderr": ran.stderr}
    assert [k for k, text in written.items() if FIRST in text or SECOND in text] == []
    assert "check the credential for a line break" in json.loads(written["status"])["error"]


def _own_text(handler: ast.ExceptHandler) -> list[int]:
    """The lines where a handler turns the error it caught into text itself, not with error_text."""
    def is_error(node: ast.AST) -> bool:
        return isinstance(node, ast.Name) and node.id == handler.name

    lines = []
    for node in ast.walk(handler):
        if isinstance(node, ast.FormattedValue):
            quoted = is_error(node.value)
        elif isinstance(node, ast.Call):
            called = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
            quoted = any(map(is_error, node.args)) and called in {
                "str", "repr", "format", "print", "debug", "info", "warning", "error", "critical", "exception"}
        else:
            quoted = False
        if quoted:
            lines.append(node.lineno)
    return lines


@pytest.mark.parametrize("source", SOURCES)
def test_no_handler_keeps_an_errors_own_text(source):
    """Also covers the handlers a refused key does not reach today, such as a fetcher's catch-all."""
    tree = ast.parse((DATADOG / source).read_text())
    handlers = [n for n in ast.walk(tree) if isinstance(n, ast.ExceptHandler) and n.name and n.type
                and CATCHES_A_REFUSED_HEADER & {getattr(t, "id", getattr(t, "attr", "")) for t in ast.walk(n.type)}]
    assert [line for h in handlers for line in _own_text(h)] == []


@pytest.mark.parametrize("cause, ending", [
    (requests.exceptions.HTTPError("401 Error"), "0 record(s): HTTPError: 401 Error"),
    (requests.exceptions.InvalidHeader(f"bad value: {FIRST}"), "0 record(s): InvalidHeader: a request header is not "
                                                               "valid; check the credential for a line break"),
])
def test_a_failed_request_names_its_error_type_once(cause, ending):
    assert str(datadog_paging.PagingError("Datadog list hosts", "start=0", 0, [], cause)).endswith(ending)
