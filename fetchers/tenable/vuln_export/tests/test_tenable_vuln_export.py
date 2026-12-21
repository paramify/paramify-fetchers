"""
Tests for the tenable_vuln_export fetcher.

A ThreadingHTTPServer stands in for Tenable so the full flow
(initiate → poll status → download chunks) runs without real credentials.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

FETCHER_PATH = Path(__file__).resolve().parent.parent / "fetcher.py"

EXPORT_UUID = "test-uuid-1234"

FINDING = {
    "finding_id": "f1",
    "state": "OPEN",
    "severity": "high",
    "severity_id": 3,
    "asset": {"uuid": "a1", "hostname": "host1", "ipv4": "10.0.0.1"},
    "plugin": {"id": 99999, "name": "Test Plugin", "cvss_base_score": 7.5},
    "port": {"port": 443, "protocol": "TCP"},
    "output": "Plugin output\nwith newline",
}


# ---------------------------------------------------------------------------
# Mock server helpers
# ---------------------------------------------------------------------------

class _TenableBase(BaseHTTPRequestHandler):
    export_status: int = 200
    # List of status poll responses, consumed one per GET; last entry repeats.
    poll_responses: list = [
        {"status": "FINISHED", "chunks_available": [1], "total_chunks": 1,
         "chunks_failed": [], "chunks_cancelled": []}
    ]
    chunk_body: bytes = json.dumps([FINDING]).encode()
    chunk_status: int = 200

    _poll_idx: int = 0
    _poll_lock: threading.Lock = threading.Lock()
    _last_export_body: bytes = b""
    _body_lock: threading.Lock = threading.Lock()

    def do_POST(self):  # noqa: N802
        if self.path.endswith("/vulns/export"):
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length) if length else b""
            with self.__class__._body_lock:
                self.__class__._last_export_body = body
            resp = json.dumps({"export_uuid": EXPORT_UUID}).encode()
            self.send_response(self.export_status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)
        else:
            self.send_response(404)
            self.end_headers()

    def do_GET(self):  # noqa: N802
        if f"/vulns/export/{EXPORT_UUID}/status" in self.path:
            with self.__class__._poll_lock:
                idx = self.__class__._poll_idx
                self.__class__._poll_idx = min(idx + 1, len(self.__class__.poll_responses) - 1)
            body = json.dumps(self.__class__.poll_responses[idx]).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif f"/vulns/export/{EXPORT_UUID}/chunks/" in self.path:
            self.send_response(self.chunk_status)
            if self.chunk_status == 200:
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(self.chunk_body)))
            self.end_headers()
            self.wfile.write(self.chunk_body)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, *_):
        pass


def make_handler(**overrides) -> type:
    attrs = {k: v for k, v in overrides.items()}
    attrs.setdefault("_poll_idx", 0)
    attrs.setdefault("_poll_lock", threading.Lock())
    attrs.setdefault("_last_export_body", b"")
    attrs.setdefault("_body_lock", threading.Lock())
    return type("_Handler", (_TenableBase,), attrs)


@contextmanager
def mock_server(handler_cls):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    url = f"http://127.0.0.1:{httpd.server_address[1]}"
    try:
        yield url, handler_cls
    finally:
        httpd.shutdown()
        httpd.server_close()
        t.join(timeout=5)


def run_fetcher(base_url, evidence_dir, extra_env=None):
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": os.environ.get("HOME", ""),
        "TENABLE_ACCESS_KEY": "test-access-key",
        "TENABLE_SECRET_KEY": "test-secret-key",
        "TENABLE_API_BASE_URL": base_url,
        "EVIDENCE_DIR": str(evidence_dir),
        "TENABLE_EXPORT_POLL_SECONDS": "0.01",
        "LOG_LEVEL": "WARNING",
        "_TENABLE_ALLOW_HTTP": "1",
    }
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [sys.executable, str(FETCHER_PATH)],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )


# ---------------------------------------------------------------------------
# Happy path
# ---------------------------------------------------------------------------

def test_success_exits_zero():
    with tempfile.TemporaryDirectory() as d:
        with mock_server(make_handler()) as (url, _):
            result = run_fetcher(url, d)
    assert result.returncode == 0, result.stderr


def test_output_csv_written():
    with tempfile.TemporaryDirectory() as d:
        with mock_server(make_handler()) as (url, _):
            run_fetcher(url, d)
        csv_path = Path(d) / "tenable_vuln_export.csv"
        assert csv_path.exists()
        content = csv_path.read_text()
    assert "finding_id" in content  # header present
    assert "f1" in content           # finding row present


# ---------------------------------------------------------------------------
# Export request body — must-fix 1 (state + last_found filters)
# ---------------------------------------------------------------------------

def test_export_request_includes_state_filter():
    handler = make_handler()
    with tempfile.TemporaryDirectory() as d:
        with mock_server(handler) as (url, cls):
            run_fetcher(url, d)
            body = json.loads(cls._last_export_body)
    assert body["filters"]["state"] == ["OPEN", "REOPENED"]


def test_export_request_includes_last_found_filter():
    handler = make_handler()
    with tempfile.TemporaryDirectory() as d:
        with mock_server(handler) as (url, cls):
            run_fetcher(url, d)
            body = json.loads(cls._last_export_body)
    assert "last_found" in body["filters"]
    assert "lower_bound" in body["filters"]["last_found"]


def test_last_found_days_env_changes_lower_bound():
    handler = make_handler()
    with tempfile.TemporaryDirectory() as d:
        with mock_server(handler) as (url, cls):
            run_fetcher(url, d, extra_env={"TENABLE_EXPORT_LAST_FOUND_DAYS": "30"})
            body30 = json.loads(cls._last_export_body)
        cls._last_export_body = b""
        cls._poll_idx = 0
        with mock_server(make_handler()) as (url2, cls2):
            run_fetcher(url2, d, extra_env={"TENABLE_EXPORT_LAST_FOUND_DAYS": "365"})
            body365 = json.loads(cls2._last_export_body)
    assert body365["filters"]["last_found"]["lower_bound"] < body30["filters"]["last_found"]["lower_bound"]


# ---------------------------------------------------------------------------
# Failed chunks — must-fix 2
# ---------------------------------------------------------------------------

def test_failed_chunks_exits_nonzero():
    handler = make_handler(poll_responses=[{
        "status": "FINISHED",
        "chunks_available": [1],
        "chunks_failed": [2],
        "chunks_cancelled": [],
        "total_chunks": 2,
    }])
    with tempfile.TemporaryDirectory() as d:
        with mock_server(handler) as (url, _):
            result = run_fetcher(url, d)
    assert result.returncode != 0


def test_cancelled_chunks_exits_nonzero():
    handler = make_handler(poll_responses=[{
        "status": "FINISHED",
        "chunks_available": [1],
        "chunks_failed": [],
        "chunks_cancelled": [2],
        "total_chunks": 2,
    }])
    with tempfile.TemporaryDirectory() as d:
        with mock_server(handler) as (url, _):
            result = run_fetcher(url, d)
    assert result.returncode != 0


def test_total_chunks_mismatch_exits_nonzero():
    handler = make_handler(poll_responses=[{
        "status": "FINISHED",
        "chunks_available": [1],
        "chunks_failed": [],
        "chunks_cancelled": [],
        "total_chunks": 3,
    }])
    with tempfile.TemporaryDirectory() as d:
        with mock_server(handler) as (url, _):
            result = run_fetcher(url, d)
    assert result.returncode != 0


def test_failed_chunks_no_output_file():
    handler = make_handler(poll_responses=[{
        "status": "FINISHED",
        "chunks_available": [1],
        "chunks_failed": [2],
        "chunks_cancelled": [],
        "total_chunks": 2,
    }])
    with tempfile.TemporaryDirectory() as d:
        with mock_server(handler) as (url, _):
            run_fetcher(url, d)
        assert not (Path(d) / "tenable_vuln_export.csv").exists()


# ---------------------------------------------------------------------------
# Empty export — must-fix 3
# ---------------------------------------------------------------------------

def test_empty_export_exits_nonzero_by_default():
    handler = make_handler(chunk_body=json.dumps([]).encode())
    with tempfile.TemporaryDirectory() as d:
        with mock_server(handler) as (url, _):
            result = run_fetcher(url, d)
    assert result.returncode != 0


def test_empty_export_allow_empty_exits_zero():
    handler = make_handler(chunk_body=json.dumps([]).encode())
    with tempfile.TemporaryDirectory() as d:
        with mock_server(handler) as (url, _):
            result = run_fetcher(url, d, extra_env={"TENABLE_ALLOW_EMPTY": "true"})
    assert result.returncode == 0


def test_no_chunks_exits_nonzero_by_default():
    handler = make_handler(poll_responses=[{
        "status": "FINISHED",
        "chunks_available": [],
        "chunks_failed": [],
        "chunks_cancelled": [],
        "total_chunks": 0,
    }])
    with tempfile.TemporaryDirectory() as d:
        with mock_server(handler) as (url, _):
            result = run_fetcher(url, d)
    assert result.returncode != 0


# ---------------------------------------------------------------------------
# Polling
# ---------------------------------------------------------------------------

def test_polls_through_processing_state():
    handler = make_handler(poll_responses=[
        {"status": "PROCESSING", "chunks_available": [], "chunks_failed": [],
         "chunks_cancelled": [], "total_chunks": 0},
        {"status": "PROCESSING", "chunks_available": [], "chunks_failed": [],
         "chunks_cancelled": [], "total_chunks": 0},
        {"status": "FINISHED", "chunks_available": [1], "chunks_failed": [],
         "chunks_cancelled": [], "total_chunks": 1},
    ])
    with tempfile.TemporaryDirectory() as d:
        with mock_server(handler) as (url, _):
            result = run_fetcher(url, d)
    assert result.returncode == 0, result.stderr


def test_error_status_exits_nonzero():
    handler = make_handler(poll_responses=[
        {"status": "ERROR", "chunks_available": [], "chunks_failed": [],
         "chunks_cancelled": [], "total_chunks": 0}
    ])
    with tempfile.TemporaryDirectory() as d:
        with mock_server(handler) as (url, _):
            result = run_fetcher(url, d)
    assert result.returncode != 0


# ---------------------------------------------------------------------------
# Auth failures
# ---------------------------------------------------------------------------

def test_auth_rejected_exits_nonzero():
    handler = make_handler(export_status=401)
    with tempfile.TemporaryDirectory() as d:
        with mock_server(handler) as (url, _):
            result = run_fetcher(url, d)
    assert result.returncode != 0


def test_missing_access_key_exits_nonzero():
    with tempfile.TemporaryDirectory() as d:
        result = subprocess.run(
            [sys.executable, str(FETCHER_PATH)],
            env={
                "PATH": os.environ.get("PATH", ""),
                "HOME": os.environ.get("HOME", ""),
                "TENABLE_SECRET_KEY": "s",
                "EVIDENCE_DIR": d,
            },
            capture_output=True, text=True, timeout=10,
        )
    assert result.returncode != 0


# ---------------------------------------------------------------------------
# Flattening rules
# ---------------------------------------------------------------------------

def test_flattening_nested_dict():
    from fetchers.tenable.vuln_export.fetcher import _flatten_record
    result = _flatten_record({"asset": {"uuid": "u1", "hostname": "h1"}})
    assert result == {"asset_uuid": "u1", "asset_hostname": "h1"}


def test_flattening_list_of_scalars():
    from fetchers.tenable.vuln_export.fetcher import _flatten_value
    assert _flatten_value(["CVE-1", "CVE-2"]) == "CVE-1, CVE-2"


def test_flattening_list_of_dicts():
    from fetchers.tenable.vuln_export.fetcher import _flatten_value
    val = _flatten_value([{"type": "cve", "id": "CVE-1"}])
    assert json.loads(val) == [{"type": "cve", "id": "CVE-1"}]


def test_flattening_none_is_empty_string():
    from fetchers.tenable.vuln_export.fetcher import _flatten_value
    assert _flatten_value(None) == ""


def test_flattening_bool():
    from fetchers.tenable.vuln_export.fetcher import _flatten_value
    assert _flatten_value(True) == "true"
    assert _flatten_value(False) == "false"


# ---------------------------------------------------------------------------
# Failure status file
# ---------------------------------------------------------------------------

def test_status_file_written_on_auth_failure():
    handler = make_handler(export_status=401)
    with tempfile.TemporaryDirectory() as d:
        status_file = Path(d) / "status.json"
        with mock_server(handler) as (url, _):
            run_fetcher(url, d, extra_env={"FETCHER_STATUS_FILE": str(status_file)})
        assert status_file.exists(), "FETCHER_STATUS_FILE was not written on failure"
        payload = json.loads(status_file.read_text())
        assert "error" in payload
        assert payload.get("code") == "auth_failed"


def test_status_file_written_on_failed_chunks():
    handler = make_handler(poll_responses=[{
        "status": "FINISHED",
        "chunks_available": [1],
        "chunks_failed": [2],
        "chunks_cancelled": [],
        "total_chunks": 2,
    }])
    with tempfile.TemporaryDirectory() as d:
        status_file = Path(d) / "status.json"
        with mock_server(handler) as (url, _):
            run_fetcher(url, d, extra_env={"FETCHER_STATUS_FILE": str(status_file)})
        assert status_file.exists()
        payload = json.loads(status_file.read_text())
        assert payload.get("code") == "partial_failure"
