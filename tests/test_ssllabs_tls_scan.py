"""Unit tests for fetchers/ssllabs/tls_scan."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from unittest.mock import MagicMock

import requests

REPO_ROOT = Path(__file__).resolve().parent.parent
FETCHER_PATH = REPO_ROOT / "fetchers" / "ssllabs" / "tls_scan" / "fetcher.py"


def _load_fetcher():
    spec = importlib.util.spec_from_file_location("ssllabs_tls_scan_fetcher", FETCHER_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _resp(status_code: int, payload: dict | None = None, text: str = "") -> MagicMock:
    r = MagicMock(spec=requests.Response)
    r.status_code = status_code
    r.text = text or (json.dumps(payload) if payload is not None else "")
    if payload is not None:
        r.json.return_value = payload
    else:
        r.json.side_effect = ValueError("no json")
    return r


def _ready_payload(grade: str = "A+", *, tls_1_0: bool = False, heartbleed: bool = False) -> dict:
    protocols = [{"name": "TLS", "version": "1.3"}, {"name": "TLS", "version": "1.2"}]
    if tls_1_0:
        protocols.append({"name": "TLS", "version": "1.0"})
    return {
        "status": "READY",
        "certs": [{"notAfter": 1893456000000}],  # 2030-01-01
        "endpoints": [
            {
                "ipAddress": "203.0.113.10",
                "grade": grade,
                "hasWarnings": False,
                "details": {
                    "forwardSecrecy": 4,
                    "heartbleed": heartbleed,
                    "poodle": False,
                    "poodleTls": 1,
                    "vulnBeast": False,
                    "freak": False,
                    "drownVulnerable": False,
                    "openSslCcs": 1,
                    "openSSLLuckyMinus20": 1,
                    "supportsRc4": False,
                    "rc4WithModern": False,
                    "rc4Only": False,
                    "protocols": protocols,
                },
            }
        ],
    }


def test_happy_path_and_summary_documented(monkeypatch, tmp_path, assert_summary_documented):
    mod = _load_fetcher()
    monkeypatch.setattr(mod.time, "sleep", lambda _s: None)

    calls = [
        _resp(200, {"status": "IN_PROGRESS"}),
        _resp(200, _ready_payload("A+")),
        _resp(200, _ready_payload("A")),
    ]
    monkeypatch.setattr(mod.requests, "get", lambda *a, **kw: calls.pop(0))
    monkeypatch.setenv("SSLLABS_EMAIL", "sec@example.com")
    monkeypatch.setenv("SSLLABS_HOSTS", "app.example.com, api.example.com")
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))

    rc = mod.main()
    assert rc == 0

    out = json.loads((tmp_path / "ssllabs_tls_scan.json").read_text())
    assert out["status"] == "success"
    assert out["hosts_scanned"] == 2
    assert out["metadata"]["partial_failure"] is False
    assert out["metadata"]["api_failures"] == []
    assert out["analysis"]["all_hosts_pass"] is True
    assert out["analysis"]["grades"] == {"app.example.com": "A+", "api.example.com": "A"}
    assert out["analysis"]["cert_expiries"]["app.example.com"] == "2030-01-01"
    assert out["summary"] == {
        "total_hosts": 2,
        "hosts_scanned_ok": 2,
        "hosts_passing": 2,
        "hosts_failing": 0,
        "hosts_with_errors": 0,
        "all_hosts_pass": True,
    }
    assert_summary_documented("ssllabs/tls_scan", out["summary"])


def test_noncompliant_grade_exits_zero_and_flags_issues(monkeypatch, tmp_path):
    mod = _load_fetcher()
    monkeypatch.setattr(mod.time, "sleep", lambda _s: None)
    monkeypatch.setattr(mod.requests, "get", lambda *a, **kw: _resp(200, _ready_payload("B", tls_1_0=True)))
    monkeypatch.setenv("SSLLABS_EMAIL", "sec@example.com")
    monkeypatch.setenv("SSLLABS_HOSTS", "legacy.example.com")
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))

    rc = mod.main()
    assert rc == 0

    out = json.loads((tmp_path / "ssllabs_tls_scan.json").read_text())
    assert out["status"] == "issues_found"
    assert out["metadata"]["partial_failure"] is False
    assert out["analysis"]["all_hosts_pass"] is False
    assert out["analysis"]["failing_hosts"] == ["legacy.example.com"]
    assert out["summary"]["hosts_passing"] == 0
    assert out["summary"]["hosts_failing"] == 1
    assert out["summary"]["all_hosts_pass"] is False


def test_capacity_529_exhaustion_fails_and_reports_rate_limited(monkeypatch, tmp_path):
    mod = _load_fetcher()
    monkeypatch.setattr(mod.time, "sleep", lambda _s: None)
    monkeypatch.setattr(mod.requests, "get", lambda *a, **kw: _resp(529, {"errors": [{"message": "Overloaded"}]}))
    status_file = tmp_path / "status.json"
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(status_file))
    monkeypatch.setenv("SSLLABS_EMAIL", "sec@example.com")
    monkeypatch.setenv("SSLLABS_HOSTS", "app.example.com")
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))

    rc = mod.main()
    assert rc == 1

    out = json.loads((tmp_path / "ssllabs_tls_scan.json").read_text())
    assert out["status"] == "error"
    assert out["metadata"]["partial_failure"] is True
    assert out["summary"]["hosts_with_errors"] == 1
    assert out["summary"]["hosts_passing"] is None
    assert out["summary"]["all_hosts_pass"] is None

    status = json.loads(status_file.read_text())
    assert status["code"] == "rate_limited"
    assert "529" in status["error"]


def test_worst_grade_selects_weakest_endpoint():
    mod = _load_fetcher()
    assert mod.worst_grade(["A+", "A", "B"]) == "B"
    assert mod.worst_grade(["A+", "A"]) == "A"
    assert mod.worst_grade(["A+"]) == "A+"
    assert mod.worst_grade([]) == "?"


def test_missing_env_reports_bad_config(monkeypatch, tmp_path):
    mod = _load_fetcher()
    monkeypatch.setattr(mod, "load_dotenv", lambda *a, **kw: False)
    status_file = tmp_path / "status.json"
    monkeypatch.delenv("SSLLABS_EMAIL", raising=False)
    monkeypatch.delenv("SSLLABS_HOSTS", raising=False)
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(status_file))
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))

    rc = mod.main()
    assert rc == 1
    status = json.loads(status_file.read_text())
    assert status["code"] == "bad_config"
