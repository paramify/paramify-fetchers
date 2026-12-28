"""Unit tests for fetchers/web/tls_scan."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest
import requests
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
FETCHER_PATH = REPO_ROOT / "fetchers" / "web" / "tls_scan" / "fetcher.py"


def _load_fetcher():
    spec = importlib.util.spec_from_file_location("web_tls_scan_fetcher", FETCHER_PATH)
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
        "certs": [
            {"id": "leaf", "notAfter": 1893456000000},  # 2030-01-01
            {"id": "intermediate", "notAfter": 1798761600000},  # 2027-01-01
        ],
        "endpoints": [
            {
                "ipAddress": "203.0.113.10",
                "statusMessage": "Ready",
                "grade": grade,
                "hasWarnings": False,
                "details": {
                    "certChains": [{"certIds": ["leaf", "intermediate"]}],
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
        _resp(200, {"messages": []}),  # info
        _resp(200, {"status": "IN_PROGRESS"}),
        _resp(200, _ready_payload("A+")),
        _resp(200, _ready_payload("A")),
    ]
    monkeypatch.setattr(mod.requests, "get", lambda *a, **kw: calls.pop(0))
    monkeypatch.setenv("WEB_TLS_SCAN_EMAIL", "sec@example.com")
    monkeypatch.setenv("WEB_TLS_SCAN_HOSTS", "app.example.com, api.example.com")
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))

    rc = mod.main()
    assert rc == 0

    out = json.loads((tmp_path / "web_tls_scan.json").read_text())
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
    assert_summary_documented("web/tls_scan", out["summary"])


def test_noncompliant_grade_exits_zero_and_flags_issues(monkeypatch, tmp_path):
    mod = _load_fetcher()
    monkeypatch.setattr(mod.time, "sleep", lambda _s: None)
    monkeypatch.setattr(mod.requests, "get", lambda *a, **kw: _resp(200, _ready_payload("B", tls_1_0=True)))
    monkeypatch.setenv("WEB_TLS_SCAN_EMAIL", "sec@example.com")
    monkeypatch.setenv("WEB_TLS_SCAN_HOSTS", "legacy.example.com")
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))

    rc = mod.main()
    assert rc == 0

    out = json.loads((tmp_path / "web_tls_scan.json").read_text())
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
    monkeypatch.setenv("WEB_TLS_SCAN_EMAIL", "sec@example.com")
    monkeypatch.setenv("WEB_TLS_SCAN_HOSTS", "app.example.com")
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))

    rc = mod.main()
    assert rc == 1

    out = json.loads((tmp_path / "web_tls_scan.json").read_text())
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
    monkeypatch.delenv("WEB_TLS_SCAN_EMAIL", raising=False)
    monkeypatch.delenv("WEB_TLS_SCAN_HOSTS", raising=False)
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(status_file))
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))

    rc = mod.main()
    assert rc == 1
    status = json.loads(status_file.read_text())
    assert status["code"] == "bad_config"


class _Clock:
    """A clock that only sleep() moves, so a test can run the fetcher past its deadline."""

    def __init__(self) -> None:
        self.now = 0.0

    def sleep(self, seconds: float) -> None:
        self.now += seconds


def _run(monkeypatch, tmp_path, hosts: str, get, info=None) -> tuple[int, dict, dict, _Clock]:
    """Run main() against `get(host, start_new)`; returns rc, evidence, reported status and the clock."""
    mod = _load_fetcher()
    clock = _Clock()

    def fake_get(url, headers, timeout, params=None):
        if params is None:
            return info or _resp(200, {"messages": []})
        result = get(params["host"], "startNew" in params)
        if isinstance(result, Exception):
            raise result
        return result

    monkeypatch.setattr(mod, "_monotonic", lambda: clock.now)
    monkeypatch.setattr(mod.time, "sleep", clock.sleep)
    monkeypatch.setattr(mod.requests, "get", fake_get)
    status_file = tmp_path / "status.json"
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(status_file))
    monkeypatch.setenv("WEB_TLS_SCAN_EMAIL", "sec@example.com")
    monkeypatch.setenv("WEB_TLS_SCAN_HOSTS", hosts)
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    rc = mod.main()
    out = json.loads((tmp_path / "web_tls_scan.json").read_text())
    return rc, out, json.loads(status_file.read_text()) if status_file.exists() else {}, clock


def test_terms_and_service_messages_are_shown_before_any_scan(monkeypatch, tmp_path, capsys):
    shown = []

    def get(host, start_new):
        shown.append(capsys.readouterr().out)
        return _resp(200, _ready_payload())

    info = _resp(200, {"messages": ["Maintenance on Sunday", "[Private] Slow down"]})
    rc, _out, _status, _clock = _run(monkeypatch, tmp_path, "app.example.com", get, info)
    assert rc == 0
    assert "https://www.ssllabs.com/downloads/Qualys_SSL_Labs_Terms_of_Use.pdf" in shown[0]
    assert "shared with Qualys" in shown[0]
    assert "Maintenance on Sunday" in shown[0]
    assert "[Private] Slow down" in shown[0]
    # `paramify run` hides any line without the marker.
    assert all(line.startswith("NOTICE: ") for line in shown[0].splitlines())


def test_nothing_is_scanned_when_service_messages_cannot_be_read(monkeypatch, tmp_path):
    scans = []
    rc, out, status, _clock = _run(
        monkeypatch, tmp_path, "a.example.com,b.example.com", lambda host, _new: scans.append(host), _resp(529)
    )
    assert rc == 1
    assert scans == []
    assert [r["status"] for r in out["results"]] == ["error", "error"]
    assert "could not read the SSL Labs service messages" in out["results"][0]["message"]
    assert out["summary"]["hosts_with_errors"] == 2
    assert out["summary"]["all_hosts_pass"] is None
    assert status["code"] == "rate_limited"


def _untested_endpoint() -> dict:
    return {"ipAddress": "2001:db8::1", "statusMessage": "Unable to connect to the server"}


def test_run_deadline_records_remaining_hosts_and_writes_evidence(monkeypatch, tmp_path):
    started = []

    def get(host, start_new):
        if start_new:
            started.append(host)
        return _resp(200, {"status": "IN_PROGRESS"})

    rc, out, status, clock = _run(monkeypatch, tmp_path, "a.example.com,b.example.com,c.example.com", get)
    assert rc == 1
    timeout = yaml.safe_load((FETCHER_PATH.parent / "fetcher.yaml").read_text())["runtime"]["timeout"]
    assert clock.now <= timeout - 60  # room for one last request to connect and read
    assert started == ["a.example.com", "b.example.com"]
    assert [r["status"] for r in out["results"]] == ["timeout"] * 3
    assert "Not scanned" in out["results"][2]["message"]
    assert len(out["metadata"]["api_failures"]) == 3
    assert out["summary"]["hosts_with_errors"] == 3
    assert status["code"] == "target_unreachable"


def test_poll_limit_times_out_one_host(monkeypatch, tmp_path):
    rc, out, status, clock = _run(
        monkeypatch, tmp_path, "slow.example.com", lambda host, start_new: _resp(200, {"status": "IN_PROGRESS"})
    )
    assert rc == 1
    assert clock.now == 40 * 30
    assert out["results"][0]["message"] == "Scan did not complete in time"
    assert out["results"][0]["status"] == "timeout"
    assert out["summary"]["all_hosts_pass"] is None
    assert status["code"] == "target_unreachable"


def test_failed_polls_are_retried_without_an_extra_wait(monkeypatch, tmp_path):
    replies = [
        requests.exceptions.ReadTimeout("read timed out"),  # starting the scan
        _resp(200, {"status": "IN_PROGRESS"}),
        requests.exceptions.ReadTimeout("read timed out"),
        _resp(529, {"errors": [{"message": "Overloaded"}]}),
        _resp(200, _ready_payload()),
    ]
    rc, out, _status, clock = _run(monkeypatch, tmp_path, "app.example.com", lambda *_: replies.pop(0))
    assert rc == 0
    assert out["summary"]["all_hosts_pass"] is True
    assert clock.now == 45 + 3 * 30


def test_timeout_reports_why_the_last_poll_failed(monkeypatch, tmp_path):
    def get(host, start_new):
        return _resp(200, {"status": "IN_PROGRESS"}) if start_new else _resp(529, {"errors": [{"message": "Busy"}]})

    rc, out, status, _clock = _run(monkeypatch, tmp_path, "app.example.com", get)
    assert rc == 1
    assert out["results"][0]["status"] == "timeout"
    assert "the last poll failed" in out["results"][0]["message"]
    assert "529" in status["error"]
    assert status["code"] == "rate_limited"


def test_network_error_starting_the_scan_is_target_unreachable(monkeypatch, tmp_path):
    rc, out, status, _clock = _run(
        monkeypatch, tmp_path, "app.example.com", lambda *_: requests.exceptions.ConnectionError("refused")
    )
    assert rc == 1
    assert out["metadata"]["api_failures"][0]["type"] == "ConnectionError"
    assert status["code"] == "target_unreachable"


def test_scan_status_error_fails_with_the_ssl_labs_message(monkeypatch, tmp_path):
    payload = {"status": "ERROR", "statusMessage": "Unable to resolve domain name"}
    rc, out, status, _clock = _run(monkeypatch, tmp_path, "gone.example.com", lambda *_: _resp(200, payload))
    assert rc == 1
    assert out["results"] == [
        {"host": "gone.example.com", "status": "error", "message": "Unable to resolve domain name"}
    ]
    assert out["summary"]["hosts_passing"] is None
    assert status["code"] == "partial_failure"


def test_http_400_errors_body_is_bad_config(monkeypatch, tmp_path):
    payload = {"errors": [{"field": "host", "message": "Invalid host"}]}
    rc, out, status, _clock = _run(monkeypatch, tmp_path, "bad_host", lambda *_: _resp(400, payload))
    assert rc == 1
    assert out["metadata"]["api_failures"][0]["message"] == "Invalid host"
    assert out["summary"]["all_hosts_pass"] is None
    assert status["code"] == "bad_config"


def test_partial_run_separates_failing_hosts_from_error_hosts(monkeypatch, tmp_path):
    replies = {
        "good.example.com": _resp(200, _ready_payload()),
        "weak.example.com": _resp(200, _ready_payload("B")),
        "gone.example.com": _resp(200, {"status": "ERROR", "statusMessage": "Unable to resolve domain name"}),
    }
    rc, out, _status, _clock = _run(monkeypatch, tmp_path, ",".join(replies), lambda host, _new: replies[host])
    assert rc == 1
    assert out["results"][0]["pass"] is True
    assert out["analysis"]["failing_hosts"] == ["weak.example.com"]
    assert out["analysis"]["error_hosts"] == ["gone.example.com"]
    assert out["analysis"]["all_hosts_pass"] is None
    assert out["summary"] == {
        "total_hosts": 3,
        "hosts_scanned_ok": None,
        "hosts_passing": None,
        "hosts_failing": None,
        "hosts_with_errors": 1,
        "all_hosts_pass": None,
    }


def test_untested_endpoint_is_null_and_fails_the_run(monkeypatch, tmp_path):
    payload = _ready_payload()
    payload["endpoints"].append(_untested_endpoint())
    rc, out, status, _clock = _run(monkeypatch, tmp_path, "app.example.com", lambda *_: _resp(200, payload))
    assert rc == 1
    host = out["results"][0]
    assert (host["status"], host["pass"], host["overall_grade"]) == ("incomplete", None, None)
    tested, untested = host["endpoints"]
    assert tested["protocols"]["tls_1_0_insecure"] is False
    assert untested["status_message"] == "Unable to connect to the server"
    for group in ("protocols", "vulnerabilities", "rc4"):
        assert set(untested[group].values()) == {None}
    assert out["analysis"]["failing_hosts"] == []
    assert out["analysis"]["error_hosts"] == ["app.example.com"]
    assert out["summary"]["hosts_with_errors"] == 1
    assert out["summary"]["hosts_passing"] is None
    assert "Unable to connect to the server" in status["error"]


def test_tested_endpoint_failure_stands_when_another_endpoint_is_untested(monkeypatch, tmp_path):
    payload = _ready_payload("B", tls_1_0=True)
    payload["endpoints"].append(_untested_endpoint())
    rc, out, _status, _clock = _run(monkeypatch, tmp_path, "app.example.com", lambda *_: _resp(200, payload))
    assert rc == 1
    assert out["results"][0]["pass"] is False
    assert out["analysis"]["failing_hosts"] == ["app.example.com"]
    assert out["analysis"]["error_hosts"] == ["app.example.com"]


def test_ready_host_without_endpoints_is_an_error(monkeypatch, tmp_path):
    rc, out, _status, _clock = _run(
        monkeypatch, tmp_path, "app.example.com", lambda *_: _resp(200, {"status": "READY", "endpoints": []})
    )
    assert rc == 1
    assert out["results"][0]["pass"] is None
    assert out["summary"]["hosts_with_errors"] == 1


@pytest.mark.parametrize(
    ("field", "name", "value", "expected"),
    [
        ("poodleTls", "poodle_tls", -3, None),
        ("poodleTls", "poodle_tls", -1, None),
        ("poodleTls", "poodle_tls", 0, None),
        ("poodleTls", "poodle_tls", 1, False),
        ("poodleTls", "poodle_tls", 2, True),
        ("openSslCcs", "open_ssl_ccs", -1, None),
        ("openSslCcs", "open_ssl_ccs", 0, None),
        ("openSslCcs", "open_ssl_ccs", 1, False),
        ("openSslCcs", "open_ssl_ccs", 2, True),
        ("openSslCcs", "open_ssl_ccs", 3, True),
        ("openSSLLuckyMinus20", "lucky_minus20", -1, None),
        ("openSSLLuckyMinus20", "lucky_minus20", 1, False),
        ("openSSLLuckyMinus20", "lucky_minus20", 2, True),
        ("drownErrors", "drown", True, None),
    ],
)
def test_only_a_detected_vulnerability_fails_the_endpoint(field, name, value, expected):
    mod = _load_fetcher()
    payload = _ready_payload()
    payload["endpoints"][0]["details"][field] = value
    summary = mod.summarize_endpoint(payload["endpoints"][0], payload["certs"])
    assert summary["vulnerabilities"][name] is expected
    assert mod.endpoint_passes(summary) is (expected is not True)


def test_tls_1_1_fails_the_endpoint():
    mod = _load_fetcher()
    payload = _ready_payload("A")
    payload["endpoints"][0]["details"]["protocols"].append({"name": "TLS", "version": "1.1"})
    assert mod.endpoint_passes(mod.summarize_endpoint(payload["endpoints"][0], payload["certs"])) is False


def test_cert_expiry_is_the_earliest_server_certificate(monkeypatch, tmp_path):
    payload = _ready_payload()
    second = json.loads(json.dumps(payload["endpoints"][0]))
    second["details"]["certChains"] = [
        {"certIds": ["sooner", "intermediate"]},
        {"certIds": ["default-site"], "noSni": True},
    ]
    payload["endpoints"].append(second)
    payload["certs"] += [
        {"id": "sooner", "notAfter": 1861920000000},  # 2029-01-01
        {"id": "default-site", "notAfter": 1704067200000},  # 2024-01-01
    ]
    rc, out, _status, _clock = _run(monkeypatch, tmp_path, "app.example.com", lambda *_: _resp(200, payload))
    assert rc == 0
    host = out["results"][0]
    assert [ep["cert_expiry"] for ep in host["endpoints"]] == ["2030-01-01", "2029-01-01"]
    assert host["cert_expiry"] == "2029-01-01"


def test_forward_secrecy_uses_the_highest_bit():
    mod = _load_fetcher()
    assert mod.forward_secrecy_label(7) == mod.FORWARD_SECRECY_LABELS[4]
    assert mod.forward_secrecy_label(3) == mod.FORWARD_SECRECY_LABELS[2]
    assert mod.forward_secrecy_label(0) == "No"
    assert mod.forward_secrecy_label(None) is None
