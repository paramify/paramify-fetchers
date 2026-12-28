"""A credential with stray whitespace or a line break stays out of the evidence and the status file.

Each fetcher runs as a script with the real `requests`, which refuses such a header before it opens a
connection, so nothing is sent. Every value here is synthetic.
"""

from __future__ import annotations

import http.client
import runpy
import sys
from pathlib import Path

import pytest
import requests

REPO_ROOT = Path(__file__).resolve().parent.parent
FETCHERS = REPO_ROOT / "fetchers"

FIRST, SECOND = "fake-first-half", "fake-second-half"
URL = "https://api.example.invalid"

GITLAB = {"GITLAB_URL": URL, "GITLAB_PROJECT_ID": "group/project", "FEDRAMP_CERT_PACKAGE_URI": f"{URL}/cpo",
          "GITLAB_ACCESS_LABELS": "access", "GITLAB_INCIDENT_LABELS": "incident"}
S1 = {"SENTINELONE_API_URL": URL}
PARAMIFY = {"PARAMIFY_API_BASE_URL": URL, "PARAMIFY_PROJECT_ID": "p1", "PARAMIFY_CERT_PACKAGE_URI": f"{URL}/cpo",
            "PARAMIFY_REPORT_FROM": "2026-01-01", "PARAMIFY_VALIDATOR_TAG": "ksi"}
CASES = {
    **{f"gitlab/{n}": ("GITLAB_API_TOKEN", GITLAB) for n in (
        "access_tickets", "build_provenance", "ci_cd_pipeline_config", "incidents", "merge_request_summary",
        "project_settings", "project_summary", "significant_change_notifications")},
    **{f"sentinelone/{n}": ("SENTINELONE_API_TOKEN", S1) for n in (
        "activities", "agents", "cloud_detection_rules", "policies", "sites", "user_config", "xdr_assets")},
    **{f"rippling/{n}": ("RIPPLING_API_TOKEN", {}) for n in ("all_employees", "current_employees", "devices")},
    "knowbe4/discovery_beta": ("KNOWBE4_API_KEY", {"KNOWBE4_REGION": "us"}),
    "splunk/data_inputs": ("SPLUNK_TOKEN", {"SPLUNK_BASE_URL": URL}),
    "loki/log_ingestion": ("LOKI_TOKEN", {"LOKI_BASE_URL": URL, "LOKI_EXPECTED_SOURCES": 'pods={app="web"}'}),
    "alertmanager/alert_delivery": ("ALERTMANAGER_TOKEN", {"ALERTMANAGER_BASE_URL": URL}),
    "okta/phishing_resistant_mfa": ("OKTA_API_TOKEN", {"OKTA_ORG_URL": URL}),
    "paramify/vulnerability_detail_report": ("PARAMIFY_API_TOKEN", PARAMIFY),
    "paramify/validator_results": ("PARAMIFY_API_TOKEN", PARAMIFY),
}


@pytest.fixture
def run(monkeypatch, tmp_path):
    def _run(name, token):
        variable, env = CASES[name]
        for key, value in {**env, variable: token, "EVIDENCE_DIR": str(tmp_path / "evidence"),
                           "FETCHER_STATUS_FILE": str(tmp_path / "status.json")}.items():
            monkeypatch.setenv(key, value)
        path = str(FETCHERS / name / "fetcher.py")
        monkeypatch.setattr(sys, "path", list(sys.path))
        monkeypatch.setattr(sys, "argv", [path])
        monkeypatch.setattr("dotenv.load_dotenv", lambda *a, **k: False)
        monkeypatch.setattr("time.sleep", lambda _: None)  # the waits between retries
        with pytest.raises(SystemExit) as stopped:
            runpy.run_path(path, run_name="__main__")
        evidence = "".join(p.read_text() for p in (tmp_path / "evidence").glob("*.json"))
        status = (tmp_path / "status.json").read_text()
        return stopped.value.code, evidence, status
    return _run


@pytest.mark.parametrize("name", CASES)
def test_a_line_break_inside_the_token_is_not_quoted(run, name):
    code, evidence, status = run(name, f"{FIRST}\n{SECOND}")
    assert code == 1
    for text in (evidence, status):
        assert FIRST not in text and SECOND not in text
    assert "InvalidHeader" in evidence + status


@pytest.mark.parametrize("name", CASES)
def test_whitespace_around_the_token_is_removed(run, monkeypatch, name):
    sent = []

    def send(self, request, **kwargs):
        sent.append(dict(request.headers))
        raise requests.exceptions.SSLError("synthetic failure")

    monkeypatch.setattr(requests.Session, "send", send)
    code, evidence, _ = run(name, f" {FIRST}\r\n")
    assert code == 1
    assert sent and all(any(v.endswith(FIRST) for v in headers.values()) for headers in sent)
    assert FIRST not in evidence


def test_error_text_drops_only_the_errors_that_quote_a_header(monkeypatch):
    monkeypatch.setattr(sys, "path", [str(FETCHERS / "_lib"), *sys.path])
    from fetcher_status import error_text

    connection = http.client.HTTPConnection("api.example.invalid")
    connection.putrequest("GET", "/")
    with pytest.raises(ValueError) as from_http_client:
        connection.putheader("Authorization", f"Bearer {FIRST}\n")
    for error in (from_http_client.value, requests.exceptions.InvalidHeader(f"bad value: {FIRST}")):
        assert FIRST in str(error)
        assert FIRST not in error_text(error) and "line break" in error_text(error)
    for error in (RuntimeError("API Error: 401 Unauthorized"), ValueError("not JSON"),
                  requests.exceptions.ConnectionError("no route to host")):
        assert error_text(error) == str(error)
