"""The Okta collectors call the management paths Okta documents.

A wrong path is what failed a live Okta for Government run: HTTP 400 for
policy type AUTHENTICATOR_ENROLLMENT, HTTP 405 for /threatInsight and
/workflows. These tests stub the HTTP client and assert the paths, so they
do not need a token or a network.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
CORE = REPO_ROOT / "fetchers" / "okta" / "_shared" / "okta_iam_core.py"
AUTHENTICATORS = REPO_ROOT / "fetchers" / "okta" / "authenticators" / "fetcher.sh"


@pytest.fixture
def okta_client(monkeypatch):
    import importlib.util

    monkeypatch.setenv("OKTA_ORG_URL", "https://example.okta.com")
    monkeypatch.setenv("OKTA_API_TOKEN", "token")
    spec = importlib.util.spec_from_file_location("okta_iam_core", CORE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    calls: list[tuple[str, str, dict]] = []

    class Response:
        def __init__(self, payload: Any, status: int = 200):
            self.status_code = status
            self._payload = payload
            self.content = b"[]" if payload == [] else json.dumps(payload).encode()
            self.headers = {}
            self.text = ""

        def json(self):
            return self._payload

        def raise_for_status(self):
            if self.status_code >= 400:
                import requests
                raise requests.HTTPError(f"HTTP {self.status_code}")

    def payload_for(path: str, query: dict) -> Any:
        if path == "/api/v1/threats/configuration":
            return {"action": "audit", "excludeZones": ["nzo1"]}
        if path == "/api/v1/policies" and query.get("type") == ["MFA_ENROLL"]:
            return [{"id": "pol1", "type": "MFA_ENROLL"}]
        if path == "/api/v1/policies/pol1/rules":
            return []
        if path == "/api/v1/eventHooks" and query.get("category") == ["FLOW"]:
            return [{"id": "flow1", "name": "joiner", "status": "ACTIVE"}]
        return []

    def respond(method: str, url: str, params: dict | None):
        parsed = urlparse(url)
        query = {k: v for k, v in (params or {}).items()}
        # requests passes params separately; the URL may already contain a query.
        query.update({k: v[0] if isinstance(v, list) else v for k, v in parse_qs(parsed.query).items()})
        listed = {k: [v] if not isinstance(v, list) else v for k, v in query.items()}
        calls.append((method, parsed.path, listed))
        return Response(payload_for(parsed.path, listed))

    monkeypatch.setattr(module.requests, "request", lambda method, url, **kw: respond(method, url, kw.get("params")))
    monkeypatch.setattr(module.requests, "get", lambda url, **kw: respond("GET", url, kw.get("params")))
    client = module.OktaAPIClient()
    fetcher = module.OktaIAMEvidenceFetcher(skip_compatibility_check=True)
    return module, fetcher, calls


def test_passwordless_uses_mfa_enroll_not_authenticator_enrollment(okta_client):
    _, fetcher, calls = okta_client
    evidence = fetcher.collect_passwordless_authentication()
    paths = [path + "?" + "&".join(f"{k}={v[0]}" for k, v in query.items()) for _, path, query in calls]
    assert not any("AUTHENTICATOR_ENROLLMENT" in item for item in paths)
    assert any("type=MFA_ENROLL" in item for item in paths)
    assert evidence["data"]["authenticator_enrollment_policies"][0]["id"] == "pol1"
    assert fetcher.client.api_failures == []


def test_threat_insight_reads_threats_configuration(okta_client):
    _, fetcher, calls = okta_client
    evidence = fetcher.collect_suspicious_activity_management()
    assert ("GET", "/api/v1/threats/configuration", {}) in [
        (method, path, query) for method, path, query in calls
    ]
    assert not any(path == "/api/v1/threatInsight" for _, path, _ in calls)
    assert evidence["data"]["threat_insight_settings"]["action"] == "audit"
    assert evidence["summary"]["threat_insight"]["exempt_zones_count"] == 1
    assert fetcher.client.api_failures == []


def test_automated_account_management_lists_flow_event_hooks(okta_client):
    _, fetcher, calls = okta_client
    evidence = fetcher.collect_automated_account_management()
    assert not any(path == "/api/v1/workflows" for _, path, _ in calls)
    assert any(
        path == "/api/v1/eventHooks" and query.get("category") == ["FLOW"]
        for _, path, query in calls
    )
    assert evidence["data"]["workflow_automation"]["workflows"][0]["id"] == "flow1"
    assert fetcher.client.api_failures == []


@pytest.mark.skipif(not (shutil.which("bash") and shutil.which("jq") and shutil.which("curl")),
                    reason="requires bash, jq, and curl")
def test_authenticators_script_skips_apps_without_a_policy(tmp_path):
    seen: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def _send(self, body: Any, status: int = 200):
            raw = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            seen.append("GET " + self.path)
            if self.path.startswith("/api/v1/authenticators"):
                self._send([])
            elif self.path.startswith("/api/v1/apps"):
                self._send([
                    {"id": "bookmark", "signOnMode": "BOOKMARK"},
                    {"id": "oidc", "signOnMode": "OPENID_CONNECT",
                     "_links": {"accessPolicy": {"href": "http://unused/api/v1/policies/polA"}}},
                ])
            elif self.path.startswith("/api/v1/policies"):
                if "MFA_ENROLL" in self.path:
                    self._send([{
                        "id": "enroll1",
                        "type": "MFA_ENROLL",
                        "settings": {
                            "type": "AUTHENTICATORS",
                            "authenticators": [
                                {"key": "okta_password", "enroll": {"self": "REQUIRED"}},
                                {"key": "webauthn", "enroll": {"self": "REQUIRED"}},
                            ],
                        },
                    }])
                elif "ACCESS_POLICY" in self.path:
                    self._send([{"id": "polA", "type": "ACCESS_POLICY", "name": "Default"}])
                elif self.path.rstrip("/").endswith("/rules"):
                    self._send([{"id": "rule1", "conditions": {"people": {}}, "actions": {"enroll": {"self": "CHALLENGE"}}}])
                else:
                    self._send({"error": "unexpected policy"}, 400)
            else:
                self._send({"error": "no such path"}, 404)

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length) or b"{}")
            seen.append("POST " + self.path + " " + json.dumps(body, sort_keys=True))
            if "appInstance" not in body or "policyContext" not in body:
                self._send({"error": "bad simulation"}, 400)
                return
            self._send({"status": "MATCH"})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        env = os.environ.copy()
        env.update({
            "OKTA_API_TOKEN": "token",
            "OKTA_ORG_URL": f"http://127.0.0.1:{port}",
            "EVIDENCE_DIR": str(tmp_path),
        })
        # The script sources .env from the cwd when one exists. Run somewhere
        # that has none, so the test token is the one above.
        proc = subprocess.run(
            ["bash", str(AUTHENTICATORS)],
            cwd=tmp_path,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
    finally:
        server.shutdown()

    assert proc.returncode == 0, proc.stderr
    evidence = json.loads((tmp_path / "okta_authenticators.json").read_text())
    by_id = {app["id"]: app for app in evidence["results"]["applications"]}
    assert by_id["bookmark"]["Policies"] == []
    assert by_id["oidc"]["Policies"][0]["id"] == "polA"
    assert "Cannot index array" not in proc.stderr
    enrollment = evidence["results"]["enrollment_policies"][0]
    assert enrollment["id"] == "enroll1"
    assert enrollment["HasPhishingResistantMFA"] is True
    assert evidence["results"]["simulation_results"][0]["status"] == "MATCH"
    assert not any("/apps/" in call and call.endswith("/policies") for call in seen)
    assert not any("AUTHENTICATOR_ENROLLMENT" in call for call in seen)
    assert any("appInstance" in call for call in seen)
