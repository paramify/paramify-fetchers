"""servicenow_rro: targets + reviews endpoints, combined output, error paths.

No real ServiceNow credentials used. All HTTP calls answered by FakeSession.
Covers: both endpoints succeed, one fails (partial), both fail, auth failure,
redirect (SSO), non-JSON response, missing URL env var, plain-HTTP rejection.
"""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path

import pytest
import requests

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "servicenow_rro_fetcher", ROOT / "fetchers/servicenow/rro/fetcher.py"
)
fetcher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fetcher)

TARGETS_URL = "https://sn.example.com/api/x_g/rro/targets"
REVIEWS_URL = "https://sn.example.com/api/x_g/rro/reviews"

TARGETS_PAYLOAD = {
    "result": {"status": "success", "records": [
        {"sys_id": "t1", "name": "PROD-DB", "rto_goal": "4h", "criticality": "High"},
    ]}
}
REVIEWS_PAYLOAD = {
    "result": {"status": "success", "records": [
        {"sys_id": "r1", "type": "annual", "alignment_outcome": "aligned"},
    ]}
}


class FakeResponse:
    def __init__(self, status_code=200, body=None, content_type="application/json",
                 location=None, text=""):
        self.status_code = status_code
        self._body = body
        self.headers = {"Content-Type": content_type}
        if location:
            self.headers["Location"] = location
        self.text = text

    def json(self):
        if self._body is None:
            raise ValueError("no JSON body")
        return self._body


class FakeSession:
    def __init__(self, responses: dict):
        # keys are URL suffixes ("/targets", "/reviews")
        self._responses = responses
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append(url)
        for suffix, resp in self._responses.items():
            if url.endswith(suffix):
                if isinstance(resp, Exception):
                    raise resp
                return resp
        raise ValueError(f"unexpected URL in test: {url}")


def _run(tmp_path, session, targets_url=TARGETS_URL, reviews_url=REVIEWS_URL, **env_extra):
    status_file = tmp_path / "status.json"
    env = {
        "SERVICENOW_USERNAME": "user",
        "SERVICENOW_PASSWORD": "pass",
        "SERVICENOW_RRO_TARGETS_API_URL": targets_url,
        "SERVICENOW_RRO_REVIEWS_API_URL": reviews_url,
        "FETCHER_STATUS_FILE": str(status_file),
        **env_extra,
    }
    old = {k: os.environ.get(k) for k in env}
    for k, v in env.items():
        os.environ[k] = v
    try:
        ok, _ = fetcher.collect(tmp_path, _session=session)
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    out = tmp_path / "servicenow_rro.json"
    evidence = json.loads(out.read_text()) if out.exists() else None
    status = json.loads(status_file.read_text()) if status_file.exists() else None
    return ok, evidence, status


def test_both_endpoints_succeed(tmp_path):
    session = FakeSession({
        "/targets": FakeResponse(body=TARGETS_PAYLOAD),
        "/reviews": FakeResponse(body=REVIEWS_PAYLOAD),
    })
    ok, evidence, status = _run(tmp_path, session)

    assert ok is True
    assert status is None
    assert evidence["metadata"]["partial_failure"] is False
    assert evidence["metadata"]["api_failures"] == []
    assert evidence["targets"] == TARGETS_PAYLOAD
    assert evidence["reviews"] == REVIEWS_PAYLOAD
    assert len(session.calls) == 2
    assert any("/targets" in c for c in session.calls)
    assert any("/reviews" in c for c in session.calls)


def test_targets_fails_reviews_still_collected(tmp_path):
    session = FakeSession({
        "/targets": FakeResponse(status_code=403, text="Forbidden"),
        "/reviews": FakeResponse(body=REVIEWS_PAYLOAD),
    })
    ok, evidence, status = _run(tmp_path, session)

    assert ok is False
    assert evidence["metadata"]["partial_failure"] is True
    assert len(evidence["metadata"]["api_failures"]) == 1
    failure = evidence["metadata"]["api_failures"][0]
    assert failure["type"] == "not_authorized"
    assert TARGETS_URL in failure["operation"]
    assert evidence["targets"] is None
    assert evidence["reviews"] == REVIEWS_PAYLOAD
    assert status["code"] == "not_authorized"


def test_reviews_fails_targets_still_collected(tmp_path):
    session = FakeSession({
        "/targets": FakeResponse(body=TARGETS_PAYLOAD),
        "/reviews": FakeResponse(status_code=404, text="Not Found"),
    })
    ok, evidence, status = _run(tmp_path, session)

    assert ok is False
    assert evidence["metadata"]["partial_failure"] is True
    failure = evidence["metadata"]["api_failures"][0]
    assert REVIEWS_URL in failure["operation"]
    assert evidence["targets"] == TARGETS_PAYLOAD
    assert evidence["reviews"] is None


def test_both_endpoints_fail(tmp_path):
    session = FakeSession({
        "/targets": FakeResponse(status_code=401, text="Unauthorized"),
        "/reviews": FakeResponse(status_code=401, text="Unauthorized"),
    })
    ok, evidence, status = _run(tmp_path, session)

    assert ok is False
    assert len(evidence["metadata"]["api_failures"]) == 2
    assert all(f["type"] == "auth_failed" for f in evidence["metadata"]["api_failures"])
    assert evidence["targets"] is None
    assert evidence["reviews"] is None
    assert status["code"] == "auth_failed"


def test_connection_error_is_target_unreachable(tmp_path, monkeypatch):
    # The fetcher waits 2s, then 4s, between tries; record the waits instead of
    # sleeping through them, which took this test 6 seconds.
    waits = []
    monkeypatch.setattr(fetcher.time, "sleep", waits.append)
    session = FakeSession({
        "/targets": requests.ConnectionError("connection refused"),
        "/reviews": FakeResponse(body=REVIEWS_PAYLOAD),
    })
    ok, evidence, status = _run(tmp_path, session)

    assert ok is False
    assert evidence["metadata"]["api_failures"][0]["type"] == "target_unreachable"
    # Tried three times, backing off between tries, before giving up.
    assert sum(c.endswith("/targets") for c in session.calls) == 3
    assert waits == [2.0, 4.0]


def test_redirect_is_bad_config_with_sso_hint(tmp_path):
    session = FakeSession({
        "/targets": FakeResponse(status_code=302, location="https://sso.example.com/login"),
        "/reviews": FakeResponse(body=REVIEWS_PAYLOAD),
    })
    ok, evidence, status = _run(tmp_path, session)

    assert ok is False
    failure = evidence["metadata"]["api_failures"][0]
    assert "302" in failure["message"]
    assert "basic auth" in failure["message"].lower() or "sso" in failure["message"].lower()
    assert failure["type"] == "bad_config"


def test_non_json_response_is_bad_config_with_xml_hint(tmp_path):
    """ServiceNow returns XML when Accept: application/json is missing or ignored."""
    session = FakeSession({
        "/targets": FakeResponse(status_code=200, body=None, content_type="text/xml"),
        "/reviews": FakeResponse(body=REVIEWS_PAYLOAD),
    })
    ok, evidence, status = _run(tmp_path, session)

    assert ok is False
    msg = evidence["metadata"]["api_failures"][0]["message"]
    assert "xml" in msg.lower() or "json" in msg.lower()
    assert evidence["metadata"]["api_failures"][0]["type"] == "bad_config"


def test_missing_targets_url_is_bad_config(tmp_path):
    status_file = tmp_path / "status.json"
    old = os.environ.pop("SERVICENOW_RRO_TARGETS_API_URL", None)
    os.environ["FETCHER_STATUS_FILE"] = str(status_file)
    try:
        ok, _ = fetcher.collect(tmp_path)
    finally:
        if old is not None:
            os.environ["SERVICENOW_RRO_TARGETS_API_URL"] = old
        os.environ.pop("FETCHER_STATUS_FILE", None)

    assert ok is False
    assert json.loads(status_file.read_text())["code"] == "bad_config"


def test_http_url_is_rejected(tmp_path):
    session = FakeSession({})
    ok, evidence, status = _run(
        tmp_path, session,
        targets_url="http://sn.example.com/api/x_g/rro/targets",
    )

    assert ok is False
    assert status["code"] == "bad_config"
    assert "https" in status["error"]
    assert len(session.calls) == 0, "no request should be made over plain HTTP"
