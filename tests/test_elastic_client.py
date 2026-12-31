"""The shared Elastic client: credentials, redirects, retries, and what a failed run writes."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import pytest
import requests

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "fetchers" / "elastic" / "_shared"))
import elastic_client as ec  # noqa: E402

URL = "https://elastic.example.com:9200"


class Reply:
    def __init__(self, status=200, body=None, headers=None):
        self.status_code, self._body, self.headers, self.reason = status, body, headers or {}, "reason"
        self.is_redirect = status in (301, 302, 307, 308)

    def json(self):
        if self._body is None:
            raise ValueError("no JSON")
        return self._body


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(time, "sleep", lambda _: None)
    c = ec.ElasticClient(URL, api_key="k")
    c.sent = []

    def answer(*replies):
        left = list(replies)

        def get(url, **kwargs):
            c.sent.append((url, kwargs))
            reply = left.pop(0) if len(left) > 1 else left[0]
            if isinstance(reply, Exception):
                raise reply
            return reply
        monkeypatch.setattr(c.session, "get", get)
        return c
    return answer


@pytest.mark.parametrize("text, expected", [
    ("30d", 30), ("12h", 0.5), ("0ms", 0), ("1440m", 1), ("525599m", 364.99), ("8760h", 365), ("-1", None), (None, None), ("30", None)])
def test_days(text, expected):
    assert ec.days(text) == expected


def test_a_redirect_is_refused_and_never_followed(client):
    c = client(Reply(302, headers={"Location": "https://other.example.com"}))
    assert c.get("/") is None
    assert c.sent[0][1]["allow_redirects"] is False and "redirect" in c.failures[0]["message"]


def test_a_refused_credential_stops_the_other_requests(client):
    c = client(Reply(401, {"error": {"reason": "unable to authenticate"}}))
    assert c.get("/a") is None and c.get("/b") is None
    assert len(c.sent) == 1 and c.failure_code() == "auth_failed" and c.failures[1]["type"] == "Skipped"


def test_a_rate_limit_and_a_server_error_are_retried_and_bounded(client):
    c = client(Reply(429, headers={"Retry-After": "1"}), Reply(503), Reply(200, {"ok": 1}))
    assert c.get("/") == {"ok": 1} and not c.failures
    c = client(Reply(429))
    c.sent.clear()
    assert c.get("/") is None and len(c.sent) == ec.MAX_RETRIES + 1 and c.failure_code() == "rate_limited"


def test_an_unreachable_host_fails_once(client):
    c = client(requests.ConnectionError("refused"))
    assert c.get("/a") is None and c.get("/b") is None
    assert len(c.sent) == ec.MAX_RETRIES + 1 and c.failure_code() == "target_unreachable"


def test_a_page_that_is_not_json_is_a_failure(client):
    assert client(Reply(200)).get("/") is None


def test_kibana_and_elasticsearch_error_texts():
    assert ec._message(Reply(403, {"error": {"reason": "no"}})) == "no"
    assert ec._message(Reply(403, {"statusCode": 403, "error": "Forbidden", "message": "why"})) == "why"
    assert ec._message(Reply(502)) == "reason"


def test_names_the_cluster_has_and_the_list_lacks_fail_the_run(client):
    c = client(Reply())
    known = {"a": {}, "b": {}, ".security-7": {"system": True}}
    assert c.check_complete("indices", ["a", "b"], known)
    assert not c.check_complete("indices", ["a"], known) and c.failure_code() == "not_authorized"
    assert "b" in c.failures[0]["message"] and ".security-7" not in c.failures[0]["message"]


def test_an_empty_cluster_state_is_a_failure(client):
    c = client(Reply(200, {}))
    assert c.cluster_names() is None and c.failures


@pytest.fixture
def run(monkeypatch, tmp_path):
    def _run(env, collect=lambda client, config: {"summary": {"seen": client.get("/x")}}, reply=None):
        for name in ("API_KEY", "USERNAME", "PASSWORD", "BASE_URL", "TARGET_NAME", "VERIFY_SSL", "CA_BUNDLE"):
            monkeypatch.delenv(f"ELASTIC_{name}", raising=False)
        for key, value in {"EVIDENCE_DIR": str(tmp_path), "FETCHER_STATUS_FILE": str(tmp_path / "status"), **env}.items():
            monkeypatch.setenv(key, value)
        monkeypatch.setattr(ec, "load_dotenv", lambda: None)
        monkeypatch.setattr(time, "sleep", lambda _: None)
        if reply:
            monkeypatch.setattr(requests.Session, "get", lambda self, url, **kw: reply)
        code = ec.run("elastic_x", collect, {"limit": ("ELASTIC_LIMIT", None, ec.positive_int)})
        evidence = [json.loads(p.read_text()) for p in tmp_path.glob("*.json")]
        status = tmp_path / "status"
        return code, evidence[0] if evidence else None, json.loads(status.read_text()) if status.exists() else None
    return _run


GOOD = {"ELASTIC_BASE_URL": URL, "ELASTIC_API_KEY": "k", "ELASTIC_TARGET_NAME": "prod eu"}


def test_a_good_run(run, tmp_path):
    code, evidence, status = run(GOOD, reply=Reply(200, {"version": {"number": "9.6.0", "build_flavor": "default"}}))
    assert code == 0 and status is None and (tmp_path / "elastic_x_prod_eu.json").exists()
    assert evidence["metadata"]["elastic_version"] == "9.6.0" and evidence["metadata"]["tls_verified"] is True
    assert evidence["metadata"]["partial_failure"] is False


def test_a_failed_run_writes_the_reason(run):
    code, evidence, status = run(GOOD, reply=Reply(403, {"error": {"reason": "no privilege"}}))
    assert code == 1 and status["code"] == "not_authorized" and "no privilege" in status["error"]
    assert evidence["metadata"]["partial_failure"] and evidence["summary"] == {"seen": None}


def test_an_unexpected_response_still_leaves_evidence_and_a_reason(run):
    def broken(client, config):
        raise KeyError("data")
    code, evidence, status = run(GOOD, broken, Reply(200, {}))
    assert code == 1 and status["code"] == "internal_error" and evidence["metadata"]["api_failures"][0]["type"] == "KeyError"


@pytest.mark.parametrize("change, text", [
    ({"ELASTIC_BASE_URL": ""}, "ELASTIC_BASE_URL"),
    ({"ELASTIC_API_KEY": ""}, "set ELASTIC_API_KEY"),
    ({"ELASTIC_BASE_URL": "https://user:pw@elastic.example.com"}, "must not hold a credential"),
    ({"ELASTIC_BASE_URL": "https://user:1/pw@elastic.example.com"}, "must not hold a credential"),
    ({"ELASTIC_BASE_URL": "https://user:1#pw@elastic.example.com"}, "must not hold a credential"),
    ({"ELASTIC_BASE_URL": "elastic.example.com"}, "https://"),
    ({"ELASTIC_LIMIT": "soon"}, "ELASTIC_LIMIT"),
    ({"ELASTIC_LIMIT": "0"}, "ELASTIC_LIMIT")])
def test_bad_settings_are_refused_before_any_request(run, change, text):
    code, evidence, status = run({**GOOD, **change})
    assert code == 1 and evidence is None and status["code"] == "bad_config" and text in status["error"]
    assert "pw" not in status["error"]


def test_a_key_with_a_line_break_does_not_reach_the_evidence(run):
    code, evidence, status = run({**GOOD, "ELASTIC_API_KEY": "first-half\nsecond-half"})
    assert code == 1 and "half" not in json.dumps([evidence, status])


@pytest.mark.parametrize("env, verify, tls", [
    ({}, True, True), ({"ELASTIC_VERIFY_SSL": "false"}, False, False),
    ({"ELASTIC_VERIFY_SSL": "false", "ELASTIC_CA_BUNDLE": "/ca.pem"}, "/ca.pem", True),
    ({"ELASTIC_BASE_URL": "http://elastic.example.com"}, True, False)])
def test_tls_is_verified_unless_turned_off(monkeypatch, env, verify, tls):
    for name in ("ELASTIC_VERIFY_SSL", "ELASTIC_CA_BUNDLE"):
        monkeypatch.delenv(name, raising=False)
    for key, value in {**GOOD, **env}.items():
        monkeypatch.setenv(key, value)
    client = ec._client_from_env("ELASTIC_BASE_URL")[1]
    assert client.session.verify == verify and client.tls_verified is tls


def test_basic_auth_only_without_an_api_key(monkeypatch):
    for key, value in {"ELASTIC_BASE_URL": URL, "ELASTIC_USERNAME": "u", "ELASTIC_PASSWORD": "p"}.items():
        monkeypatch.setenv(key, value)
    monkeypatch.delenv("ELASTIC_API_KEY", raising=False)
    assert ec._client_from_env("ELASTIC_BASE_URL")[1].session.auth == (b"u", b"p")
    monkeypatch.setenv("ELASTIC_API_KEY", "k")
    client = ec._client_from_env("ELASTIC_BASE_URL")[1]
    assert client.session.auth is None and client.session.headers["Authorization"] == "ApiKey k"
