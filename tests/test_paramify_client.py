"""Tests for framework.paramify: error classification, retries, version check."""
import json
from http.client import RemoteDisconnected

import pytest
import requests
from urllib3.exceptions import ClosedPoolError, MaxRetryError, NewConnectionError, ProtocolError

from framework.paramify import ApiError, Client, ErrorKind
from framework.paramify.client import base_url_error, classify
from framework.paramify.version import Capability, delivery_capability

BASE = "https://api.example.com/v0"


class FakeResponse:
    def __init__(self, status_code=200, body=None, text=None, headers=None):
        self.status_code = status_code
        self._body = body
        if text is None:
            text = "" if body is None else json.dumps(body)
        self.text = text
        self.headers = headers or {}

    def json(self):
        if not self.text:
            raise ValueError("empty")
        return json.loads(self.text)


class FakeSession:
    """Scripted: each item is a FakeResponse or an exception to raise."""

    def __init__(self, script):
        self.script = list(script)
        self.calls = []
        self.headers = {}

    def request(self, method, url, params=None, json=None, files=None, timeout=None):
        self.calls.append(
            {"method": method, "url": url, "params": params, "json": json, "files": files, "timeout": timeout}
        )
        item = self.script.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def make(script, **kw):
    sleeps = []
    session = FakeSession(script)
    c = Client("tok", BASE, session=session, sleep=sleeps.append, **kw)
    return c, session, sleeps


@pytest.mark.parametrize("method,path,status,body,upload,kind", [
    ("POST", "/batches/b/artifacts/upload", 403, "Forbidden", True, ErrorKind.PERMANENT),
    ("POST", "/batches/b/artifacts/upload", 403, '{"requestId":"r1"}', True, ErrorKind.FATAL),
    ("POST", "/custom-tags/evidence/e", 403, "", False, ErrorKind.WARNING),
    ("POST", "/batches/b/artifacts/upload", 413, "", True, ErrorKind.PERMANENT),
    ("POST", "/batches/b/artifacts/upload", 400, "", True, ErrorKind.PERMANENT),
    ("POST", "/batches/b/submit", 409, "", False, ErrorKind.CONFLICT),
    ("GET", "/evidence", 401, "", False, ErrorKind.FATAL),
    ("GET", "/evidence", 403, "", False, ErrorKind.FATAL),
    ("GET", "/evidence/x", 404, "", False, ErrorKind.MISSING),
    ("GET", "/evidence", 429, "", False, ErrorKind.TEMPORARY),
    ("GET", "/batches", 503, "", False, ErrorKind.TEMPORARY),
    # A refused write fails only its own action; a refused read still stops planning.
    ("POST", "/evidence", 400, "", False, ErrorKind.REJECTED),
    ("POST", "/batches", 422, "", False, ErrorKind.REJECTED),
    ("PATCH", "/evidence/e", 405, "", False, ErrorKind.REJECTED),
    ("POST", "/batches/b/submit", 415, "", False, ErrorKind.REJECTED),
    ("POST", "/evidence", 403, "", False, ErrorKind.FATAL),
    ("POST", "/evidence", 401, "", False, ErrorKind.FATAL),
    ("GET", "/evidence", 400, "", False, ErrorKind.FATAL),
    # Tags never break an upload: every refusal but a 401 is a warning.
    ("POST", "/custom-tags/evidence/e", 422, "", False, ErrorKind.WARNING),
    ("POST", "/custom-tags/evidence/e", 400, "", False, ErrorKind.WARNING),
    ("POST", "/custom-tags/evidence/e", 404, "", False, ErrorKind.WARNING),
    ("POST", "/custom-tags/evidence/e", 409, "", False, ErrorKind.WARNING),
    ("POST", "/custom-tags/evidence/e", 401, "", False, ErrorKind.FATAL),
])
def test_classify(method, path, status, body, upload, kind):
    assert classify(method, path, status, body, upload) is kind


def test_fatal_property():
    assert ApiError("x", status=401, kind=ErrorKind.FATAL, method="GET", path="/a").fatal is True
    assert ApiError("x", status=404, kind=ErrorKind.MISSING, method="GET", path="/a").fatal is False
    with pytest.raises(AttributeError):
        ApiError("x", status=1, kind=ErrorKind.FATAL, method="GET", path="/a").fatal = False  # type: ignore[misc]


def test_success_returns_decoded_body_and_none_for_empty():
    c, s, _ = make([FakeResponse(200, {"a": 1}), FakeResponse(204)])
    assert c.get("/evidence", {"referenceId": "x"}) == {"a": 1}
    assert c.post_json("/evidence", {"n": 1}) is None
    assert s.calls[0]["url"] == f"{BASE}/evidence"
    assert s.calls[0]["params"] == {"referenceId": "x"}
    assert s.calls[1]["json"] == {"n": 1}
    assert s.calls[1]["method"] == "POST"


def test_auth_header_and_timeout():
    c, s, _ = make([FakeResponse(200, {})], )
    assert s.headers == {"Authorization": "Bearer tok"}
    c.get("/x")
    assert s.calls[0]["timeout"] == 30


def test_post_file_matches_uploader_multipart():
    c, s, _ = make([FakeResponse(201, {"id": "a"})])
    assert c.post_file("/batches/b/artifacts/upload", "f.json", b"{}", {"title": "t"}) == {"id": "a"}
    files = s.calls[0]["files"]
    assert files["file"] == ("f.json", b"{}", "application/json")
    assert files["artifact"] == ("artifact.json", json.dumps({"title": "t"}), "application/json")


def test_post_file_403_without_request_id_is_permanent():
    c, _, sleeps = make([FakeResponse(403, text="Forbidden")])
    with pytest.raises(ApiError) as ei:
        c.post_file("/batches/b/artifacts/upload", "f.json", b"x", {})
    assert ei.value.kind is ErrorKind.PERMANENT and ei.value.status == 403
    assert ei.value.method == "POST" and ei.value.path == "/batches/b/artifacts/upload"
    assert sleeps == []


def test_error_kinds_raise_without_retry():
    c, s, sleeps = make([FakeResponse(404, text="nope")])
    with pytest.raises(ApiError) as ei:
        c.get("/evidence/x")
    assert ei.value.kind is ErrorKind.MISSING
    assert len(s.calls) == 1 and sleeps == []


def test_retry_after_is_honoured():
    c, s, sleeps = make([FakeResponse(429, headers={"Retry-After": "7"}), FakeResponse(200, {"ok": 1})])
    assert c.get("/evidence") == {"ok": 1}
    assert sleeps == [7]


def test_backoff_is_exponential_and_capped():
    script = [FakeResponse(503)] * 7 + [FakeResponse(200, {})]
    c, _, sleeps = make(script, retry_budget_s=1000)
    c.get("/x")
    assert sleeps == [1, 2, 4, 8, 16, 30, 30]


def test_connection_errors_retry():
    c, _, sleeps = make([requests.ConnectionError("x"), requests.Timeout("y"), FakeResponse(200, {"a": 1})])
    assert c.get("/x") == {"a": 1}
    assert sleeps == [1, 2]


def test_budget_exhausted_raises_temporary():
    c, s, sleeps = make([FakeResponse(503)] * 10, retry_budget_s=5)
    with pytest.raises(ApiError) as ei:
        c.get("/x")
    assert ei.value.kind is ErrorKind.TEMPORARY and ei.value.status == 503
    assert sum(sleeps) <= 5
    assert sleeps == [1, 2]


def test_budget_is_shared_across_calls():
    c, _, sleeps = make([FakeResponse(503), FakeResponse(200, {}), FakeResponse(503), FakeResponse(503)], retry_budget_s=1.5)
    c.get("/a")
    assert sleeps == [1]
    with pytest.raises(ApiError) as ei:
        c.get("/b")
    assert ei.value.kind is ErrorKind.TEMPORARY
    assert sleeps == [1]


def test_exhausted_connection_error_raises_temporary():
    c, _, _ = make([requests.ConnectionError("x")] * 3, retry_budget_s=0)
    with pytest.raises(ApiError) as ei:
        c.get("/x")
    assert ei.value.kind is ErrorKind.TEMPORARY and ei.value.status is None


def test_http_refused_for_non_localhost():
    with pytest.raises(ValueError, match="https"):
        Client("t", "http://api.example.com", session=FakeSession([]))
    Client("t", "http://localhost:8080", session=FakeSession([]))
    assert base_url_error("https://x.y") is None
    assert base_url_error("http://x.y") is not None


_FLAG_OFF_BODY = ('{"requestId":"r-1","statusMessage":"Forbidden","error":{"message":'
                  '"Artifact requests are not enabled for this workspace.","path":"/api/v0/batches"}}')


def test_delivery_capability_ok():
    c, s, _ = make([FakeResponse(200, {"batches": []})])
    assert delivery_capability(c) == Capability(True, None)
    assert s.calls[0]["params"] == {"pageSize": 1}
    assert s.calls[0]["url"] == f"{BASE}/batches"


def test_delivery_capability_old_api():
    c, _, _ = make([FakeResponse(404, text="nf")])
    assert delivery_capability(c) == Capability(False, "the API has no batch routes")


def test_delivery_capability_flag_off():
    c, _, _ = make([FakeResponse(403, text=_FLAG_OFF_BODY)])
    cap = delivery_capability(c)
    assert cap.batches is False
    assert cap.reason == "Artifact requests are not enabled for this workspace."


def test_delivery_capability_reworded_flag_off_keeps_the_servers_message():
    body = '{"requestId":"r-2","error":{"message":"Batches are not enabled here","path":"/api/v0/batches"}}'
    c, _, _ = make([FakeResponse(403, text=body)])
    assert delivery_capability(c) == Capability(False, "Batches are not enabled here")


def test_delivery_capability_flag_off_without_a_json_body_keeps_the_whole_message():
    c, _, _ = make([FakeResponse(403, text="Batches NOT ENABLED")])
    cap = delivery_capability(c)
    assert cap.batches is False
    assert cap.reason == "GET /batches failed (HTTP 403: Batches NOT ENABLED)"


def test_delivery_capability_any_other_403_turns_batches_off_with_the_servers_message():
    # A token that may upload artifacts but not list batches must not stop the
    # whole upload: delivery falls back to direct and the plan note says why.
    c, _, _ = make([FakeResponse(403, text='{"requestId":"r-3","error":{"message":"Insufficient scope"}}')])
    assert delivery_capability(c) == Capability(False, "Insufficient scope")


def test_delivery_capability_401_still_raises():
    c, _, _ = make([FakeResponse(401, text='{"error":{"message":"Unauthorized"}}')])
    with pytest.raises(ApiError) as ei:
        delivery_capability(c)
    assert ei.value.kind is ErrorKind.FATAL


def test_retry_after_zero_cannot_spin():
    c, _, sleeps = make([FakeResponse(429, headers={"Retry-After": "0"})] * 50, retry_budget_s=3)
    with pytest.raises(ApiError) as ei:
        c.get("/x")
    assert ei.value.kind is ErrorKind.TEMPORARY
    assert sleeps == [1.0, 1.0, 1.0]


@pytest.mark.parametrize("value", ["-5", "nan"])
def test_retry_after_negative_or_nan_is_floored(value):
    c, _, sleeps = make([FakeResponse(429, headers={"Retry-After": value}), FakeResponse(200, {})])
    c.get("/x")
    assert sleeps == [1.0]


def test_retry_after_http_date_falls_back_to_backoff():
    hdr = {"Retry-After": "Wed, 21 Oct 2026 07:28:00 GMT"}
    c, _, sleeps = make([FakeResponse(503, headers=hdr), FakeResponse(503, headers=hdr), FakeResponse(200, {})])
    c.get("/x")
    assert sleeps == [1, 2]


def test_post_502_is_not_retried():
    c, s, sleeps = make([FakeResponse(502), FakeResponse(200, {})])
    with pytest.raises(ApiError) as ei:
        c.post_json("/batches", {})
    assert ei.value.kind is ErrorKind.TEMPORARY and ei.value.status == 502
    assert len(s.calls) == 1 and sleeps == []


def test_post_timeout_is_not_retried():
    c, s, sleeps = make([requests.Timeout("t"), FakeResponse(200, {})])
    with pytest.raises(ApiError) as ei:
        c.post_file("/batches/b/artifacts/upload", "f", b"x", {})
    assert ei.value.kind is ErrorKind.TEMPORARY and len(s.calls) == 1 and sleeps == []


def test_post_503_then_200_retries_once():
    c, s, sleeps = make([FakeResponse(503), FakeResponse(200, {"ok": 1})])
    assert c.post_json("/batches", {}) == {"ok": 1}
    assert len(s.calls) == 2 and sleeps == [1]


def _never_connected():
    """What requests raises when it could not open a connection: the POST was never sent."""
    reason = NewConnectionError(None, "Failed to establish a new connection: refused")
    return requests.ConnectionError(MaxRetryError(None, "/batches", reason=reason))


def _dropped_mid_response():
    """What requests raises when the connection drops after the request went out."""
    cause = RemoteDisconnected("Remote end closed connection without response")
    return requests.ConnectionError(ProtocolError("Connection aborted.", cause))


@pytest.mark.parametrize("exc", [
    _never_connected(),
    requests.ConnectionError(ClosedPoolError(None, "Pool is closed.")),
    requests.ConnectTimeout("connect timed out"),
], ids=["new-connection", "closed-pool", "connect-timeout"])
def test_post_retries_a_connection_that_was_never_made(exc):
    c, s, sleeps = make([exc, FakeResponse(200, {"ok": 1})])
    assert c.post_json("/batches", {}) == {"ok": 1}
    assert len(s.calls) == 2 and sleeps == [1]


@pytest.mark.parametrize("send", [
    lambda c: c.post_json("/batches", {}),
    lambda c: c.post_json("/batches/b/submit", {}),
    lambda c: c.post_file("/batches/b/artifacts/upload", "f", b"x", {}),
], ids=["create", "submit", "upload"])
def test_post_dropped_mid_response_is_not_retried(send):
    # The server may have committed the write before the connection dropped, so
    # a retry could duplicate an artifact or batch, or 409 on an already-submitted
    # batch. It must be sent exactly once and come back TEMPORARY.
    c, s, sleeps = make([_dropped_mid_response(), FakeResponse(200, {"ok": 1})])
    with pytest.raises(ApiError) as ei:
        send(c)
    assert ei.value.kind is ErrorKind.TEMPORARY
    assert "may have taken effect" in str(ei.value)
    assert len(s.calls) == 1 and sleeps == []


def test_get_dropped_mid_response_still_retries():
    c, s, sleeps = make([_dropped_mid_response(), FakeResponse(200, {"ok": 1})])
    assert c.get("/x") == {"ok": 1}
    assert len(s.calls) == 2


def test_get_502_then_200_succeeds():
    c, s, sleeps = make([FakeResponse(502), FakeResponse(200, {"ok": 1})])
    assert c.get("/x") == {"ok": 1}
    assert sleeps == [1]


def test_other_request_exception_becomes_temporary_api_error():
    c, s, _ = make([requests.exceptions.InvalidURL("bad")])
    with pytest.raises(ApiError) as ei:
        c.get("/x")
    assert ei.value.kind is ErrorKind.TEMPORARY and len(s.calls) == 1


def test_invalid_json_on_success_becomes_fatal_api_error():
    c, _, _ = make([FakeResponse(200, text="<html>not json")])
    with pytest.raises(ApiError) as ei:
        c.get("/x")
    assert ei.value.kind is ErrorKind.FATAL and ei.value.status == 200


@pytest.mark.parametrize("token", ["fake-token\nsecond-half", "fake-token\r\nsecond-half"])
def test_a_token_that_is_not_a_valid_header_is_not_quoted(token):
    """requests refuses the header before it opens a connection, so this makes no call."""
    client = Client(token, "http://127.0.0.1:9", sleep=lambda _: None)
    with pytest.raises(ApiError) as err:
        client.get("/evidence")
    assert "InvalidHeader" in str(err.value) and "line break" in str(err.value)
    assert "fake-token" not in str(err.value) and "second-half" not in str(err.value)
