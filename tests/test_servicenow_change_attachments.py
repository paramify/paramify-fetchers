"""Offline tests for servicenow/change_attachments.

A fake requests.Session answers each GET from a list of canned responses, so
these check the list call, the content calls and what is recorded for each
attachment, not a live instance.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest
import requests
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
SERVICENOW = REPO_ROOT / "fetchers" / "servicenow"

sys.path.insert(0, str(SERVICENOW / "_shared"))

import scripted_rest  # noqa: E402


class FakeResponse:
    def __init__(self, status: int, body=None, *, text: str | None = None, headers: dict | None = None):
        self.status_code = status
        self._body = body
        self.text = text if text is not None else json.dumps(body)
        self.content = self.text.encode("utf-8")
        self.headers = {"Content-Type": "application/json" if text is None else "text/html", **(headers or {})}

    def json(self):
        if self._body is None:
            raise ValueError("not JSON")
        return self._body

    def iter_content(self, chunk_size=1):
        for i in range(0, len(self.content), chunk_size):
            yield self.content[i:i + chunk_size]

    def close(self):
        self.closed = True


def ok(records=(), **extra):
    return FakeResponse(200, {"result": {"status": "success", "evidence": list(records), **extra}})


def load(name: str):
    spec = importlib.util.spec_from_file_location(f"servicenow_{name}", SERVICENOW / name / "fetcher.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ATTACH_URL = "https://example.servicenowservices.com/api/x_scope/paramify_itsm/change_attachments"


def text(body: str, status: int = 200, content_type: str = "text/plain"):
    resp = FakeResponse(status, None, text=body)
    resp.headers["Content-Type"] = content_type
    return resp


@pytest.fixture
def attachments(monkeypatch, tmp_path):
    """Run change_attachments against canned responses; return (exit, evidence, calls, status)."""
    mod = load("change_attachments")
    # A developer's .env must not leak a real credential into the run.
    monkeypatch.setattr(mod, "load_dotenv", lambda *a, **k: None)
    monkeypatch.setattr("time.sleep", lambda s: None)
    for k, v in {
        "SERVICENOW_USERNAME": "svc",
        "SERVICENOW_PASSWORD": "pw",
        "SERVICENOW_CHANGE_ATTACHMENTS_API_URL": ATTACH_URL,
        "EVIDENCE_DIR": str(tmp_path / "evidence"),
        "FETCHER_STATUS_FILE": str(tmp_path / "status.json"),
    }.items():
        monkeypatch.setenv(k, v)

    def _run(responses, env: dict | None = None, limits: dict | None = None):
        calls: list[dict] = []
        queue = list(responses)

        def fake_request(self, method, url, params=None, timeout=None, **kw):
            assert kw.get("allow_redirects") is False
            assert self.auth == ("svc", "pw")
            calls.append({"url": url, "params": dict(params or {}), "accept": self.headers.get("Accept"),
                          "stream": kw.get("stream", False)})
            item = queue.pop(0)
            if isinstance(item, Exception):
                raise item
            return item

        monkeypatch.setattr(requests.Session, "request", fake_request)
        for k, v in (env or {}).items():
            monkeypatch.setenv(k, v)
        for k, v in (limits or {}).items():
            monkeypatch.setattr(mod, k, v)
        code = mod.main()
        out_path = tmp_path / "evidence" / "servicenow_change_attachments.json"
        out = json.loads(out_path.read_text()) if out_path.exists() else None
        status_path = tmp_path / "status.json"
        status = json.loads(status_path.read_text()) if status_path.exists() else None
        assert not queue, "every canned response should be used"
        return code, out, calls, status

    return _run


def docx(*paragraphs: str) -> bytes:
    import io
    import zipfile
    ns = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
    body = "".join(f"<w:p><w:r><w:t>{p}</w:t></w:r></w:p>" for p in paragraphs)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("word/document.xml", f'<w:document xmlns:w="{ns}"><w:body>{body}</w:body></w:document>')
    return buf.getvalue()


def binary(data: bytes, content_type: str = "application/octet-stream"):
    resp = FakeResponse(200, None, text="")
    resp.content = data
    resp.headers["Content-Type"] = content_type
    return resp


DOCX_TYPE = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"


def sample_record(data: bytes, **overrides):
    """An attachment record in the shape the paramify_itsm change_attachments endpoint returns."""
    return {
        "attachmentId": "2afd8bf3", "fileName": "Plan.docx", "contentType": DOCX_TYPE,
        "sizeBytes": float(len(data)), "changeNumber": "CHG0041048",
        "contentPath": "/api/x_scope/paramify_itsm/change_attachments/2afd8bf3/content", **overrides,
    }


def test_attachments_lists_then_reads_each_content(attachments, assert_summary_documented):
    import hashlib
    records = [{"attachmentId": "a1", "contentType": "text/plain", "sizeBytes": 12},
               {"attachmentId": "a 2", "contentType": "text/plain"}]
    code, out, calls, status = attachments([ok(records), binary(b"backout plan", "text/plain"), binary(b"")])
    assert code == 0 and status is None
    assert [c["url"] for c in calls] == [ATTACH_URL, f"{ATTACH_URL}/a1/content", f"{ATTACH_URL}/a%202/content"]
    assert calls[0]["accept"] == "application/json" and calls[1]["accept"] == "*/*"
    assert calls[1]["stream"] is True
    first = out["attachments"][0]
    assert first["metadata"] == records[0] and first["attachment_id"] == "a1"
    assert first["content_path"] == "/a1/content"
    c = first["content"]
    assert (c["text_readable"], c["text_source"], c["bytes"], c["size_matches"]) == (True, "plain", 12, True)
    assert c["sha256"] == hashlib.sha256(b"backout plan").hexdigest()
    assert "text" not in c and "_text" not in c
    assert out["metadata"] == {
        "include_text": False, "max_attachment_bytes": 100 * 1024 * 1024, "list_pages": 1, "next_since": None,
        "partial_failure": False, "api_failures": [],
    }
    assert out["summary"] == {
        "total_attachments": 2, "attachments_without_id": 0, "attachments_retrieved": 2,
        "attachments_failed": 0, "attachments_skipped_too_large": 0, "attachments_with_text": 2,
        "attachments_without_text": 0, "attachments_empty": 1, "attachments_text_truncated": 0,
        "attachments_text_omitted": 0, "attachments_size_mismatch": 0, "attachments_size_unknown": 1,
        "retrieved_percentage": 100, "all_attachments_retrieved": True,
    }
    assert_summary_documented("servicenow/change_attachments", out["summary"])


def test_attachments_text_is_left_out_by_default(attachments):
    secret = b"db_password = hunter2-very-secret\n"
    record = {"attachmentId": "a1", "contentType": "text/plain", "sizeBytes": len(secret)}
    code, out, *_ = attachments([ok([record]), binary(secret, "text/plain")])
    assert code == 0
    assert "hunter2" not in json.dumps(out)
    assert out["attachments"][0]["content"]["text_readable"] is True


def test_attachments_include_text_writes_the_text(attachments, assert_summary_documented):
    record = {"attachmentId": "a1", "contentType": "text/plain"}
    code, out, *_ = attachments([ok([record]), binary(b"backout plan", "text/plain")],
                                env={"SERVICENOW_CHANGE_ATTACHMENTS_INCLUDE_TEXT": "true"})
    c = out["attachments"][0]["content"]
    assert code == 0 and out["metadata"]["include_text"] is True
    assert (c["text"], c["text_truncated"], c["text_omitted"]) == ("backout plan", False, False)
    assert_summary_documented("servicenow/change_attachments", out["summary"])


def test_attachments_include_text_must_be_a_boolean(attachments):
    code, out, calls, status = attachments([], env={"SERVICENOW_CHANGE_ATTACHMENTS_INCLUDE_TEXT": "maybe"})
    assert (code, out, calls) == (1, None, [])
    assert status["code"] == "bad_config"


def test_attachments_raw_docx_is_read_from_the_attachment_id(attachments):
    import hashlib
    data = docx("Backout plan", "Restore the ALB listener")
    code, out, calls, _ = attachments([ok([sample_record(data)]), binary(data, DOCX_TYPE)],
                                      env={"SERVICENOW_CHANGE_ATTACHMENTS_INCLUDE_TEXT": "true"})
    assert code == 0
    assert calls[1]["url"] == f"{ATTACH_URL}/2afd8bf3/content"
    a = out["attachments"][0]
    assert a["attachment_id"] == "2afd8bf3"
    c = a["content"]
    assert c["text"] == "Backout plan\nRestore the ALB listener"
    assert (c["text_source"], c["size_matches"]) == ("docx", True)
    assert c["sha256"] == hashlib.sha256(data).hexdigest()


def test_attachments_docx_text_box_is_written_once(attachments):
    import io
    import zipfile
    w = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
    mc = "http://schemas.openxmlformats.org/markup-compatibility/2006"
    box = "<w:txbxContent><w:p><w:r><w:t>In the box</w:t></w:r></w:p></w:txbxContent>"
    xml = (f'<w:document xmlns:w="{w}" xmlns:mc="{mc}"><w:body><w:p><w:r><w:t>Before</w:t></w:r>'
           f"<w:r><mc:AlternateContent><mc:Choice>{box}</mc:Choice><mc:Fallback>{box}</mc:Fallback>"
           "</mc:AlternateContent></w:r><w:r><w:t> after</w:t></w:r></w:p></w:body></w:document>")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("word/document.xml", xml)
    data = buf.getvalue()
    code, out, *_ = attachments([ok([sample_record(data)]), binary(data, DOCX_TYPE)],
                                env={"SERVICENOW_CHANGE_ATTACHMENTS_INCLUDE_TEXT": "true"})
    assert out["attachments"][0]["content"]["text"] == "Before after\nIn the box"


def test_attachments_docx_with_an_entity_bomb_has_no_text(attachments):
    import io
    import zipfile
    xml = ('<?xml version="1.0"?><!DOCTYPE d [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;">]>'
           '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">&b;</w:document>')
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("word/document.xml", xml)
    data = buf.getvalue()
    code, out, *_ = attachments([ok([sample_record(data)]), binary(data, DOCX_TYPE)])
    c = out["attachments"][0]["content"]
    assert code == 0 and c["text_readable"] is False and c["bytes"] == len(data)


def damaged_docx() -> bytes:
    """A .docx whose compressed word/document.xml stream is corrupt: reading it raises zlib.error."""
    import io
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("word/document.xml", "<w:document>" + "<w:p>text</w:p>" * 500 + "</w:document>")
    data = bytearray(buf.getvalue())
    start = 30 + len("word/document.xml")  # the first local header, then the compressed data
    data[start:start + 8] = b"\xff" * 8
    return bytes(data)


def test_attachments_damaged_docx_has_no_text_and_the_run_goes_on(attachments):
    import zlib
    data = damaged_docx()
    with pytest.raises(zlib.error):
        import io
        import zipfile
        zipfile.ZipFile(io.BytesIO(data)).read("word/document.xml")
    records = [{"attachmentId": "a1"}, sample_record(data, attachmentId="a2"), {"attachmentId": "a3"}]
    code, out, _, status = attachments([ok(records), text("first"), binary(data, DOCX_TYPE), text("third")])
    assert code == 0 and status is None
    contents = [a["content"] for a in out["attachments"]]
    assert [c["status"] for c in contents] == ["retrieved"] * 3
    assert [c["text_readable"] for c in contents] == [True, False, True]
    assert contents[1]["bytes"] == len(data)


def test_attachments_deeply_nested_docx_is_read_without_recursion(attachments):
    import io
    import zipfile
    w = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
    depth = 3_000
    xml = (f'<w:document xmlns:w="{w}"><w:body><w:p>' + "<w:r>" * depth + "<w:t>deep</w:t>"
           + "</w:r>" * depth + "</w:p></w:body></w:document>")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("word/document.xml", xml)
    data = buf.getvalue()
    records = [sample_record(data), {"attachmentId": "a2"}]
    code, out, *_ = attachments([ok(records), binary(data, DOCX_TYPE), text("after")],
                                env={"SERVICENOW_CHANGE_ATTACHMENTS_INCLUDE_TEXT": "true"})
    assert code == 0
    assert [a["content"]["text"] for a in out["attachments"]] == ["deep", "after"]


def test_attachments_text_is_not_kept_in_memory_without_include_text(attachments):
    import tracemalloc
    mib = 1024 * 1024
    files = 20
    records = [{"attachmentId": f"a{i}", "contentType": "text/plain"} for i in range(files)]
    responses = [ok(records)] + [binary(b"x" * mib, "text/plain") for _ in records]
    tracemalloc.start()
    try:
        code, out, *_ = attachments(responses)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert code == 0 and out["summary"]["attachments_with_text"] == files
    assert not any("text" in a["content"] for a in out["attachments"])
    # Each file's text is dropped once it is read, so the peak is a few files' worth, not all 20.
    assert peak < 8 * mib, f"peak {peak / mib:.1f} MiB"


def test_attachments_text_is_cut_to_the_budget_as_it_is_read(monkeypatch):
    mod = load("change_attachments")
    monkeypatch.setattr(mod, "MAX_TOTAL_TEXT_CHARS", 10)
    budget = mod.TextBudget()
    first = mod._kept_text("x" * 7, False, budget)
    second = mod._kept_text("y" * 7, False, budget)
    third = mod._kept_text("z", False, budget)
    assert (first["text"], second["text"], third["text"]) == ("x" * 7, "yyy", None)
    assert (second["text_truncated"], third["text_omitted"], budget.remaining) == (True, True, 0)


@pytest.mark.parametrize(("body", "content_type"), [
    (b'{"status": "approved", "approver": "cab"}', "application/json"),
    (b'{"text": "only this", "other": 1}', "application/json"),
    (b"Approved", "application/octet-stream"),
])
def test_attachments_content_is_hashed_as_received(attachments, body, content_type):
    import hashlib
    record = {"attachmentId": "a1", "contentType": content_type, "sizeBytes": len(body)}
    code, out, *_ = attachments([ok([record]), binary(body, content_type)])
    c = out["attachments"][0]["content"]
    assert code == 0 and c["status"] == "retrieved"
    assert (c["bytes"], c["size_matches"], c["sha256"]) == (len(body), True, hashlib.sha256(body).hexdigest())


def test_attachments_pdf_has_no_text_but_is_hashed(attachments):
    data = b"%PDF-1.7\n\x00\xff\xfe binary"
    record = sample_record(data, contentType="application/pdf", fileName="a.pdf")
    code, out, *_ = attachments([ok([record]), binary(data, "application/pdf")])
    c = out["attachments"][0]["content"]
    assert code == 0 and c["text_readable"] is False and c["bytes"] == len(data)
    assert out["summary"]["attachments_without_text"] == 1


def test_attachments_size_mismatch_is_counted(attachments):
    data = docx("short")
    code, out, *_ = attachments([ok([sample_record(data, sizeBytes=99999.0)]), binary(data, DOCX_TYPE)])
    assert code == 0
    assert out["attachments"][0]["content"]["size_matches"] is False
    assert out["summary"]["attachments_size_mismatch"] == 1


def test_attachments_too_large_by_record_is_not_requested(attachments):
    record = {"attachmentId": "a1", "sizeBytes": 2_000}
    code, out, calls, status = attachments([ok([record])], env={"SERVICENOW_CHANGE_ATTACHMENTS_MAX_BYTES": "1000"})
    assert (code, status, len(calls)) == (0, None, 1)
    c = out["attachments"][0]["content"]
    assert c["status"] == "skipped_too_large" and c["max_attachment_bytes"] == 1000
    assert out["summary"]["attachments_skipped_too_large"] == 1
    assert out["summary"]["all_attachments_retrieved"] is False


@pytest.mark.parametrize("headers", [{}, {"Content-Length": "2000"}])
def test_attachments_too_large_while_reading_stops(attachments, monkeypatch, headers):
    chunks = []
    reply = binary(b"x" * 2_000, "application/octet-stream")
    reply.headers.update(headers)
    original = reply.iter_content

    def counting(chunk_size=1):
        for chunk in original(100):
            chunks.append(chunk)
            yield chunk
    reply.iter_content = counting
    code, out, *_ = attachments([ok([{"attachmentId": "a1"}]), reply],
                                env={"SERVICENOW_CHANGE_ATTACHMENTS_MAX_BYTES": "1000"})
    assert code == 0
    assert out["attachments"][0]["content"]["status"] == "skipped_too_large"
    assert len(chunks) <= 11 and getattr(reply, "closed", False)


def test_attachments_max_bytes_must_be_positive(attachments):
    code, _, calls, status = attachments([], env={"SERVICENOW_CHANGE_ATTACHMENTS_MAX_BYTES": "0"})
    assert (code, calls, status["code"]) == (1, [], "bad_config")


def test_attachments_content_path_is_ignored(attachments):
    record = {"attachmentId": "a1", "contentPath": "/api/other_scope/elsewhere/a1/content"}
    _, out, calls, _ = attachments([ok([record]), text("x")])
    assert calls[1]["url"] == f"{ATTACH_URL}/a1/content"
    assert ATTACH_URL not in json.dumps(out)


@pytest.mark.parametrize("field", ["attachment_id", "attachmentID", "sys_id"])
def test_attachments_other_id_fields_are_not_used(attachments, field):
    code, out, calls, status = attachments([ok([{field: "a1"}])])
    assert code == 1 and len(calls) == 1
    assert out["attachments"][0]["attachment_id"] is None
    assert status["code"] == "bad_config"


def test_attachments_long_text_is_cut_but_hashed_whole(attachments):
    mod = load("change_attachments")
    long = "x" * (mod.MAX_TEXT_CHARS + 5)
    code, out, *_ = attachments([ok([{"attachmentId": "a1"}]), text(long)],
                                env={"SERVICENOW_CHANGE_ATTACHMENTS_INCLUDE_TEXT": "true"})
    content = out["attachments"][0]["content"]
    assert code == 0 and content["text_truncated"] is True
    assert len(content["text"]) == mod.MAX_TEXT_CHARS and content["bytes"] == len(long)
    assert out["summary"]["attachments_text_truncated"] == 1


def test_attachments_total_text_is_capped(attachments):
    records = [{"attachmentId": f"a{i}"} for i in range(3)]
    responses = [ok(records)] + [text("x" * 60) for _ in records]
    code, out, *_ = attachments(responses, env={"SERVICENOW_CHANGE_ATTACHMENTS_INCLUDE_TEXT": "true"},
                                limits={"MAX_TOTAL_TEXT_CHARS": 100})
    contents = [a["content"] for a in out["attachments"]]
    assert [len(c["text"] or "") for c in contents] == [60, 40, 0]
    assert [c["text_truncated"] for c in contents] == [False, True, False]
    assert contents[2]["text_omitted"] is True
    assert out["summary"]["attachments_text_omitted"] == 1


def test_attachments_list_follows_has_more(attachments):
    page1 = FakeResponse(200, {"result": {"attachments": [{"attachmentId": "a1"}, {"attachmentId": "a2"}],
                                          "hasMore": True, "nextSince": "2026-12-03T21:58:00Z"}})
    page2 = FakeResponse(200, {"result": {"attachments": [{"attachmentId": "a2"}, {"attachmentId": "a3"}],
                                          "hasMore": False, "nextSince": "2026-12-04T10:00:00Z"}})
    code, out, calls, _ = attachments([page1, page2, text("1"), text("2"), text("3")])
    assert code == 0
    assert calls[1]["params"] == {"sysparm_last_run": "2026-12-03T21:58:00Z"}
    assert [a["attachment_id"] for a in out["attachments"]] == ["a1", "a2", "a3"]
    assert (out["metadata"]["list_pages"], out["metadata"]["next_since"]) == (2, "2026-12-04T10:00:00Z")


@pytest.mark.parametrize("next_since", [None, "2026-12-01 00:00:00"])
def test_attachments_has_more_that_does_not_advance_is_bad_config(attachments, next_since):
    page = FakeResponse(200, {"result": {"attachments": [{"attachmentId": "a1"}], "hasMore": True,
                                         "nextSince": next_since}})
    code, out, _, status = attachments([page], env={"SERVICENOW_CHANGE_ATTACHMENTS_LAST_RUN": "2026-12-01 00:00:00"})
    assert (code, out, status["code"]) == (1, None, "bad_config")
    assert "nextSince" in status["error"]


def test_attachments_failed_content_is_recorded_and_fails_the_run(attachments):
    records = [{"attachmentId": "a1"}, {"attachmentId": "a2"}]
    code, out, _, status = attachments([ok(records), text("ok"), FakeResponse(404, {"error": "nope"})])
    assert code == 1
    assert status["code"] == "partial_failure" and "a2" in status["error"]
    assert out["attachments"][1]["content"]["status"] == "failed"
    assert out["metadata"]["partial_failure"] is True
    assert out["metadata"]["api_failures"][0]["type"] == "bad_config"
    assert out["summary"]["retrieved_percentage"] == 50
    assert out["summary"]["all_attachments_retrieved"] is False


class BrokenBody(FakeResponse):
    """An error reply whose connection closes before the body is complete."""

    def __init__(self, status: int):
        self.status_code = status
        self.headers = {"Content-Type": "text/html"}

    @property
    def text(self):
        raise requests.exceptions.ChunkedEncodingError("Connection broken: IncompleteRead")

    @property
    def content(self):
        raise requests.exceptions.ChunkedEncodingError("Connection broken: IncompleteRead")

    def iter_content(self, chunk_size=1):
        raise requests.exceptions.ChunkedEncodingError("Connection broken: IncompleteRead")


@pytest.mark.parametrize("status", [404, 500])
def test_attachments_error_reply_with_a_broken_body_fails_only_that_attachment(attachments, status):
    records = [{"attachmentId": "a1"}, {"attachmentId": "a2"}, {"attachmentId": "a3"}]
    # A 500 is retried, so it comes back MAX_RETRIES + 1 times before check_status reads it.
    broken = [BrokenBody(status) for _ in range(1 if status == 404 else scripted_rest.MAX_RETRIES + 1)]
    code, out, _, status_file = attachments([ok(records), text("first"), *broken, text("third")])
    assert code == 1 and status_file["code"] == "partial_failure"
    contents = [a["content"] for a in out["attachments"]]
    assert [c["status"] for c in contents] == ["retrieved", "failed", "retrieved"]
    assert contents[1]["error_code"] == "target_unreachable"
    assert f"HTTP {status}" in contents[1]["error"] and "ChunkedEncodingError" in contents[1]["error"]


def test_attachments_docx_with_an_unknown_xml_encoding_has_no_text(attachments):
    import io
    import zipfile
    mod = load("change_attachments")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("word/document.xml", '<?xml version="1.0" encoding="foo"?><w:document/>')
    data = buf.getvalue()
    with pytest.raises(LookupError):
        mod._docx_paragraphs(data)
    records = [sample_record(data, attachmentId="a1"), {"attachmentId": "a2"}]
    code, out, _, status = attachments([ok(records), binary(data, DOCX_TYPE), text("after")])
    assert code == 0 and status is None
    assert [a["content"]["text_readable"] for a in out["attachments"]] == [False, True]


def test_attachments_without_any_id_is_bad_config(attachments):
    code, out, calls, status = attachments([ok([{"file_name": "a.txt"}])])
    assert code == 1 and len(calls) == 1
    assert status["code"] == "bad_config" and "attachmentId" in status["error"]
    assert out["summary"]["attachments_without_id"] == 1


def test_attachments_every_content_call_denied_is_not_authorized(attachments):
    records = [{"attachmentId": "a1"}, {"attachmentId": "a2"}]
    code, out, _, status = attachments([ok(records), FakeResponse(403, {}), FakeResponse(403, {})])
    assert code == 1 and status["code"] == "not_authorized"
    assert out["summary"]["attachments_failed"] == 2


def test_attachments_401_on_content_fails_the_whole_run(attachments):
    code, out, _, status = attachments([ok([{"attachmentId": "a1"}]), FakeResponse(401, {})])
    assert (code, out) == (1, None)
    assert status["code"] == "auth_failed"


def test_attachments_list_without_records_is_bad_config(attachments):
    code, out, _, status = attachments([FakeResponse(200, {"result": {"status": "success"}})])
    assert (code, out) == (1, None)
    assert status["code"] == "bad_config"


def test_attachments_empty_list_succeeds(attachments):
    code, out, *_ = attachments([ok([])])
    assert code == 0
    assert out["summary"]["total_attachments"] == 0
    assert out["summary"]["retrieved_percentage"] is None
    assert out["summary"]["all_attachments_retrieved"] is None


def test_attachments_env_vars_are_declared_in_its_contract():
    mod = load("change_attachments")
    contract = yaml.safe_load((SERVICENOW / "change_attachments" / "fetcher.yaml").read_text())
    secrets = {s["env"] for s in contract["secrets"]}
    config = {c["env"] for c in contract["config_schema"].values()}
    assert {scripted_rest.USERNAME_ENV, scripted_rest.PASSWORD_ENV, mod.ENDPOINT.url_env} <= secrets
    assert config == {mod.ENDPOINT.since_env, mod.INCLUDE_TEXT_ENV, mod.MAX_BYTES_ENV}
    assert mod.ENDPOINT.output == contract["output"]["path"]
