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

    def _run(responses, env: dict | None = None):
        calls: list[dict] = []
        queue = list(responses)

        def fake_request(self, method, url, params=None, timeout=None, **kw):
            assert kw.get("allow_redirects") is False
            assert self.auth == ("svc", "pw")
            calls.append({"url": url, "params": dict(params or {}), "accept": self.headers.get("Accept")})
            item = queue.pop(0)
            if isinstance(item, Exception):
                raise item
            return item

        monkeypatch.setattr(requests.Session, "request", fake_request)
        for k, v in (env or {}).items():
            monkeypatch.setenv(k, v)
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
    first = out["attachments"][0]
    assert first["metadata"] == records[0] and first["attachment_id"] == "a1"
    c = first["content"]
    assert (c["text"], c["text_source"], c["bytes"], c["size_matches"]) == ("backout plan", "plain", 12, True)
    assert c["sha256"] == hashlib.sha256(b"backout plan").hexdigest()
    assert out["metadata"] == {"partial_failure": False, "api_failures": []}
    assert out["summary"] == {
        "total_attachments": 2, "attachments_without_id": 0, "attachments_retrieved": 2,
        "attachments_failed": 0, "attachments_with_text": 2, "attachments_without_text": 0,
        "attachments_empty": 1, "attachments_truncated": 0, "attachments_size_mismatch": 0,
        "attachments_size_unknown": 1, "retrieved_percentage": 100, "all_attachments_retrieved": True,
    }
    assert_summary_documented("servicenow/change_attachments", out["summary"])


def test_attachments_raw_docx_is_read_from_the_attachment_id(attachments):
    import hashlib
    data = docx("Backout plan", "Restore the ALB listener")
    code, out, calls, _ = attachments([ok([sample_record(data)]), binary(data, DOCX_TYPE)])
    assert code == 0
    assert calls[1]["url"] == f"{ATTACH_URL}/2afd8bf3/content"
    a = out["attachments"][0]
    assert a["attachment_id"] == "2afd8bf3"
    c = a["content"]
    assert c["text"] == "Backout plan\nRestore the ALB listener"
    assert (c["text_source"], c["encoding"], c["size_matches"]) == ("docx", "none", True)
    assert c["sha256"] == hashlib.sha256(data).hexdigest()


def test_attachments_base64_docx_is_decoded(attachments):
    import base64
    data = docx("Approved by CAB")
    reply = binary(base64.encodebytes(data), "text/plain")
    code, out, *_ = attachments([ok([sample_record(data)]), reply])
    c = out["attachments"][0]["content"]
    assert code == 0
    assert (c["encoding"], c["text"], c["bytes"], c["size_matches"]) == ("base64", "Approved by CAB", len(data), True)


def test_attachments_base64_in_json_is_decoded(attachments):
    import base64
    data = docx("In JSON")
    reply = FakeResponse(200, {"result": {"status": "success", "content": base64.b64encode(data).decode()}})
    code, out, *_ = attachments([ok([sample_record(data)]), reply])
    c = out["attachments"][0]["content"]
    assert (code, c["source"], c["encoding"], c["text"]) == (0, "result.content", "base64", "In JSON")


def test_attachments_text_type_is_never_base64_decoded(attachments):
    record = {"attachmentId": "a1", "contentType": "text/plain"}
    code, out, *_ = attachments([ok([record]), binary(b"abcd", "text/plain")])
    assert out["attachments"][0]["content"]["text"] == "abcd"
    assert out["attachments"][0]["content"]["encoding"] == "none"


def test_attachments_pdf_has_no_text_but_is_hashed(attachments):
    data = b"%PDF-1.7\n\x00\xff\xfe binary"
    record = sample_record(data, contentType="application/pdf", fileName="a.pdf")
    code, out, *_ = attachments([ok([record]), binary(data, "application/pdf")])
    c = out["attachments"][0]["content"]
    assert code == 0 and c["text"] is None and c["bytes"] == len(data)
    assert out["summary"]["attachments_without_text"] == 1


def test_attachments_size_mismatch_is_counted(attachments):
    data = docx("short")
    code, out, *_ = attachments([ok([sample_record(data, sizeBytes=99999.0)]), binary(data, DOCX_TYPE)])
    assert code == 0
    assert out["attachments"][0]["content"]["size_matches"] is False
    assert out["summary"]["attachments_size_mismatch"] == 1


def test_attachments_content_path_is_ignored(attachments):
    record = {"attachmentId": "a1", "contentPath": "/api/other_scope/elsewhere/a1/content"}
    _, _, calls, _ = attachments([ok([record]), text("x")])
    assert calls[1]["url"] == f"{ATTACH_URL}/a1/content"


@pytest.mark.parametrize("field", ["attachment_id", "attachmentID", "sys_id"])
def test_attachments_other_id_fields_are_not_used(attachments, field):
    code, out, calls, status = attachments([ok([{field: "a1"}])])
    assert code == 1 and len(calls) == 1
    assert out["attachments"][0]["attachment_id"] is None
    assert status["code"] == "bad_config"


def test_attachments_long_text_is_cut_but_hashed_whole(attachments):
    mod = load("change_attachments")
    long = "x" * (mod.MAX_TEXT_CHARS + 5)
    code, out, *_ = attachments([ok([{"attachmentId": "a1"}]), text(long)])
    content = out["attachments"][0]["content"]
    assert code == 0 and content["truncated"] is True
    assert len(content["text"]) == mod.MAX_TEXT_CHARS and content["bytes"] == len(long)
    assert out["summary"]["attachments_truncated"] == 1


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


def test_attachments_without_any_id_is_bad_config(attachments):
    code, out, calls, status = attachments([ok([{"file_name": "a.txt"}])])
    assert code == 1 and len(calls) == 1
    assert status["code"] == "bad_config" and "attachmentId" in status["error"]
    assert out["summary"]["attachments_without_id"] == 1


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
    assert config == {mod.ENDPOINT.since_env}
    assert mod.ENDPOINT.output == contract["output"]["path"]
