#!/usr/bin/env python3
"""ServiceNow change-record attachments: the attachment list, then each attachment's content."""

from __future__ import annotations

import base64
import binascii
import hashlib
import io
import json
import logging
import os
import re
import sys
import zipfile
from pathlib import Path
from typing import Any, Optional
from urllib.parse import quote
from xml.etree import ElementTree

import requests
from dotenv import load_dotenv

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "_shared"))

from scripted_rest import (  # noqa: E402
    Abort,
    Endpoint,
    _check_status,
    _get_json,
    _request,
    _settings,
)
from fetcher_status import report_failure  # noqa: E402

logger = logging.getLogger("servicenow")

ENDPOINT = Endpoint(
    label="change attachments",
    output="servicenow_change_attachments.json",
    url_env="SERVICENOW_CHANGE_ATTACHMENTS_API_URL",
    since_env="SERVICENOW_CHANGE_ATTACHMENTS_LAST_RUN",
    since_param="sysparm_last_run",
)
ID_FIELD = "attachmentId"
SIZE_FIELDS = ("sizeBytes", "size_bytes")
TYPE_FIELDS = ("contentType", "content_type")
# Where a record list or an attachment's content may sit in a Scripted REST reply.
RECORD_KEYS = ("evidence", "attachments", "records")
TEXT_KEYS = ("content", "text", "body", "data")
MAX_TEXT_CHARS = 100_000
# A .docx is a zip; refuse to inflate a document part bigger than this.
MAX_DOCX_XML_BYTES = 50_000_000
WORD_NS = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
BASE64_RE = re.compile(rb"^[A-Za-z0-9+/\s]+={0,2}\s*$")


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()

    try:
        url, auth, params = _settings(ENDPOINT)
        session = requests.Session()
        session.auth = auth
        session.headers.update({"Accept": "application/json"})
        records = _records(_get_json(session, url, params, ENDPOINT.label))

        content_session = requests.Session()
        content_session.auth = auth
        content_session.headers.update({"Accept": "*/*"})
        attachments = [_attachment(content_session, url, record) for record in records]
    except Abort as e:
        report_failure(e.reason, e.code)
        return 1

    failures = [
        {"operation": f"GET content of attachment {a['attachment_id'] or '(no id)'}",
         "type": a["content"]["error_code"],
         "message": a["content"]["error"]}
        for a in attachments if a["content"]["status"] != "retrieved"
    ]
    evidence = {
        "metadata": {"partial_failure": bool(failures), "api_failures": failures},
        "summary": _summary(attachments),
        "attachments": attachments,
    }

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    output_path = output_dir / ENDPOINT.output
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(evidence, indent=2))
    except OSError as e:
        report_failure(f"could not write evidence file: {e}", "internal_error")
        return 1
    logger.info("Evidence saved to %s", output_path)

    if failures:
        no_id = sum(1 for a in attachments if a["content"].get("error_code") == "no_attachment_id")
        code = "bad_config" if no_id == len(attachments) else "partial_failure"
        reason = (
            f"{len(failures)} of {len(attachments)} attachment(s) not retrieved - "
            + "; ".join(f"{f['operation']}: {f['message']}" for f in failures[:3])
        )
        report_failure(reason, code)
        return 1
    return 0


def _records(body: Any) -> list[Any]:
    result = body.get("result") if isinstance(body, dict) else body
    if isinstance(result, list):
        return result
    if isinstance(result, dict):
        for key in RECORD_KEYS:
            if isinstance(result.get(key), list):
                return result[key]
    raise Abort(
        "ServiceNow change attachments endpoint returned no attachment list "
        f"(looked for result as a list, or result.{', result.'.join(RECORD_KEYS)})",
        "bad_config",
    )


def _field(record: Any, names: tuple[str, ...]) -> tuple[Any, Optional[str]]:
    if not isinstance(record, dict):
        return None, None
    for name in names:
        value = record.get(name)
        # A reference field can come back as {"value": ..., "link": ...}.
        if isinstance(value, dict):
            value = value.get("value")
        if value is not None and str(value).strip():
            return value, name
    return None, None


def _attachment(session: requests.Session, list_url: str, record: Any) -> dict:
    value = record.get(ID_FIELD) if isinstance(record, dict) else None
    attachment_id = str(value).strip() if isinstance(value, (str, int)) and str(value).strip() else None
    entry = {"attachment_id": attachment_id, "metadata": record}
    if attachment_id is None:
        entry["content"] = _failed("no_attachment_id", f"record has no {ID_FIELD}")
        return entry
    url = f"{list_url}/{quote(attachment_id, safe='')}/content"
    entry["content_url"] = url
    try:
        entry["content"] = _content(session, url, record)
    except Abort as e:
        # A bad credential fails every request; stop instead of recording each one.
        if e.code == "auth_failed":
            raise
        entry["content"] = _failed(e.code or "error", e.reason)
    return entry


def _content(session: requests.Session, url: str, record: Any) -> dict:
    resp = _request(session, url, {}, "attachment content")
    _check_status(resp, "attachment content")
    reply_type = resp.headers.get("Content-Type")
    data, source = resp.content, "body"
    if "json" in (reply_type or "").lower():
        try:
            data, source = _json_content(resp.json())
        except ValueError:
            pass

    expected_type, _ = _field(record, TYPE_FIELDS)
    encoding = "none"
    if not _is_text_type(expected_type):
        decoded = _base64(data)
        if decoded is not None:
            data, encoding = decoded, "base64"

    text, text_source = _text(data, expected_type)
    expected_size = _size(record)
    return {
        "status": "retrieved",
        "reply_content_type": reply_type,
        "source": source,
        "encoding": encoding,
        "bytes": len(data),
        "expected_bytes": expected_size,
        "size_matches": None if expected_size is None else len(data) == expected_size,
        "sha256": hashlib.sha256(data).hexdigest(),
        "text_source": text_source,
        "truncated": text is not None and len(text) > MAX_TEXT_CHARS,
        "text": None if text is None else text[:MAX_TEXT_CHARS],
    }


def _json_content(body: Any) -> tuple[bytes, str]:
    result = body.get("result", body) if isinstance(body, dict) else body
    if isinstance(result, str):
        return result.encode("utf-8"), "result"
    if isinstance(result, dict):
        status = result.get("status")
        if status is not None and status != "success":
            detail = result.get("message") or result.get("error") or ""
            raise Abort(f"attachment content endpoint reported status {status!r}: {detail}".rstrip(": "), "bad_config")
        for key in TEXT_KEYS:
            if isinstance(result.get(key), str):
                return result[key].encode("utf-8"), f"result.{key}"
    return json.dumps(body).encode("utf-8"), "json_body"


def _is_text_type(content_type: Any) -> bool:
    if not isinstance(content_type, str) or not content_type.strip():
        # Unknown: don't guess at base64, or plain text that happens to fit it gets decoded.
        return True
    t = content_type.lower()
    return t.startswith("text/") or "json" in t or ("xml" in t and "officedocument" not in t)


def _base64(data: bytes) -> Optional[bytes]:
    if not data or not BASE64_RE.match(data):
        return None
    try:
        return base64.b64decode(re.sub(rb"\s", b"", data), validate=True)
    except (binascii.Error, ValueError):
        return None


def _text(data: bytes, expected_type: Any) -> tuple[Optional[str], Optional[str]]:
    if data[:2] == b"PK":
        text = _docx_text(data)
        if text is not None:
            return text, "docx"
    if b"\x00" in data:
        return None, None
    try:
        return data.decode("utf-8"), "plain"
    except UnicodeDecodeError:
        return None, None


def _docx_text(data: bytes) -> Optional[str]:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            info = z.getinfo("word/document.xml")
            if info.file_size > MAX_DOCX_XML_BYTES:
                return None
            root = ElementTree.fromstring(z.read(info))
    except (zipfile.BadZipFile, KeyError, ElementTree.ParseError, OSError, RuntimeError):
        return None
    paragraphs = []
    for p in root.iter(f"{WORD_NS}p"):
        parts = []
        for node in p.iter():
            if node.tag == f"{WORD_NS}t" and node.text:
                parts.append(node.text)
            elif node.tag == f"{WORD_NS}tab":
                parts.append("\t")
            elif node.tag in (f"{WORD_NS}br", f"{WORD_NS}cr"):
                parts.append("\n")
        paragraphs.append("".join(parts))
    return "\n".join(paragraphs)


def _size(record: Any) -> Optional[int]:
    value, _ = _field(record, SIZE_FIELDS)
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return int(number) if number.is_integer() and number >= 0 else None


def _failed(code: str, message: str) -> dict:
    return {"status": "failed", "error_code": code, "error": message}


def _summary(attachments: list[dict]) -> dict:
    total = len(attachments)
    retrieved = [a["content"] for a in attachments if a["content"]["status"] == "retrieved"]
    return {
        "total_attachments": total,
        "attachments_without_id": sum(1 for a in attachments if a["content"].get("error_code") == "no_attachment_id"),
        "attachments_retrieved": len(retrieved),
        "attachments_failed": total - len(retrieved),
        "attachments_with_text": sum(1 for c in retrieved if c["text"] is not None),
        "attachments_without_text": sum(1 for c in retrieved if c["text"] is None),
        "attachments_empty": sum(1 for c in retrieved if c["bytes"] == 0),
        "attachments_truncated": sum(1 for c in retrieved if c["truncated"]),
        "attachments_size_mismatch": sum(1 for c in retrieved if c["size_matches"] is False),
        "attachments_size_unknown": sum(1 for c in retrieved if c["size_matches"] is None),
        "retrieved_percentage": round(len(retrieved) * 100 / total) if total else None,
        "all_attachments_retrieved": len(retrieved) == total if total else None,
    }


if __name__ == "__main__":
    raise SystemExit(main())
