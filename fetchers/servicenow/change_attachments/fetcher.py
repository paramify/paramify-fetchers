#!/usr/bin/env python3
"""ServiceNow change-record attachments: the attachment list, then each attachment's content."""

from __future__ import annotations

import hashlib
import io
import json
import logging
import lzma
import os
import struct
import sys
import zipfile
import zlib
from pathlib import Path
from typing import Any, Optional
from urllib.parse import quote

import requests
from defusedxml import ElementTree
from dotenv import load_dotenv

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "_lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "_shared"))

from fetcher_status import report_failure  # noqa: E402
from scripted_rest import Abort, Endpoint, check_status, get_json, request, settings  # noqa: E402

logger = logging.getLogger("servicenow")

ENDPOINT = Endpoint(
    label="change attachments",
    output="servicenow_change_attachments.json",
    url_env="SERVICENOW_CHANGE_ATTACHMENTS_API_URL",
    since_env="SERVICENOW_CHANGE_ATTACHMENTS_LAST_RUN",
    since_param="sysparm_last_run",
)
INCLUDE_TEXT_ENV = "SERVICENOW_CHANGE_ATTACHMENTS_INCLUDE_TEXT"
MAX_BYTES_ENV = "SERVICENOW_CHANGE_ATTACHMENTS_MAX_BYTES"
DEFAULT_MAX_BYTES = 100 * 1024 * 1024

ID_FIELD = "attachmentId"
SIZE_FIELDS = ("sizeBytes", "size_bytes")
# Where the record list may sit in the list reply.
RECORD_KEYS = ("evidence", "attachments", "records")
# A list reply with result.hasMore true is continued from result.nextSince.
MAX_LIST_PAGES = 1_000

CHUNK_BYTES = 1024 * 1024
# The start of each file kept in memory to read its text. A .docx is a zip whose
# directory is at its end, so one larger than this has no text read.
MAX_TEXT_SOURCE_BYTES = 20 * 1024 * 1024
# A .docx is a zip; refuse to inflate a document part bigger than this.
MAX_DOCX_XML_BYTES = 50_000_000
# With include_text: the most characters written for one attachment, and for the whole file.
MAX_TEXT_CHARS = 100_000
MAX_TOTAL_TEXT_CHARS = 2_000_000

# Everything reading a damaged .docx can raise: the zip directory and headers, the
# inflate stream (zlib.error, EOFError when cut short), the other compression methods
# (OSError, lzma.LZMAError; NotImplementedError and encrypted members are RuntimeError,
# as is RecursionError), a missing member (KeyError) and the XML (ParseError; an unknown
# encoding in the XML declaration is a LookupError; DefusedXmlException is a ValueError).
DOCX_READ_ERRORS = (
    zipfile.BadZipFile, zipfile.LargeZipFile, struct.error, zlib.error, lzma.LZMAError, EOFError, OSError,
    LookupError, ValueError, ElementTree.ParseError, RuntimeError, MemoryError,
)

WORD_NS = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
# A text box can be stored twice, as mc:Choice and as an mc:Fallback copy for old readers.
MC_FALLBACK = "{http://schemas.openxmlformats.org/markup-compatibility/2006}Fallback"


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()

    try:
        include_text, max_bytes = _options()
        url, auth, params = settings(ENDPOINT)
        session = requests.Session()
        session.auth = auth
        session.headers.update({"Accept": "application/json"})
        records, listing = _list(session, url, params)

        content_session = requests.Session()
        content_session.auth = auth
        content_session.headers.update({"Accept": "*/*"})
        budget = TextBudget() if include_text else None
        attachments = [_attachment(content_session, url, record, max_bytes, budget) for record in records]
    except Abort as e:
        report_failure(e.reason, e.code)
        return 1

    failures = [
        {"operation": f"GET content of attachment {a['attachment_id'] or '(no id)'}",
         "type": a["content"]["error_code"],
         "message": a["content"]["error"]}
        for a in attachments if a["content"]["status"] == "failed"
    ]
    evidence = {
        "metadata": {
            "include_text": include_text,
            "max_attachment_bytes": max_bytes,
            **listing,
            "partial_failure": bool(failures),
            "api_failures": failures,
        },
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
        codes = {f["type"] for f in failures}
        # When every attachment failed the same way (all 403s, or no record has an
        # attachmentId), that is the cause; otherwise some were read.
        if len(failures) == len(attachments) and len(codes) == 1:
            code = "bad_config" if codes == {"no_attachment_id"} else codes.pop()
        else:
            code = "partial_failure"
        reason = (
            f"{len(failures)} of {len(attachments)} attachment(s) not retrieved - "
            + "; ".join(f"{f['operation']}: {f['message']}" for f in failures[:3])
        )
        report_failure(reason, code)
        return 1
    return 0


def _options() -> tuple[bool, int]:
    raw = os.environ.get(INCLUDE_TEXT_ENV, "").strip().lower()
    if raw in ("", "false", "0", "no"):
        include_text = False
    elif raw in ("true", "1", "yes"):
        include_text = True
    else:
        raise Abort(f"{INCLUDE_TEXT_ENV} must be true or false, not {raw!r}", "bad_config")

    raw = os.environ.get(MAX_BYTES_ENV, "").strip()
    if not raw:
        return include_text, DEFAULT_MAX_BYTES
    try:
        max_bytes = int(raw)
    except ValueError:
        max_bytes = 0
    if max_bytes < 1:
        raise Abort(f"{MAX_BYTES_ENV} must be a whole number of bytes, 1 or more, not {raw!r}", "bad_config")
    return include_text, max_bytes


def _list(session: requests.Session, url: str, params: dict[str, Any]) -> tuple[list[Any], dict]:
    """Every attachment record, following result.hasMore / result.nextSince."""
    records: list[Any] = []
    seen: set[str] = set()
    params = dict(params)
    since_param = ENDPOINT.since_param
    assert since_param is not None
    for page in range(1, MAX_LIST_PAGES + 1):
        body = get_json(session, url, params, ENDPOINT.label)
        page_records = _records(body)
        added = 0
        for record in page_records:
            key = _attachment_id(record)
            if key is not None:
                # A page that starts at the previous page's last timestamp repeats its records.
                if key in seen:
                    continue
                seen.add(key)
            records.append(record)
            added += 1
        result = body.get("result") if isinstance(body, dict) else None
        result = result if isinstance(result, dict) else {}
        next_since = result.get("nextSince")
        if result.get("hasMore") is not True:
            return records, {"list_pages": page, "next_since": next_since}
        if not next_since or next_since == params.get(since_param) or not added:
            raise Abort(
                f"ServiceNow {ENDPOINT.label} endpoint reported hasMore but its nextSince "
                f"({next_since!r}) does not move past the records already returned",
                "bad_config",
            )
        params[since_param] = next_since
    raise Abort(f"ServiceNow {ENDPOINT.label} endpoint still had more after {MAX_LIST_PAGES} pages", "internal_error")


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


def _attachment_id(record: Any) -> Optional[str]:
    value = record.get(ID_FIELD) if isinstance(record, dict) else None
    return str(value).strip() if isinstance(value, (str, int)) and str(value).strip() else None


class TextBudget:
    """The characters of text still allowed in the evidence file, with include_text set."""

    def __init__(self) -> None:
        self.remaining = MAX_TOTAL_TEXT_CHARS


def _attachment(
    session: requests.Session, list_url: str, record: Any, max_bytes: int, budget: Optional[TextBudget]
) -> dict:
    attachment_id = _attachment_id(record)
    entry: dict[str, Any] = {"attachment_id": attachment_id, "metadata": record}
    if attachment_id is None:
        entry["content"] = _failed("no_attachment_id", f"record has no {ID_FIELD}")
        return entry
    # Relative to the api_url secret, which is not written into the evidence.
    path = f"/{quote(attachment_id, safe='')}/content"
    entry["content_path"] = path
    expected = _size(record)
    if expected is not None and expected > max_bytes:
        entry["content"] = _too_large(expected, max_bytes, "the record's sizeBytes")
        return entry
    try:
        entry["content"] = _content(session, list_url + path, expected, max_bytes, budget)
    except Abort as e:
        # A bad credential fails every request; stop instead of recording each one.
        if e.code == "auth_failed":
            raise
        entry["content"] = _failed(e.code or "error", e.reason)
    return entry


def _content(
    session: requests.Session, url: str, expected: Optional[int], max_bytes: int, budget: Optional[TextBudget]
) -> dict:
    """Hash and count the file as received, in chunks; keep only its start, to read text from.

    The text itself is kept only with include_text (a budget), and only as much as the
    budget allows, so no file's text outlives the read of that file."""
    resp = request(session, url, {}, "attachment content", stream=True)
    try:
        try:
            check_status(resp, "attachment content")
        except requests.RequestException as e:
            # With stream=True, check_status reads an error reply's body here; a
            # connection that drops mid-body fails this attachment, not the run.
            raise Abort(
                f"attachment content returned HTTP {resp.status_code}, and its body could not be read "
                f"({type(e).__name__})",
                "target_unreachable",
            ) from None
        reply_type = resp.headers.get("Content-Type")
        declared = _int(resp.headers.get("Content-Length"))
        if declared is not None and declared > max_bytes:
            return _too_large(declared, max_bytes, "the reply's Content-Length")
        digest = hashlib.sha256()
        size = 0
        start = bytearray()
        try:
            for chunk in resp.iter_content(CHUNK_BYTES):
                size += len(chunk)
                if size > max_bytes:
                    return _too_large(size, max_bytes, "the bytes received")
                digest.update(chunk)
                if len(start) < MAX_TEXT_SOURCE_BYTES:
                    start.extend(chunk[: MAX_TEXT_SOURCE_BYTES - len(start)])
        except requests.RequestException as e:
            raise Abort(f"attachment content stopped after {size} bytes: {e}", "target_unreachable") from None
    finally:
        resp.close()

    text, source, cut = _text(bytes(start), complete=size <= MAX_TEXT_SOURCE_BYTES)
    del start
    content: dict[str, Any] = {
        "status": "retrieved",
        "reply_content_type": reply_type,
        "bytes": size,
        "expected_bytes": expected,
        "size_matches": None if expected is None else size == expected,
        "sha256": digest.hexdigest(),
        "text_readable": text is not None,
        "text_source": source,
    }
    if budget is not None:
        content.update(_kept_text(text, cut, budget))
    return content


def _kept_text(text: Optional[str], cut: bool, budget: TextBudget) -> dict:
    """The text fields written with include_text, cut to MAX_TEXT_CHARS and to what is left of the budget."""
    if text is None:
        return {"text_omitted": False, "text_truncated": False, "text": None}
    if budget.remaining <= 0:
        return {"text_omitted": True, "text_truncated": False, "text": None}
    limit = min(MAX_TEXT_CHARS, budget.remaining)
    kept = text[:limit]
    budget.remaining -= len(kept)
    return {"text_omitted": False, "text_truncated": cut or len(text) > limit, "text": kept}


def _text(data: bytes, complete: bool) -> tuple[Optional[str], Optional[str], bool]:
    """(text, where it came from, whether only the start of the file was read)."""
    if data[:2] == b"PK":
        if not complete:
            return None, None, False
        text = _docx_text(data)
        if text is not None:
            return text, "docx", False
    if b"\x00" in data:
        return None, None, False
    try:
        return data.decode("utf-8"), "plain", not complete
    except UnicodeDecodeError as e:
        # The kept start of a long file can end inside a character.
        if not complete and e.start >= len(data) - 3:
            try:
                return data[: e.start].decode("utf-8"), "plain", True
            except UnicodeDecodeError:
                pass
        return None, None, False


def _docx_text(data: bytes) -> Optional[str]:
    """The paragraphs of a .docx, or None if it cannot be read. Any file a user attached
    reaches here, so a damaged one means "no text" and never stops the run."""
    try:
        return _docx_paragraphs(data)
    except DOCX_READ_ERRORS as e:
        logger.debug("no text read from a .docx: %s", type(e).__name__)
        return None


def _docx_paragraphs(data: bytes) -> Optional[str]:
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        info = z.getinfo("word/document.xml")
        if info.file_size > MAX_DOCX_XML_BYTES:
            return None
        root = ElementTree.fromstring(z.read(info))
    fallbacks = {id(n) for f in root.iter(MC_FALLBACK) for n in f.iter()}
    paragraphs = []
    for p in root.iter(f"{WORD_NS}p"):
        if id(p) in fallbacks:
            continue
        parts: list[str] = []
        _runs(p, parts)
        paragraphs.append("".join(parts))
    return "\n".join(paragraphs)


def _runs(node: Any, parts: list[str]) -> None:
    """The text of one paragraph, without the paragraphs nested in it (text boxes):
    root.iter visits those on their own. A loop, not recursion, so deep nesting
    cannot exhaust the stack."""
    stack = [iter(node)]
    while stack:
        child = next(stack[-1], None)
        if child is None:
            stack.pop()
            continue
        tag = child.tag
        if tag == f"{WORD_NS}p" or tag == MC_FALLBACK:
            continue
        if tag == f"{WORD_NS}t" and child.text:
            parts.append(child.text)
        elif tag == f"{WORD_NS}tab":
            parts.append("\t")
        elif tag in (f"{WORD_NS}br", f"{WORD_NS}cr"):
            parts.append("\n")
        stack.append(iter(child))


def _field(record: Any, names: tuple[str, ...]) -> Any:
    if not isinstance(record, dict):
        return None
    for name in names:
        value = record.get(name)
        # A reference field can come back as {"value": ..., "link": ...}.
        if isinstance(value, dict):
            value = value.get("value")
        if value is not None and str(value).strip():
            return value
    return None


def _size(record: Any) -> Optional[int]:
    return _int(_field(record, SIZE_FIELDS))


def _int(value: Any) -> Optional[int]:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return int(number) if number.is_integer() and number >= 0 else None


def _failed(code: str, message: str) -> dict:
    return {"status": "failed", "error_code": code, "error": message}


def _too_large(size: int, max_bytes: int, by: str) -> dict:
    return {
        "status": "skipped_too_large",
        "bytes_at_least": size,
        "max_attachment_bytes": max_bytes,
        "message": f"not read: {by} is {size} bytes, over max_attachment_bytes ({max_bytes})",
    }


def _summary(attachments: list[dict]) -> dict:
    total = len(attachments)
    contents = [a["content"] for a in attachments]
    retrieved = [c for c in contents if c["status"] == "retrieved"]
    skipped = sum(1 for c in contents if c["status"] == "skipped_too_large")
    return {
        "total_attachments": total,
        "attachments_without_id": sum(1 for c in contents if c.get("error_code") == "no_attachment_id"),
        "attachments_retrieved": len(retrieved),
        "attachments_failed": sum(1 for c in contents if c["status"] == "failed"),
        "attachments_skipped_too_large": skipped,
        "attachments_with_text": sum(1 for c in retrieved if c["text_readable"]),
        "attachments_without_text": sum(1 for c in retrieved if not c["text_readable"]),
        "attachments_empty": sum(1 for c in retrieved if c["bytes"] == 0),
        "attachments_text_truncated": sum(1 for c in retrieved if c.get("text_truncated")),
        "attachments_text_omitted": sum(1 for c in retrieved if c.get("text_omitted")),
        "attachments_size_mismatch": sum(1 for c in retrieved if c["size_matches"] is False),
        "attachments_size_unknown": sum(1 for c in retrieved if c["size_matches"] is None),
        "retrieved_percentage": round(len(retrieved) * 100 / total) if total else None,
        "all_attachments_retrieved": len(retrieved) == total if total else None,
    }


if __name__ == "__main__":
    raise SystemExit(main())
