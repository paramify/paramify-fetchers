#!/usr/bin/env python3
"""Fetches one configured file from a GitLab project repository with commit metadata."""

import base64
import fnmatch
import hashlib
import json
import logging
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import quote

import requests
import yaml
from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))

from fetcher_status import error_text, report_failure  # noqa: E402

logger = logging.getLogger("gitlab_repository_file")

REDACTED = "[REDACTED]"

HTTP_ERROR_CODES = {
    401: "auth_failed",
    403: "not_authorized",
    404: "bad_config",
    429: "rate_limited",
}

_KV_LINE_RE = re.compile(
    r'^(?P<prefix>\s*(?:-\s+)?(?P<quote>["\']?)(?P<key>[A-Za-z0-9_.-]+)(?P=quote)\s*(?P<sep>[:=]))'
    r'(?P<rest>.*)$'
)
_NAME_LINE_RE = re.compile(r'^(?P<indent>\s*)-\s+name:\s*["\']?(?P<name>[A-Za-z0-9_.-]+)["\']?\s*(?:#.*)?$')
_VALUE_LINE_RE = re.compile(r'^(?P<prefix>\s*value\s*:\s*)(?P<rest>.*)$')


def current_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"Missing required env var: {name}")
    return value


def sanitize_for_filename(value: str) -> str:
    sanitized = value.replace("/", "_").replace(" ", "_")
    return re.sub(r"[^a-zA-Z0-9_-]", "_", sanitized)


def parse_redact_patterns(raw: str) -> List[str]:
    return [part.strip().lower() for part in raw.split(",") if part.strip()]


def _key_matches(key: str, patterns: Sequence[str]) -> bool:
    lowered = key.lower()
    return any(fnmatch.fnmatch(lowered, pat) for pat in patterns)


def redact_parsed(obj: Any, patterns: Sequence[str]) -> Tuple[Any, Set[str], int]:
    """Recursively replace scalar values under matching keys with [REDACTED]."""
    if not patterns:
        return obj, set(), 0

    matched_keys: Set[str] = set()
    count = 0

    def _scrub_all_scalars(node: Any, key_label: str) -> Any:
        nonlocal count
        if isinstance(node, dict):
            return {k: _scrub_all_scalars(v, str(k)) for k, v in node.items()}
        if isinstance(node, list):
            return [_scrub_all_scalars(item, key_label) for item in node]
        if node is None:
            return None
        matched_keys.add(key_label)
        count += 1
        return REDACTED

    def _walk(node: Any) -> Any:
        nonlocal count
        if isinstance(node, dict):
            if (
                isinstance(node.get("name"), str)
                and "value" in node
                and _key_matches(node["name"], patterns)
                and node["value"] is not None
            ):
                matched_keys.add(node["name"])
                count += 1
                return {k: (REDACTED if k == "value" else _walk(v)) for k, v in node.items()}
            out = {}
            for k, v in node.items():
                key_str = str(k)
                if _key_matches(key_str, patterns):
                    if isinstance(v, (dict, list)):
                        out[k] = _scrub_all_scalars(v, key_str)
                    elif v is not None:
                        matched_keys.add(key_str)
                        count += 1
                        out[k] = REDACTED
                    else:
                        out[k] = None
                else:
                    out[k] = _walk(v)
            return out
        if isinstance(node, list):
            return [_walk(item) for item in node]
        return node

    return _walk(obj), matched_keys, count


def redact_raw_text(content: str, patterns: Sequence[str]) -> Tuple[str, Set[str], int]:
    """Scrub values of matching keys (and matching YAML sections/block scalars) in raw text."""
    if not patterns:
        return content, set(), 0

    matched_keys: Set[str] = set()
    count = 0
    out_lines: List[str] = []
    lines = content.splitlines(keepends=True)

    section_indent: Optional[int] = None
    block_scalar_indent: Optional[int] = None
    pending_env_name: Optional[Tuple[int, str]] = None

    for line in lines:
        ending = "\r\n" if line.endswith("\r\n") else ("\n" if line.endswith("\n") else "")
        body = line[:-len(ending)] if ending else line
        stripped = body.strip()
        indent = len(body) - len(body.lstrip(" \t"))

        if block_scalar_indent is not None:
            if stripped == "" or indent > block_scalar_indent:
                continue
            block_scalar_indent = None

        if section_indent is not None and stripped and not stripped.startswith("#"):
            same_indent_item = indent == section_indent and stripped.startswith("- ")
            if indent <= section_indent and not same_indent_item:
                section_indent = None

        if pending_env_name is not None:
            env_indent, env_key = pending_env_name
            m_val = _VALUE_LINE_RE.match(body)
            if m_val and indent > env_indent:
                matched_keys.add(env_key)
                count += 1
                out_lines.append(f'{m_val.group("prefix")}"{REDACTED}"{ending}')
                pending_env_name = None
                continue
            if stripped and not stripped.startswith("#") and indent <= env_indent:
                pending_env_name = None

        if not stripped or stripped.startswith("#"):
            out_lines.append(line)
            continue

        if section_indent is not None and stripped.startswith("- ") and not _KV_LINE_RE.match(body):
            count += 1
            out_lines.append(f'{body[:indent]}- "{REDACTED}"{ending}')
            continue

        m_name = _NAME_LINE_RE.match(body)
        if m_name and _key_matches(m_name.group("name"), patterns):
            pending_env_name = (len(m_name.group("indent")), m_name.group("name"))
            out_lines.append(line)
            continue

        m_kv = _KV_LINE_RE.match(body)
        if m_kv:
            key = m_kv.group("key")
            rest = m_kv.group("rest")
            val_part = rest.strip()
            in_redacted_section = section_indent is not None and indent > section_indent
            key_hit = _key_matches(key, patterns)

            if key_hit and (val_part == "" or val_part.startswith("#")):
                if section_indent is None:
                    section_indent = m_kv.start("key") - len(m_kv.group("quote"))
                out_lines.append(line)
                continue

            if (key_hit or in_redacted_section) and val_part and not val_part.startswith("#"):
                matched_keys.add(key)
                count += 1
                block_scalar_indent = m_kv.start("key") - len(m_kv.group("quote"))
                trailing_comma = "," if val_part.rstrip().endswith(",") and m_kv.group("quote") == '"' else ""
                out_lines.append(f'{m_kv.group("prefix")} "{REDACTED}"{trailing_comma}{ending}')
                continue

        out_lines.append(line)

    return "".join(out_lines), matched_keys, count


def _json_safe(node: Any) -> Any:
    if isinstance(node, dict):
        return {k if isinstance(k, str) else str(k): _json_safe(v) for k, v in node.items()}
    if isinstance(node, (list, tuple, set)):
        return [_json_safe(item) for item in node]
    return node


def render_redacted(original: str, parsed_format: str, content_parsed: Any) -> str:
    if parsed_format == "json":
        return json.dumps(content_parsed, indent=2, default=str) + "\n"
    docs = content_parsed if len(list(yaml.safe_load_all(original))) > 1 else [content_parsed]
    return yaml.safe_dump_all(docs, sort_keys=False, allow_unicode=True)


def parse_content(file_path: str, content: str) -> Tuple[str, Any, Optional[bool], Optional[str]]:
    suffix = Path(file_path).suffix.lower()
    if suffix in {".yaml", ".yml"}:
        try:
            docs = list(yaml.safe_load_all(content))
            if not docs:
                parsed: Any = None
            elif len(docs) == 1:
                parsed = docs[0]
            else:
                parsed = docs
            return "yaml", _json_safe(parsed), True, None
        except yaml.YAMLError as exc:
            return "yaml", None, False, str(exc)
    if suffix == ".json":
        try:
            return "json", json.loads(content), True, None
        except ValueError as exc:
            return "json", None, False, str(exc)
    return "text", None, None, None


def fetch_repository_file(
    gitlab_url: str,
    api_token: str,
    project_id: str,
    file_path: str,
    branch: str,
    redact_patterns: Sequence[str] = (),
) -> Tuple[Dict[str, Any], Optional[str]]:
    normalized_path = file_path.lstrip("/")
    api_endpoint = f"{gitlab_url.rstrip('/')}/api/v4"
    encoded_project = quote(project_id, safe="")
    encoded_path = quote(normalized_path, safe="")
    url = f"{api_endpoint}/projects/{encoded_project}/repository/files/{encoded_path}"
    headers = {"PRIVATE-TOKEN": api_token, "Accept": "application/json"}

    try:
        response = requests.get(url, headers=headers, params={"ref": branch}, timeout=30)
    except requests.RequestException as exc:
        failure = {
            "operation": f"fetch repository file {normalized_path}",
            "type": type(exc).__name__,
            "message": error_text(exc),
        }
        return _error_payload(project_id, gitlab_url, normalized_path, branch, failure), "target_unreachable"

    if response.status_code != 200:
        code = HTTP_ERROR_CODES.get(response.status_code, "partial_failure")
        failure = {
            "operation": f"fetch repository file {normalized_path}",
            "type": f"HTTP{response.status_code}",
            "message": f"GitLab API returned {response.status_code}: {response.text[:300]}",
        }
        return _error_payload(project_id, gitlab_url, normalized_path, branch, failure), code

    try:
        file_data = response.json()
        if not isinstance(file_data, dict) or not isinstance(file_data.get("content"), str):
            raise ValueError("GitLab response has no file content")
        raw_bytes = base64.b64decode(file_data["content"])
        content_raw = raw_bytes.decode("utf-8")
    except (ValueError, UnicodeDecodeError) as exc:
        failure = {
            "operation": f"decode repository file {normalized_path}",
            "type": type(exc).__name__,
            "message": error_text(exc),
        }
        return _error_payload(project_id, gitlab_url, normalized_path, branch, failure), "internal_error"

    parsed_format, content_parsed, parse_succeeded, parse_error = parse_content(normalized_path, content_raw)

    redacted_keys: Set[str] = set()
    redacted_count = 0
    if redact_patterns:
        original = content_raw
        content_raw, raw_keys, raw_count = redact_raw_text(content_raw, redact_patterns)
        redacted_keys |= raw_keys
        if content_parsed is not None:
            content_parsed, parsed_keys, parsed_count = redact_parsed(content_parsed, redact_patterns)
            redacted_keys |= parsed_keys
            redacted_count = max(parsed_count, raw_count)
            if parsed_count:
                _, reparsed, ok, _ = parse_content(normalized_path, content_raw)
                if not ok or reparsed != content_parsed:
                    # The line scrubber missed a value, so write the raw text from the redacted structure.
                    content_raw = render_redacted(original, parsed_format, content_parsed)
        else:
            redacted_count = raw_count
        if parse_error is not None:
            # A parser message can quote the line it failed on.
            parse_error = f"Could not parse the file as {parsed_format}"

    sha256 = file_data.get("content_sha256") or hashlib.sha256(raw_bytes).hexdigest()
    line_count = len(content_raw.splitlines())

    payload: Dict[str, Any] = {
        "project_id": project_id,
        "gitlab_url": gitlab_url,
        "branch": branch,
        "ref": file_data.get("ref") or branch,
        "file_path": file_data.get("file_path") or normalized_path,
        "file_name": file_data.get("file_name") or Path(normalized_path).name,
        "commit_id": file_data.get("commit_id"),
        "last_commit_id": file_data.get("last_commit_id"),
        "blob_id": file_data.get("blob_id"),
        "content_sha256": sha256,
        "size_bytes": len(raw_bytes),
        "line_count": line_count,
        "redacted_keys": sorted(redacted_keys),
        "content_raw": content_raw,
        "content_parsed": content_parsed,
        "retrieved_at": current_timestamp(),
        "summary": {
            "file_found": True,
            "size_bytes": len(raw_bytes),
            "line_count": line_count,
            "parsed_format": parsed_format,
            "parse_succeeded": parse_succeeded,
            "redacted_fields": redacted_count,
        },
        "metadata": {
            "partial_failure": False,
            "api_failures": [],
        },
    }
    if parse_error is not None:
        payload["parse_error"] = parse_error
    return payload, None


def _error_payload(
    project_id: str,
    gitlab_url: str,
    file_path: str,
    branch: str,
    failure: Dict[str, str],
) -> Dict[str, Any]:
    return {
        "project_id": project_id,
        "gitlab_url": gitlab_url,
        "branch": branch,
        "ref": branch,
        "file_path": file_path,
        "file_name": Path(file_path).name,
        "commit_id": None,
        "last_commit_id": None,
        "blob_id": None,
        "content_sha256": None,
        "size_bytes": 0,
        "line_count": 0,
        "redacted_keys": [],
        "content_raw": None,
        "content_parsed": None,
        "retrieved_at": current_timestamp(),
        "summary": {
            "file_found": False,
            "size_bytes": 0,
            "line_count": 0,
            "parsed_format": "text",
            "parse_succeeded": None,
            "redacted_fields": 0,
        },
        "metadata": {
            "partial_failure": True,
            "api_failures": [failure],
        },
    }


def bundle_files(payloads: List[Dict[str, Any]]) -> Dict[str, Any]:
    summaries = [item["summary"] for item in payloads]
    failures = [f for item in payloads for f in item["metadata"]["api_failures"]]
    formats = {item["parsed_format"] for item in summaries}
    parses = [item["parse_succeeded"] for item in summaries if item["parse_succeeded"] is not None]
    first = payloads[0]
    return {
        "project_id": first["project_id"],
        "gitlab_url": first["gitlab_url"],
        "branch": first["branch"],
        "files": [{k: v for k, v in item.items() if k != "metadata"} for item in payloads],
        "retrieved_at": current_timestamp(),
        "summary": {
            "file_found": all(item["file_found"] for item in summaries),
            "size_bytes": sum(item["size_bytes"] for item in summaries),
            "line_count": sum(item["line_count"] for item in summaries),
            "parsed_format": formats.pop() if len(formats) == 1 else "mixed",
            "parse_succeeded": all(parses) if parses else None,
            "redacted_fields": sum(item["redacted_fields"] for item in summaries),
        },
        "metadata": {"partial_failure": bool(failures), "api_failures": failures},
    }


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    output_dir.mkdir(parents=True, exist_ok=True)

    try:
        target_name = get_env("GITLAB_TARGET_NAME")
        gitlab_url = get_env("GITLAB_URL")
        api_token = get_env("GITLAB_API_TOKEN")
        project_id = get_env("GITLAB_PROJECT_ID")
        file_path = get_env("GITLAB_FILE_PATH")
    except RuntimeError as exc:
        report_failure(str(exc), "bad_config")
        return 1

    branch = os.environ.get("GITLAB_BRANCH", "main").strip() or "main"
    redact_patterns = parse_redact_patterns(os.environ.get("GITLAB_REDACT_KEYS", ""))

    extra = [part.strip() for part in os.environ.get("GITLAB_ADDITIONAL_FILE_PATHS", "").split(",") if part.strip()]
    results = [
        fetch_repository_file(
            gitlab_url=gitlab_url,
            api_token=api_token,
            project_id=project_id,
            file_path=path,
            branch=branch,
            redact_patterns=redact_patterns,
        )
        for path in [file_path, *extra]
    ]
    error_code = next((code for _, code in results if code), None)
    payload = bundle_files([item for item, _ in results]) if extra else results[0][0]

    normalized_path = file_path.lstrip("/")
    output_path = (
        output_dir
        / f"gitlab_repository_file_{sanitize_for_filename(target_name)}_{sanitize_for_filename(normalized_path)}.json"
    )
    output_path.write_text(json.dumps(payload, indent=2, default=str))
    logger.info("Evidence saved to %s", output_path)

    failures = payload["metadata"]["api_failures"]
    if failures:
        first = failures[0]
        reason = f"GitLab {first['operation']} failed: {first['message']}"
        report_failure(reason, error_code or "partial_failure")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
