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
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import quote

import requests
import yaml
from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))

import gitlab_api  # noqa: E402
from fetcher_status import error_text, report_failure  # noqa: E402

logger = logging.getLogger("gitlab_repository_file")

REDACTED = "[REDACTED]"

HTTP_ERROR_CODES = {
    401: "auth_failed",
    403: "not_authorized",
    404: "bad_config",
    429: "rate_limited",
}

_ASSIGN_RE = re.compile(
    r'(?<![A-Za-z0-9_.])(?P<quote>\\?["\'])?(?P<key>[A-Za-z0-9_][A-Za-z0-9_.-]*)(?:\\?["\'])?\s*(?P<sep>=>|:=|[:=])'
)
_HEREDOC_RE = re.compile(r'<<-?~?\s*["\']?(?P<end>[A-Za-z_][A-Za-z0-9_]*)["\']?')
_NAME_RE = re.compile(r'(?:^|[\s{,-])["\']?name["\']?\s*:\s*["\']?(?P<name>[A-Za-z0-9_.-]+)["\']?')
_VALUE_RE = re.compile(r'(?P<prefix>(?:^|[\s{,-])["\']?value["\']?\s*:\s*)')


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
    return any(fnmatch.fnmatchcase(lowered, pat) for pat in patterns)


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" \t"))


def _closing(value: str) -> Optional[str]:
    """What ends a value that may run over several lines."""
    heredoc = _HEREDOC_RE.match(value)
    if heredoc:
        return heredoc.group("end")
    for mark in ('"""', "'''", '"', "'"):
        if value.startswith(mark):
            return None if mark in value[len(mark):] else mark
    for opening, closing in (("{", "}"), ("[", "]"), ("(", ")")):
        if value.startswith(opening) and value.count(opening) > value.count(closing):
            return closing
    return None


def redact_text(content: str, patterns: Sequence[str]) -> Tuple[str, Set[str], int]:
    """Replace the value of each matching `key=value` or `key: value` written inside a string."""
    matched_keys: Set[str] = set()
    count = 0
    lines = content.splitlines(keepends=True)
    out: List[str] = []
    index = 0
    env_name: Optional[Tuple[int, str]] = None

    while index < len(lines):
        line = lines[index]
        index += 1
        body = line.rstrip("\r\n")
        ending = line[len(body):]
        indent = _indent(body)

        hit: Optional[Tuple[str, int]] = None
        if env_name is not None:
            found = _VALUE_RE.search(body)
            if found and indent >= env_name[0]:
                hit = (env_name[1], found.end())
                env_name = None
            elif body.strip() and indent <= env_name[0]:
                env_name = None
        if hit is None:
            named = _NAME_RE.search(body)
            if named and _key_matches(named.group("name"), patterns):
                found = _VALUE_RE.search(body, named.end())
                if found:
                    hit = (named.group("name"), found.end())
                else:
                    env_name = (indent, named.group("name"))
        if hit is None:
            for assign in _ASSIGN_RE.finditer(body):
                key = assign.group("key")
                if _key_matches(key, patterns):
                    hit = (key, assign.end())
                    break
        if hit is None:
            out.append(line)
            continue

        key, start = hit
        value = body[start:].strip()
        closing = _closing(value)
        while index < len(lines):
            following = lines[index]
            if closing is not None:
                index += 1
                if closing in following:
                    break
            elif value.endswith("\\"):
                index += 1
                value = following.strip()
            elif not following.strip() or _indent(following) > indent:
                index += 1
            else:
                break
        matched_keys.add(key)
        count += 1
        out.append(f"{body[:start]} {REDACTED}{ending}")

    return "".join(out), matched_keys, count


def redact_parsed(obj: Any, patterns: Sequence[str]) -> Tuple[Any, Set[str], int]:
    """Recursively replace values under matching keys, and matching assignments inside strings."""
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

    def _scrub_text(text: str) -> str:
        nonlocal count
        if text.lstrip()[:1] in ("{", "["):
            try:
                inner = json.loads(text)
            except ValueError:
                inner = None
            if isinstance(inner, (dict, list)):
                scrubbed = _walk(inner)
                return text if scrubbed == inner else json.dumps(scrubbed)
        scrubbed_text, keys, found = redact_text(text, patterns)
        matched_keys.update(keys)
        count += found
        return scrubbed_text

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
                return {k: (REDACTED if k == "value" else v if k == "name" else _walk(v)) for k, v in node.items()}
            out = {}
            for k, v in node.items():
                key_str = str(k)
                if _key_matches(key_str, patterns):
                    if isinstance(v, (dict, list)):
                        before = count
                        out[k] = _scrub_all_scalars(v, key_str)
                        if count > before:
                            matched_keys.add(key_str)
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
            items: List[Any] = []
            flag: Optional[str] = None
            for item in node:
                if flag is not None and item is not None:
                    matched_keys.add(flag)
                    count += 1
                    items.append(REDACTED)
                    flag = None
                    continue
                flag = None
                if isinstance(item, str) and re.fullmatch(r"--?[A-Za-z0-9_][A-Za-z0-9_.-]*", item):
                    name = item.lstrip("-")
                    if _key_matches(name, patterns):
                        flag = name
                items.append(_walk(item))
            return items
        if isinstance(node, str):
            return _scrub_text(node)
        return node

    return _walk(obj), matched_keys, count


def _json_safe(node: Any) -> Any:
    if isinstance(node, dict):
        return {k if isinstance(k, str) else str(k): _json_safe(v) for k, v in node.items()}
    if isinstance(node, (list, tuple, set)):
        return [_json_safe(item) for item in node]
    return node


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
    deadline: Optional[float] = None,
) -> Tuple[Dict[str, Any], Optional[str]]:
    normalized_path = file_path.lstrip("/")
    api_endpoint = f"{gitlab_url.rstrip('/')}/api/v4"
    encoded_project = quote(project_id, safe="")
    encoded_path = quote(normalized_path, safe="")
    url = f"{api_endpoint}/projects/{encoded_project}/repository/files/{encoded_path}"
    headers = {"PRIVATE-TOKEN": api_token, "Accept": "application/json"}

    try:
        response = gitlab_api.http_get(url, headers, {"ref": branch}, deadline, log=logger)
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

    line_count = len(content_raw.splitlines())
    redacted_keys: Set[str] = set()
    redacted_count = 0
    content_fields: Dict[str, Any] = {"content_raw": content_raw}
    if redact_patterns:
        # Raw text can't be redacted reliably, so redaction leaves it out.
        content_fields = {"content_raw": None, "content_raw_status": "withheld_by_setting"}
        if content_parsed is not None:
            content_parsed, redacted_keys, redacted_count = redact_parsed(content_parsed, redact_patterns)
        if parse_error is not None:
            # A parser message can quote the line it failed on.
            parse_error = f"Could not parse the file as {parsed_format}"

    sha256 = file_data.get("content_sha256") or hashlib.sha256(raw_bytes).hexdigest()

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
        **content_fields,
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
    deadline = time.monotonic() + gitlab_api.COLLECTION_BUDGET_SECONDS
    results = [
        fetch_repository_file(
            gitlab_url=gitlab_url,
            api_token=api_token,
            project_id=project_id,
            file_path=path,
            branch=branch,
            redact_patterns=redact_patterns,
            deadline=deadline,
        )
        for path in [file_path, *extra]
    ]
    error_code = next((code for _, code in results if code), None)
    payload = bundle_files([item for item, _ in results]) if extra else results[0][0]
    if redact_patterns:
        seen = {key for item, _ in results for key in item["redacted_keys"]}
        payload["unmatched_redact_keys"] = [pat for pat in redact_patterns if not any(_key_matches(k, [pat]) for k in seen)]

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
