#!/usr/bin/env python3
"""Which Document Robot deliverables a Paramify program has published to its Trust Center."""

import hashlib
import logging
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

import requests

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
import ver_common as vc  # noqa: E402
from fetcher_run import run_fetcher  # noqa: E402
from fetcher_status import error_text  # noqa: E402
from paramify_read import Client, ConfigError, ReadError, path_segment  # noqa: E402

logger = logging.getLogger("paramify_trust_center_deliverables")

OUTPUT_PREFIX = "paramify_trust_center_deliverables"
DELIVERABLE_TYPES = ("oscal", "cpo", "ocr", "avi", "ver", "vdr", "ksi-automation-coverage-report", "sdr", "mini-sdr")
CHUNK_BYTES = 1 << 20

LIMITATIONS = [
    "Only Document Robot deliverables can be read; files and links uploaded to the Trust Center by hand are not covered.",
    "The API does not say whether a deliverable is public or restricted, who has asked for or been given access, or "
    "when it was published.",
    "Published means the API returned the file. Its contents are hashed, not read, so this does not show that they are "
    "complete or current.",
]


def expected_deliverables() -> List[str]:
    names = [n.strip().lower() for n in os.environ.get("PARAMIFY_EXPECTED_DELIVERABLES", "").split(",") if n.strip()]
    if not names:
        raise ConfigError("Missing required env var: PARAMIFY_EXPECTED_DELIVERABLES")
    unknown = sorted(set(names) - set(DELIVERABLE_TYPES))
    if unknown:
        raise ConfigError(f"PARAMIFY_EXPECTED_DELIVERABLES has unknown types: {', '.join(unknown)}; "
                          f"use {', '.join(DELIVERABLE_TYPES)}")
    return [t for t in DELIVERABLE_TYPES if t in names]


def file_name(disposition: str) -> Optional[str]:
    match = re.search(r'filename="?([^";]+)"?', disposition or "")
    return match.group(1).strip() if match else None


def read_deliverable(client: Client, project_id: str, kind: str, expected: bool) -> Dict[str, Any]:
    """One deliverable's record. A 404 is the API's answer for one that isn't published."""
    operation = f"GET /trust-center/deliverables/{{programId}}/{kind}"
    record: Dict[str, Any] = {"deliverable_type": kind, "expected": expected, "state": "not_published",
                              "file_name": None, "content_type": None, "size_bytes": None, "sha256": None}
    try:
        response = client.get(f"/trust-center/deliverables/{project_id}/{kind}", operation=operation, accept="*/*",
                              stream=True)
    except ReadError as exc:
        if exc.status == 404:
            return record
        raise
    digest, size = hashlib.sha256(), 0
    try:
        with response:
            for chunk in response.iter_content(CHUNK_BYTES):
                digest.update(chunk)
                size += len(chunk)
    except requests.RequestException as exc:
        raise ReadError(operation, type(exc).__name__, error_text(exc)) from exc
    record.update(state="published" if size else "empty", size_bytes=size, sha256=digest.hexdigest() if size else None,
                  file_name=file_name(response.headers.get("Content-Disposition", "")),
                  content_type=response.headers.get("Content-Type"))
    return record


def summarize(records: List[Dict[str, Any]], expected: List[str]) -> Dict[str, Any]:
    wanted = [r for r in records if r["expected"]]
    known = all(r["state"] != "unread" for r in records)
    wanted_known = bool(wanted) and all(r["state"] != "unread" for r in wanted)
    return {
        "expected_deliverables": expected,
        "deliverables_checked": len(records),
        "published": sum(r["state"] == "published" for r in records) if known else None,
        "published_types": [r["deliverable_type"] for r in records if r["state"] == "published"] if known else None,
        "expected_published": sum(r["state"] == "published" for r in wanted) if wanted_known else None,
        "expected_not_published": sum(r["state"] != "published" for r in wanted) if wanted_known else None,
        "expected_not_published_types": ([r["deliverable_type"] for r in wanted if r["state"] != "published"]
                                         if wanted_known else None),
        "limitations": LIMITATIONS,
    }


def collect() -> Dict[str, Any]:
    result: Dict[str, Any] = {"status": "error", "metadata": {"datetime": vc.current_timestamp(),
                                                              "partial_failure": False, "api_failures": []}}
    try:
        project_id = path_segment(os.environ.get("PARAMIFY_PROJECT_ID", ""))
        if not project_id:
            raise ConfigError("Missing required env var: PARAMIFY_PROJECT_ID")
        expected, client = expected_deliverables(), Client()
    except ConfigError as exc:
        return {**result, "error_code": "bad_config", "message": str(exc)}

    errors: List[ReadError] = []
    records: List[Dict[str, Any]] = []
    program_name = None
    try:
        # A program the key can't see also answers 404 to every deliverable, which would read as "not published".
        program_name = client.get_json(f"/projects/{project_id}", operation="GET /projects/{projectId}").get("name")
    except ReadError as exc:
        errors.append(exc)
    for kind in DELIVERABLE_TYPES:
        record = {"deliverable_type": kind, "expected": kind in expected, "state": "unread", "file_name": None,
                  "content_type": None, "size_bytes": None, "sha256": None}
        if not errors:
            try:
                record = read_deliverable(client, project_id, kind, kind in expected)
            except ReadError as exc:
                errors.append(exc)
        records.append(record)

    result["metadata"].update(paramify_api_base_url=client.base_url, partial_failure=bool(errors),
                              api_failures=[e.as_failure() for e in errors])
    if errors:
        first = errors[0]
        result.update(error_code="bad_config" if first.status == 404 else first.code,
                      message=f"stopped at the first failed read: {first.operation}: {first.type}: {first.message}")
    else:
        result["status"] = "success"
    result.update(program={"id": project_id, "name": program_name or os.environ.get("PARAMIFY_PROGRAM_NAME") or None},
                  deliverables=records, summary=summarize(records, expected))
    return result


def output_name() -> str:
    env = {"project_id": os.environ.get("PARAMIFY_PROJECT_ID", ""),
           "program_name": os.environ.get("PARAMIFY_PROGRAM_NAME", "")}
    slug = vc.target_slug(env)
    return f"{OUTPUT_PREFIX}_{slug}.json" if slug else f"{OUTPUT_PREFIX}.json"


if __name__ == "__main__":
    sys.exit(run_fetcher(output_name(), collect, logger))
