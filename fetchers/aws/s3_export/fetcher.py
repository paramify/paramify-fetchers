#!/usr/bin/env python3
"""The newest file under one S3 prefix per target, as evidence.

A tool that cannot be reached from the runner (a scanner run by a partner, a
system behind another team's network) often drops its exports into a bucket on
a schedule. Each target names one prefix. The fetcher lists it, takes the newest
object, and writes its content, unchanged, with where it came from and how old
it is. Each target has its own evidence set, EVD-S3-EXPORT-<name>.
"""

from __future__ import annotations

import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "_lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "_shared"))
from fetcher_run import run_fetcher  # noqa: E402
from s3_files import (  # noqa: E402
    Abort,
    error_code_for,
    file_part,
    format_of,
    make_client,
    parse_records,
    read_newest,
    target_from_env,
    text_of,
)

NAME = "aws_s3_export"
logger = logging.getLogger(NAME)

FORMATS = ("auto", "json", "jsonl", "csv", "text")
DEFAULT_MAX_MB = 25


def output_name() -> str:
    return f"{NAME}_{file_part(os.environ.get('S3_EXPORT_NAME', '').strip())}.json"


def failed(message: str, code: str) -> Dict[str, Any]:
    return {
        "status": "error",
        "error_code": code,
        "message": message,
        "metadata": {
            "partial_failure": False,
            "api_failures": [{"operation": NAME, "type": code, "message": message}],
        },
        "retrieved_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def collect(s3: Any = None) -> Dict[str, Any]:
    try:
        target = target_from_env(DEFAULT_MAX_MB)
        fmt = os.environ.get("S3_EXPORT_FORMAT", "").strip().lower() or "auto"
        if fmt not in FORMATS:
            raise Abort(
                f"format must be one of {', '.join(FORMATS)}, not {fmt!r}", "bad_config"
            )
        file = read_newest(s3 or make_client(), target)
        fmt = format_of(file.key, "" if fmt == "auto" else fmt) or "text"
        if fmt == "text":
            content, columns = text_of(file), None
        else:
            content, columns = parse_records(file, fmt)
    except Abort as e:
        return failed(str(e), e.code)

    if fmt == "text" or (fmt == "json" and not isinstance(content, list)):
        record_count = None
    else:
        record_count = len(content)
    now = datetime.now(timezone.utc)
    logger.info(
        "Read s3://%s/%s (%d bytes, %s)", target.bucket, file.key, len(file.raw), fmt
    )
    return {
        "status": "success",
        "metadata": {"partial_failure": False, "api_failures": []},
        "source": file.source(target),
        "summary": {
            "matching_objects": file.matching_objects,
            "age_hours": file.age_hours(now),
            "format": fmt,
            "record_count": record_count,
            "columns": columns,
        },
        "content": content,
        "retrieved_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def main() -> int:
    return run_fetcher(output_name(), collect, logger, error_code_for=error_code_for)


if __name__ == "__main__":
    raise SystemExit(main())
