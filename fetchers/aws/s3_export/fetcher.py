#!/usr/bin/env python3
"""The newest file under one S3 prefix per target, as evidence.

A tool that cannot be reached from the runner (a scanner run by a partner, a
system behind another team's network) often drops its exports into a bucket on
a schedule. Each target names one prefix. The fetcher lists it, takes the newest
object, and writes its content, unchanged, with where it came from and how old
it is. Each target has its own evidence set, EVD-S3-EXPORT-<name>.
"""

from __future__ import annotations

import csv
import fnmatch
import hashlib
import io
import json
import logging
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

import boto3
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    NoCredentialsError,
    NoRegionError,
)

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "_lib"))
from fetcher_run import run_fetcher  # noqa: E402

NAME = "aws_s3_export"
logger = logging.getLogger(NAME)

FORMATS = ("auto", "json", "jsonl", "csv", "text")
EXTENSIONS = {".json": "json", ".jsonl": "jsonl", ".ndjson": "jsonl", ".csv": "csv"}
DEFAULT_MAX_MB = 25
# A prefix this large is a misconfigured target (the bucket root, say), not one export.
MAX_LISTED = 100_000


class Abort(Exception):
    """The target can't be collected; `code` is a contract status code."""

    def __init__(self, message: str, code: str):
        super().__init__(message)
        self.code = code


def output_name() -> str:
    name = os.environ.get("S3_EXPORT_NAME", "").strip()
    return f"{NAME}_{re.sub(r'[^A-Za-z0-9_-]', '_', name) or 'unnamed'}.json"


def settings() -> Dict[str, Any]:
    """The target's fields from the env vars the runner sets from target_schema."""
    values = {
        key: os.environ.get(env, "").strip()
        for key, env in (
            ("name", "S3_EXPORT_NAME"),
            ("bucket", "S3_EXPORT_BUCKET"),
            ("prefix", "S3_EXPORT_PREFIX"),
            ("pattern", "S3_EXPORT_PATTERN"),
            ("format", "S3_EXPORT_FORMAT"),
            ("max_mb", "S3_EXPORT_MAX_MB"),
        )
    }
    for key in ("name", "bucket", "prefix"):
        if not values[key]:
            raise Abort(f"S3_EXPORT_{key.upper()} is not set", "bad_config")
    if values["bucket"].startswith("s3://") or "/" in values["bucket"]:
        raise Abort(
            "bucket must be the bucket name alone; put the folder in prefix",
            "bad_config",
        )
    values["format"] = values["format"].lower() or "auto"
    if values["format"] not in FORMATS:
        raise Abort(
            f"format must be one of {', '.join(FORMATS)}, not {values['format']!r}",
            "bad_config",
        )
    max_mb = values["max_mb"] or str(DEFAULT_MAX_MB)
    if not max_mb.isdigit() or int(max_mb) < 1:
        raise Abort(
            f"max_mb must be a whole number of megabytes, not {max_mb!r}", "bad_config"
        )
    values["max_bytes"] = int(max_mb) * 1024 * 1024
    return values


def newest_object(
    s3: Any, bucket: str, prefix: str, pattern: str
) -> tuple[Optional[dict], int]:
    """The newest object under the prefix whose file name matches the pattern, and how many matched."""
    newest, matched, listed = None, 0, 0
    for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix=prefix
    ):
        for obj in page.get("Contents", []):
            listed += 1
            if listed > MAX_LISTED:
                raise Abort(
                    f"more than {MAX_LISTED} objects under s3://{bucket}/{prefix}; "
                    "point prefix at the folder of one export",
                    "bad_config",
                )
            key = obj["Key"]
            if key.endswith("/") or (
                pattern and not fnmatch.fnmatch(key.rsplit("/", 1)[-1], pattern)
            ):
                continue
            matched += 1
            if newest is None or (obj["LastModified"], key) > (
                newest["LastModified"],
                newest["Key"],
            ):
                newest = obj
    return newest, matched


def parse(
    raw: bytes, key: str, fmt: str
) -> tuple[str, Any, Optional[int], Optional[list]]:
    """The content as the format reads it: (format, content, record_count, columns)."""
    if fmt == "auto":
        fmt = EXTENSIONS.get(os.path.splitext(key)[1].lower(), "text")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise Abort(
            f"{key} is not UTF-8 text; this fetcher reads text exports only",
            "bad_config",
        ) from None
    try:
        if fmt == "json":
            content = json.loads(text)
            return (
                fmt,
                content,
                len(content) if isinstance(content, list) else None,
                None,
            )
        if fmt == "jsonl":
            content = [json.loads(line) for line in text.splitlines() if line.strip()]
            return fmt, content, len(content), None
        if fmt == "csv":
            reader = csv.DictReader(io.StringIO(text, newline=""))
            rows = list(reader)
            return fmt, rows, len(rows), list(reader.fieldnames or [])
    except (ValueError, csv.Error) as e:
        raise Abort(
            f"{key} could not be read as {fmt}: {e}; set format to match the file",
            "bad_config",
        ) from None
    return "text", text, None, None


def client_error_code(e: ClientError) -> str:
    code = e.response.get("Error", {}).get("Code", "")
    status = e.response.get("ResponseMetadata", {}).get("HTTPStatusCode") or 0
    if status == 403 or code in (
        "AccessDenied",
        "AllAccessDisabled",
        "InvalidAccessKeyId",
        "SignatureDoesNotMatch",
    ):
        return "not_authorized"
    if code in (
        "NoSuchBucket",
        "NoSuchKey",
        "PermanentRedirect",
        "AuthorizationHeaderMalformed",
    ) or status in (301, 404):
        return "bad_config"
    if code in (
        "SlowDown",
        "Throttling",
        "ThrottlingException",
        "RequestLimitExceeded",
    ):
        return "rate_limited"
    if status >= 500:
        return "target_unreachable"
    return "internal_error"


def error_code_for(e: BaseException) -> Optional[str]:
    if isinstance(e, ClientError):
        return client_error_code(e)
    if isinstance(e, NoCredentialsError):
        return "auth_failed"
    if isinstance(e, NoRegionError):
        return "bad_config"
    if isinstance(e, BotoCoreError):
        return "target_unreachable"
    return None


def make_client() -> Any:
    profile = os.environ.get("AWS_PROFILE", "").strip()
    session = boto3.Session(profile_name=profile) if profile else boto3.Session()
    return session.client("s3")


def failed(message: str, code: str, operation: str) -> Dict[str, Any]:
    return {
        "status": "error",
        "error_code": code,
        "message": message,
        "metadata": {
            "partial_failure": False,
            "api_failures": [
                {"operation": operation, "type": code, "message": message}
            ],
        },
        "retrieved_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def collect(s3: Any = None) -> Dict[str, Any]:
    try:
        cfg = settings()
    except Abort as e:
        return failed(str(e), e.code, "settings")
    bucket, prefix = cfg["bucket"], cfg["prefix"]
    s3 = s3 or make_client()

    operation = f"s3:ListObjectsV2 s3://{bucket}/{prefix}"
    try:
        obj, matched = newest_object(s3, bucket, prefix, cfg["pattern"])
        if obj is None:
            which = f" matching {cfg['pattern']}" if cfg["pattern"] else ""
            raise Abort(
                f"no file{which} under s3://{bucket}/{prefix}; the export has not arrived, "
                "or prefix or pattern is wrong",
                "bad_config",
            )
        key = obj["Key"]
        if obj["Size"] > cfg["max_bytes"]:
            raise Abort(
                f"s3://{bucket}/{key} is {obj['Size']} bytes, over max_mb "
                f"({cfg['max_bytes'] // (1024 * 1024)} MB)",
                "bad_config",
            )
        operation = f"s3:GetObject s3://{bucket}/{key}"
        response = s3.get_object(Bucket=bucket, Key=key)
        raw = response["Body"].read(cfg["max_bytes"] + 1)
        if len(raw) > cfg["max_bytes"]:
            raise Abort(
                f"s3://{bucket}/{key} grew past max_mb while it was read", "bad_config"
            )
        fmt, content, record_count, columns = parse(raw, key, cfg["format"])
    except Abort as e:
        return failed(str(e), e.code, operation)
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "error")
        return failed(f"{operation} failed ({code})", client_error_code(e), operation)
    except (BotoCoreError, NoCredentialsError, NoRegionError) as e:
        return failed(
            f"{operation} failed ({type(e).__name__})",
            error_code_for(e) or "internal_error",
            operation,
        )

    last_modified = response.get("LastModified") or obj["LastModified"]
    now = datetime.now(timezone.utc)
    logger.info("Read s3://%s/%s (%d bytes, %s)", bucket, key, len(raw), fmt)
    return {
        "status": "success",
        "metadata": {"partial_failure": False, "api_failures": []},
        "source": {
            "bucket": bucket,
            "prefix": prefix,
            "pattern": cfg["pattern"] or None,
            "key": key,
            "last_modified": last_modified.isoformat(),
            "size_bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "etag": (response.get("ETag") or obj.get("ETag") or "").strip('"') or None,
        },
        "summary": {
            "matching_objects": matched,
            "age_hours": round((now - last_modified).total_seconds() / 3600, 1),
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
