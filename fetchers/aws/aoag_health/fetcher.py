#!/usr/bin/env python3
"""AWS AOAG Health: download SQL Server Always On Availability Group state CSVs from S3.

Reads one or more S3 URIs (comma-separated in AOAG_S3_PATHS), downloads each CSV
using the ambient AWS identity, parses it, and writes a combined JSON evidence file
with per-replica sync health counts.

Expected CSV columns: AG_Name, Replica, DatabaseName, SyncState, SyncHealth, IsSuspended

Output: $EVIDENCE_DIR/aws_aoag_health.json
Required env: AOAG_S3_PATHS (comma-separated s3:// URIs)
Optional env: AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import csv
import io
import json
import logging
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import boto3
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    NoCredentialsError,
    NoRegionError,
)
from dotenv import load_dotenv

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "_lib"))
from fetcher_status import report_failure  # noqa: E402

NAME = "aws_aoag_health"
logger = logging.getLogger(NAME)

EXPECTED_COLUMNS = {"AG_Name", "Replica", "DatabaseName", "SyncState", "SyncHealth", "IsSuspended"}
HEALTHY_SYNC_HEALTH = {"HEALTHY"}
SYNCHRONIZED_SYNC_STATES = {"SYNCHRONIZED", "SYNCHRONIZING"}
TRUTHY = {"1", "true", "yes"}


def _classify_client_error(error_code: str, http_status: int) -> str:
    if http_status == 403 or error_code in ("AccessDenied", "Forbidden"):
        return "not_authorized"
    if http_status == 404 or error_code in ("NoSuchKey", "NoSuchBucket"):
        return "bad_config"
    if http_status >= 500:
        return "target_unreachable"
    if re.search(r"Throttling|ThrottlingException|SlowDown", error_code, re.I):
        return "rate_limited"
    return "partial_failure"


def _classify_botocore_error(exc: BotoCoreError) -> str:
    name = type(exc).__name__
    if re.search(r"EndpointConnection|ConnectTimeout|ReadTimeout|Connection", name, re.I):
        return "target_unreachable"
    if isinstance(exc, NoCredentialsError):
        return "auth_failed"
    if isinstance(exc, NoRegionError):
        return "bad_config"
    return "partial_failure"


def _parse_uri(uri: str) -> tuple[str, str]:
    m = re.fullmatch(r"s3://([^/]+)/(.+)", uri)
    if not m:
        raise ValueError(f"not a valid s3:// URI: {uri!r}")
    return m.group(1), m.group(2)


def _fetch_object(s3_client: Any, bucket: str, key: str) -> tuple[str, datetime]:
    response = s3_client.get_object(Bucket=bucket, Key=key)
    body = response["Body"].read().decode("utf-8-sig")
    return body, response["LastModified"]


def _parse_csv(body: str) -> tuple[list[dict], list[str]]:
    reader = csv.DictReader(io.StringIO(body))
    rows = list(reader)
    return rows, list(reader.fieldnames or [])


def _health_summary(rows: list[dict]) -> dict:
    return {
        "unhealthy_sync_health": sum(
            1 for r in rows if r.get("SyncHealth", "").strip().upper() not in HEALTHY_SYNC_HEALTH
        ),
        "unsynchronized_rows": sum(
            1 for r in rows if r.get("SyncState", "").strip().upper() not in SYNCHRONIZED_SYNC_STATES
        ),
        "suspended_rows": sum(
            1 for r in rows if r.get("IsSuspended", "").strip().lower() in TRUTHY
        ),
    }


def collect(output_dir: Path, _s3=None) -> list[dict]:
    """Write the evidence file. Return the failures (empty when every path was read).

    main() reports them, after the "Evidence saved" line.
    """
    raw_paths = os.environ.get("AOAG_S3_PATHS", "").strip()
    if not raw_paths:
        return [{"operation": "config", "type": "bad_config",
                 "message": "AOAG_S3_PATHS is not set — provide a comma-separated list of s3:// URIs"}]

    uris = [p.strip() for p in raw_paths.split(",") if p.strip()]
    invalid = [u for u in uris if not u.startswith("s3://")]
    if invalid:
        return [{"operation": "config", "type": "bad_config",
                 "message": f"paths must be s3:// URIs, got: {', '.join(invalid)}"}]

    if _s3 is None:
        profile = os.environ.get("AWS_PROFILE")
        session = boto3.Session(profile_name=profile) if profile else boto3.Session()
        _s3 = session.client("s3")
    s3 = _s3

    now = datetime.now(tz=timezone.utc)
    files: list[dict] = []
    api_failures: list[dict] = []
    total_rows = 0
    total_unhealthy = 0
    total_unsynchronized = 0
    total_suspended = 0
    max_age_hours: float = 0.0

    for uri in uris:
        try:
            bucket, key = _parse_uri(uri)
        except ValueError as e:
            msg = str(e)
            api_failures.append({"operation": f"parse {uri}", "type": "bad_config", "message": msg})
            files.append({"path": uri, "status": "unread", "error": msg,
                          "row_count": None, "columns": None, "rows": None,
                          "last_modified": None, "age_hours": None})
            continue

        try:
            body, last_modified = _fetch_object(s3, bucket, key)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
            failure_type = _classify_client_error(code, status)
            msg = f"s3:GetObject s3://{bucket}/{key} failed ({code}, HTTP {status})"
            logger.error(msg)
            api_failures.append({"operation": f"s3:GetObject s3://{bucket}/{key}",
                                  "type": failure_type, "message": msg})
            files.append({"path": uri, "status": "unread", "error": msg,
                          "row_count": None, "columns": None, "rows": None,
                          "last_modified": None, "age_hours": None})
            continue
        except (BotoCoreError, NoCredentialsError, NoRegionError) as exc:
            failure_type = _classify_botocore_error(exc)
            msg = f"s3:GetObject s3://{bucket}/{key} failed ({type(exc).__name__}): {exc}"
            logger.error(msg)
            api_failures.append({"operation": f"s3:GetObject s3://{bucket}/{key}",
                                  "type": failure_type, "message": msg})
            files.append({"path": uri, "status": "unread", "error": msg,
                          "row_count": None, "columns": None, "rows": None,
                          "last_modified": None, "age_hours": None})
            continue
        except UnicodeDecodeError as exc:
            msg = f"s3://{bucket}/{key} could not be decoded as UTF-8: {exc}"
            logger.error(msg)
            api_failures.append({"operation": f"decode s3://{bucket}/{key}",
                                  "type": "partial_failure", "message": msg})
            files.append({"path": uri, "status": "unread", "error": msg,
                          "row_count": None, "columns": None, "rows": None,
                          "last_modified": None, "age_hours": None})
            continue

        try:
            rows, columns = _parse_csv(body)
        except Exception as exc:
            msg = f"s3://{bucket}/{key} could not be parsed as CSV: {exc}"
            logger.error(msg)
            api_failures.append({"operation": f"parse s3://{bucket}/{key}",
                                  "type": "partial_failure", "message": msg})
            files.append({"path": uri, "status": "unread", "error": msg,
                          "row_count": None, "columns": None, "rows": None,
                          "last_modified": None, "age_hours": None})
            continue

        # Validate expected columns are present before counting health fields.
        missing = EXPECTED_COLUMNS - set(columns)
        if missing or not rows:
            reason = (f"missing columns: {', '.join(sorted(missing))}" if missing
                      else "file has no data rows")
            msg = f"s3://{bucket}/{key}: {reason}"
            logger.error(msg)
            api_failures.append({"operation": f"validate s3://{bucket}/{key}",
                                  "type": "partial_failure", "message": msg})
            files.append({"path": uri, "status": "unread", "error": msg,
                          "row_count": len(rows), "columns": columns, "rows": rows,
                          "last_modified": last_modified.isoformat(), "age_hours": None})
            continue

        health = _health_summary(rows)
        age_hours = round((now - last_modified).total_seconds() / 3600, 1)
        max_age_hours = max(max_age_hours, age_hours)

        total_rows += len(rows)
        total_unhealthy += health["unhealthy_sync_health"]
        total_unsynchronized += health["unsynchronized_rows"]
        total_suspended += health["suspended_rows"]

        files.append({
            "path": uri,
            "status": "ok",
            "last_modified": last_modified.isoformat(),
            "age_hours": age_hours,
            "row_count": len(rows),
            "columns": columns,
            "rows": rows,
            **health,
        })
        logger.info("Downloaded %s (%d rows, age %.1fh)", uri, len(rows), age_hours)

    partial = len(api_failures) > 0
    files_ok = sum(1 for f in files if f["status"] == "ok")

    output: dict[str, Any] = {
        "metadata": {
            "partial_failure": partial,
            "api_failures": api_failures,
        },
        "summary": {
            "configured_paths": len(uris),
            "total_files": files_ok if not partial else None,
            "total_rows": total_rows if not partial else None,
            "unhealthy_sync_health": total_unhealthy if not partial else None,
            "unsynchronized_rows": total_unsynchronized if not partial else None,
            "suspended_rows": total_suspended if not partial else None,
            "oldest_file_age_hours": max_age_hours if not partial else None,
        },
        "files": files,
    }

    output_dir.mkdir(parents=True, exist_ok=True)
    out_path = output_dir / f"{NAME}.json"
    out_path.write_text(json.dumps(output, indent=2))
    logger.info("Evidence saved to %s (%d/%d file(s), %d row(s))",
                out_path, files_ok, len(uris), total_rows)

    return api_failures


def main(_s3=None) -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()
    try:
        failures = collect(Path(os.environ.get("EVIDENCE_DIR", "./evidence")), _s3=_s3)
    except OSError as e:
        report_failure(f"could not write evidence file: {e}", "internal_error")
        return 1
    if failures:
        report_failure("; ".join(f["message"] for f in failures), failures[0]["type"])
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
