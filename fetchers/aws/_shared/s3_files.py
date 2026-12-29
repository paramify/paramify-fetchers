"""The newest file under an S3 prefix: what every aws_s3_* fetcher shares.

Each target names a bucket and a prefix. The fetcher lists the prefix (keys and
dates only), takes the newest object whose file name matches the pattern, and
reads that one object. Every failure is an Abort that carries a contract status
code, so a fetcher has one except clause.
"""

from __future__ import annotations

import csv
import fnmatch
import hashlib
import io
import json
import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Optional

import boto3
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    NoCredentialsError,
    NoRegionError,
    ProfileNotFound,
)

# A prefix this large is a misconfigured target (the bucket root, say), not one export.
MAX_LISTED = 100_000
FORMATS = ("json", "jsonl", "csv")
EXTENSIONS = {".json": "json", ".jsonl": "jsonl", ".ndjson": "jsonl", ".csv": "csv"}
# Read the object in pieces: botocore checks the length only when a read comes back empty.
CHUNK_BYTES = 1024 * 1024
# Python's csv refuses a cell over 131,072 characters, and a scanner's plugin output can be longer.
CSV_FIELD_LIMIT = 2**31 - 1


class Abort(Exception):
    """The target can't be collected; `code` is a contract status code."""

    def __init__(self, message: str, code: str):
        super().__init__(message)
        self.code = code


@dataclass
class Target:
    name: str
    bucket: str
    prefix: str
    pattern: str
    max_bytes: int
    max_age_hours: Optional[float]


@dataclass
class S3File:
    key: str
    raw: bytes
    last_modified: datetime
    etag: Optional[str]
    matching_objects: int

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.raw).hexdigest()

    def age_hours(self, now: Optional[datetime] = None) -> float:
        now = now or datetime.now(timezone.utc)
        return round((now - self.last_modified).total_seconds() / 3600, 1)

    def source(self, target: Target) -> dict:
        return {
            "bucket": target.bucket,
            "prefix": target.prefix,
            "pattern": target.pattern or None,
            "key": self.key,
            "last_modified": self.last_modified.isoformat(),
            "size_bytes": len(self.raw),
            "sha256": self.sha256,
            "etag": self.etag,
        }


def env(name: str) -> str:
    return os.environ.get(name, "").strip()


def file_part(name: str) -> str:
    """The target's name as part of a file name: only letters, digits, - and _."""
    return re.sub(r"[^A-Za-z0-9_-]", "_", name) or "unnamed"


def target_from_env(
    default_max_mb: int, default_max_age_hours: Optional[float] = None
) -> Target:
    """The target fields every aws_s3_* fetcher declares, from the env vars the runner sets."""
    values = {
        key: env(f"S3_EXPORT_{key.upper()}") for key in ("name", "bucket", "prefix")
    }
    for key, value in values.items():
        if not value:
            raise Abort(f"S3_EXPORT_{key.upper()} is not set", "bad_config")
    if values["bucket"].startswith("s3://") or "/" in values["bucket"]:
        raise Abort(
            "bucket must be the bucket name alone; put the folder in prefix",
            "bad_config",
        )
    max_mb = env("S3_EXPORT_MAX_MB") or str(default_max_mb)
    if not max_mb.isdigit() or int(max_mb) < 1:
        raise Abort(
            f"max_mb must be a whole number of megabytes, not {max_mb!r}", "bad_config"
        )
    max_age = env("S3_EXPORT_MAX_AGE_HOURS")
    try:
        max_age_hours = float(max_age) if max_age else default_max_age_hours
    except ValueError:
        max_age_hours = -1.0
    if max_age_hours is not None and max_age_hours <= 0:
        raise Abort(
            f"max_age_hours must be a number of hours above 0, not {max_age!r}",
            "bad_config",
        )
    return Target(
        name=values["name"],
        bucket=values["bucket"],
        prefix=values["prefix"],
        pattern=env("S3_EXPORT_PATTERN"),
        max_bytes=int(max_mb) * 1024 * 1024,
        max_age_hours=max_age_hours,
    )


def make_client() -> Any:
    profile = env("AWS_PROFILE")
    try:
        session = boto3.Session(profile_name=profile) if profile else boto3.Session()
        return session.client("s3")
    except ProfileNotFound:
        raise Abort(
            f"the AWS profile {profile!r} is not in the AWS config; check the target's profile",
            "bad_config",
        ) from None
    except BotoCoreError as e:
        raise Abort(
            f"could not make the S3 client ({type(e).__name__})",
            error_code_for(e) or "internal_error",
        ) from None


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
    ) or status in (
        301,
        404,
    ):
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
    if isinstance(e, Abort):
        return e.code
    if isinstance(e, ClientError):
        return client_error_code(e)
    if isinstance(e, NoCredentialsError):
        return "auth_failed"
    if isinstance(e, NoRegionError):
        return "bad_config"
    if isinstance(e, BotoCoreError):
        return "target_unreachable"
    return None


def newest_object(s3: Any, target: Target) -> tuple[Optional[dict], int]:
    """The newest object under the prefix whose file name matches the pattern, and how many matched."""
    newest, matched, listed = None, 0, 0
    for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=target.bucket, Prefix=target.prefix
    ):
        for obj in page.get("Contents", []):
            listed += 1
            if listed > MAX_LISTED:
                raise Abort(
                    f"more than {MAX_LISTED} objects under s3://{target.bucket}/{target.prefix}; "
                    "point prefix at the folder of one export",
                    "bad_config",
                )
            key = obj["Key"]
            if key.endswith("/") or (
                target.pattern
                and not fnmatch.fnmatch(key.rsplit("/", 1)[-1], target.pattern)
            ):
                continue
            matched += 1
            if newest is None or (obj["LastModified"], key) > (
                newest["LastModified"],
                newest["Key"],
            ):
                newest = obj
    return newest, matched


def read_newest(s3: Any, target: Target) -> S3File:
    """Read the newest matching file. Raises Abort for every failure, AWS errors included."""
    location = f"s3://{target.bucket}/{target.prefix}"
    operation = f"s3:ListObjectsV2 {location}"
    try:
        obj, matched = newest_object(s3, target)
        if obj is None:
            which = f" matching {target.pattern}" if target.pattern else ""
            raise Abort(
                f"no file{which} under {location}; the export has not arrived, or prefix or pattern is wrong",
                "bad_config",
            )
        key = obj["Key"]
        if target.max_age_hours is not None:
            age = (
                datetime.now(timezone.utc) - obj["LastModified"]
            ).total_seconds() / 3600
            if age > target.max_age_hours:
                raise Abort(
                    f"the newest file, s3://{target.bucket}/{key}, is {age:.1f} hours old, over max_age_hours "
                    f"({target.max_age_hours:g}); the export has stopped arriving",
                    "bad_config",
                )
        limit_mb = target.max_bytes // (1024 * 1024)
        if obj["Size"] > target.max_bytes:
            raise Abort(
                f"s3://{target.bucket}/{key} is {obj['Size']} bytes, over max_mb ({limit_mb} MB)",
                "bad_config",
            )
        operation = f"s3:GetObject s3://{target.bucket}/{key}"
        response = s3.get_object(Bucket=target.bucket, Key=key)
        raw = read_body(response["Body"], target, key)
        expected = response.get("ContentLength", obj["Size"])
        if len(raw) != expected:
            raise Abort(
                f"the download of s3://{target.bucket}/{key} stopped after {len(raw)} of "
                f"{expected} bytes; run again",
                "target_unreachable",
            )
        if not raw:
            raise Abort(
                f"s3://{target.bucket}/{key} is empty (0 bytes); the export was not written",
                "bad_config",
            )
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "error")
        raise Abort(f"{operation} failed ({code})", client_error_code(e)) from None
    except (BotoCoreError, NoCredentialsError, NoRegionError) as e:
        raise Abort(
            f"{operation} failed ({type(e).__name__})",
            error_code_for(e) or "internal_error",
        ) from None
    etag = (response.get("ETag") or obj.get("ETag") or "").strip('"') or None
    return S3File(
        key=key,
        raw=raw,
        last_modified=response.get("LastModified") or obj["LastModified"],
        etag=etag,
        matching_objects=matched,
    )


def read_body(body: Any, target: Target, key: str) -> bytes:
    """Every byte of the object. Reads until a read comes back empty, so botocore checks the length."""
    chunks, total = [], 0
    while True:
        chunk = body.read(CHUNK_BYTES)
        if not chunk:
            return b"".join(chunks)
        total += len(chunk)
        if total > target.max_bytes:
            raise Abort(
                f"s3://{target.bucket}/{key} grew past max_mb while it was read",
                "bad_config",
            )
        chunks.append(chunk)


def text_of(file: S3File) -> str:
    try:
        return file.raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise Abort(
            f"{file.key} is not UTF-8 text; this fetcher reads text exports only",
            "bad_config",
        ) from None


def format_of(key: str, fmt: str) -> Optional[str]:
    """The format to read the file as: the target's format, else the extension's (None if unknown)."""
    return fmt or EXTENSIONS.get(os.path.splitext(key)[1].lower())


def csv_rows(file: S3File) -> tuple[list, list]:
    """The CSV's header and its rows, blank lines left out.

    Strict, so a file cut inside a quoted cell fails instead of keeping half a value.
    Raises Abort when the file has no header or does not read as CSV.
    """
    csv.field_size_limit(CSV_FIELD_LIMIT)
    try:
        reader = csv.reader(io.StringIO(text_of(file), newline=""), strict=True)
        header = next(reader, None)
        rows = [row for row in reader if row]
    except csv.Error as e:
        raise Abort(
            f"{file.key} could not be read as CSV: {e}; the file may be cut off",
            "bad_config",
        ) from None
    if not header or not any(cell.strip() for cell in header):
        raise Abort(f"{file.key} has no header row", "bad_config")
    return header, rows


def csv_records(file: S3File) -> tuple[list, list]:
    """The CSV as one dict per row, keyed by the header. A row shorter than the header fails: the file is cut off."""
    header, rows = csv_rows(file)
    records = []
    for number, row in enumerate(rows, start=1):
        if len(row) < len(header):
            raise Abort(
                f"{file.key}: data row {number} has {len(row)} of the header's {len(header)} columns; "
                "the file may be cut off",
                "bad_config",
            )
        record: dict = dict(zip(header, row))
        if len(row) > len(header):
            record[None] = row[len(header) :]
        records.append(record)
    return records, header


def parse_records(file: S3File, fmt: str) -> tuple[Any, Optional[list]]:
    """The file read as json, jsonl or csv: (content, csv columns or None). Raises Abort when it does not read."""
    if fmt == "csv":
        return csv_records(file)
    text = text_of(file)
    try:
        if fmt == "json":
            return json.loads(text), None
        return [json.loads(line) for line in text.splitlines() if line.strip()], None
    except ValueError as e:
        raise Abort(
            f"{file.key} could not be read as {fmt}: {e}; set format to match the file",
            "bad_config",
        ) from None
