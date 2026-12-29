"""A fake S3 client for the aws_s3_* fetchers: list_objects_v2 through a paginator, and get_object."""

from __future__ import annotations

import importlib.util
import io
from datetime import datetime, timedelta, timezone
from pathlib import Path

from botocore.exceptions import ClientError

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime.now(timezone.utc)
TARGET_ENVS = (
    "S3_EXPORT_PATTERN",
    "S3_EXPORT_FORMAT",
    "S3_EXPORT_MAX_MB",
    "S3_EXPORT_TITLE",
    "S3_EXPORT_MAX_AGE_HOURS",
    "S3_EXPORT_ALLOW_EMPTY",
    "S3_EXPORT_ID_FIELD",
    "S3_EXPORT_ASSET_TYPE",
    "S3_EXPORT_ASSET_TYPE_FIELD",
    "S3_EXPORT_RECORDS_PATH",
)


def load_fetcher(short_name: str):
    """Import fetchers/aws/<short_name>/fetcher.py as a module."""
    spec = importlib.util.spec_from_file_location(
        f"{short_name}_fetcher", ROOT / f"fetchers/aws/{short_name}/fetcher.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FakeS3:
    """Holds key -> (body, age). Lists in pages of `page_size` and records each get_object.

    `short` maps a key to the bytes a download delivers before the connection drops:
    ContentLength still gives the whole size, as S3 does.
    """

    def __init__(self, objects=None, error=None, page_size=2, short=None):
        self.objects = {
            k: (body.encode() if isinstance(body, str) else body, NOW - age)
            for k, (body, age) in (objects or {}).items()
        }
        self.error = error
        self.page_size = page_size
        self.short = short or {}
        self.gets = []

    def get_paginator(self, name):
        assert name == "list_objects_v2"
        return self

    def paginate(self, Bucket, Prefix):
        if self.error:
            raise self.error
        keys = sorted(k for k in self.objects if k.startswith(Prefix))
        for i in range(0, max(len(keys), 1), self.page_size):
            chunk = keys[i : i + self.page_size]
            contents = [
                {
                    "Key": k,
                    "Size": len(self.objects[k][0]),
                    "LastModified": self.objects[k][1],
                    "ETag": '"abc"',
                }
                for k in chunk
            ]
            yield {"Contents": contents} if chunk else {}

    def get_object(self, Bucket, Key):
        self.gets.append(Key)
        body, modified = self.objects[Key]
        delivered = body[: self.short[Key]] if Key in self.short else body
        return {
            "Body": io.BytesIO(delivered),
            "ContentLength": len(body),
            "LastModified": modified,
            "ETag": '"abc"',
        }


def one_file(key: str, body, hours: float = 1) -> FakeS3:
    return FakeS3({key: (body, timedelta(hours=hours))})


def client_error(code: str, status: int) -> ClientError:
    return ClientError(
        {
            "Error": {"Code": code, "Message": code},
            "ResponseMetadata": {"HTTPStatusCode": status},
        },
        "ListObjectsV2",
    )


def set_target(monkeypatch, prefix: str = "tool/scans/", **fields) -> None:
    """Clear every target env var, then set name scans, bucket exports, the prefix and `fields`."""
    for name in TARGET_ENVS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("S3_EXPORT_NAME", "scans")
    monkeypatch.setenv("S3_EXPORT_BUCKET", "exports")
    monkeypatch.setenv("S3_EXPORT_PREFIX", prefix)
    for key, value in fields.items():
        monkeypatch.setenv(f"S3_EXPORT_{key.upper()}", str(value))
