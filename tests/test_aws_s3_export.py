"""aws_s3_export: pick the newest file under a prefix, read it, and fail clearly.

No real AWS credentials used. All S3 calls are answered by a fake client.
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

# boto3 is in the optional "aws" extra, which the CI test job does not install.
pytest.importorskip("boto3")
from botocore.exceptions import ClientError, EndpointConnectionError, NoCredentialsError  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "s3_export_fetcher", ROOT / "fetchers/aws/s3_export/fetcher.py"
)
fetcher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fetcher)

NOW = datetime.now(timezone.utc)


class FakeS3:
    """Answers list_objects_v2 (through a paginator) and get_object from a dict of key -> (body, age)."""

    def __init__(self, objects=None, error=None, page_size=2):
        self.objects = {
            k: (body.encode() if isinstance(body, str) else body, NOW - age)
            for k, (body, age) in (objects or {}).items()
        }
        self.error = error
        self.page_size = page_size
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
            yield (
                {
                    "Contents": [
                        {
                            "Key": k,
                            "Size": len(self.objects[k][0]),
                            "LastModified": self.objects[k][1],
                            "ETag": '"abc"',
                        }
                        for k in chunk
                    ]
                }
                if chunk
                else {}
            )

    def get_object(self, Bucket, Key):
        self.gets.append(Key)
        body, modified = self.objects[Key]
        return {"Body": io.BytesIO(body), "LastModified": modified, "ETag": '"abc"'}


def client_error(code, status):
    return ClientError(
        {
            "Error": {"Code": code, "Message": code},
            "ResponseMetadata": {"HTTPStatusCode": status},
        },
        "ListObjectsV2",
    )


@pytest.fixture
def target(monkeypatch):
    for env in (
        "S3_EXPORT_PATTERN",
        "S3_EXPORT_FORMAT",
        "S3_EXPORT_MAX_MB",
        "S3_EXPORT_TITLE",
    ):
        monkeypatch.delenv(env, raising=False)
    monkeypatch.setenv("S3_EXPORT_NAME", "scans")
    monkeypatch.setenv("S3_EXPORT_BUCKET", "exports")
    monkeypatch.setenv("S3_EXPORT_PREFIX", "tool/scans/")
    return monkeypatch


def test_newest_csv_is_read_as_rows(target, assert_summary_documented):
    s3 = FakeS3(
        {
            "tool/scans/2026-12-20.csv": ("id,state\n1,old\n", timedelta(days=8)),
            "tool/scans/2026-12-27.csv": (
                'id,state\n1,"open\r\nstill"\n2,closed\n',
                timedelta(hours=26),
            ),
            "tool/scans/2026-12-24.csv": ("id,state\n1,mid\n", timedelta(days=4)),
            "tool/other/2026-12-28.csv": ("id\n9\n", timedelta(hours=1)),
        }
    )
    result = fetcher.collect(s3)

    assert result["status"] == "success"
    assert s3.gets == ["tool/scans/2026-12-27.csv"]
    assert result["content"] == [
        {"id": "1", "state": "open\r\nstill"},
        {"id": "2", "state": "closed"},
    ]
    assert result["summary"] == {
        "matching_objects": 3,
        "age_hours": 26.0,
        "format": "csv",
        "record_count": 2,
        "columns": ["id", "state"],
    }
    raw = s3.objects["tool/scans/2026-12-27.csv"][0]
    assert result["source"]["sha256"] == hashlib.sha256(raw).hexdigest()
    assert result["source"]["size_bytes"] == len(raw)
    assert result["source"]["key"] == "tool/scans/2026-12-27.csv"
    assert_summary_documented("aws/s3_export", result["summary"])


def test_pattern_picks_one_kind_of_file(target):
    target.setenv("S3_EXPORT_PATTERN", "*.json")
    s3 = FakeS3(
        {
            "tool/scans/new.csv": ("a\n1\n", timedelta(hours=1)),
            "tool/scans/rules.json": (
                json.dumps([{"plugin": 1}, {"plugin": 2}]),
                timedelta(hours=5),
            ),
            "tool/scans/": ("", timedelta(minutes=1)),
        }
    )
    result = fetcher.collect(s3)
    assert result["source"]["key"] == "tool/scans/rules.json"
    assert result["summary"]["format"] == "json"
    assert result["summary"]["record_count"] == 2
    assert result["summary"]["matching_objects"] == 1


@pytest.mark.parametrize(
    "key,body,fmt,expected,count",
    [
        ("x.json", '{"scans": []}', "", {"scans": []}, None),
        ("x.ndjson", '{"a": 1}\n\n{"a": 2}\n', "", [{"a": 1}, {"a": 2}], 2),
        ("x.nessus", "<NessusClientData_v2/>", "", "<NessusClientData_v2/>", None),
        ("x.txt", '[{"a": 1}]', "json", [{"a": 1}], 1),
        ("x.csv", "﻿a,b\n1,2\n", "", [{"a": "1", "b": "2"}], 1),
    ],
)
def test_formats(target, key, body, fmt, expected, count):
    if fmt:
        target.setenv("S3_EXPORT_FORMAT", fmt)
    result = fetcher.collect(FakeS3({f"tool/scans/{key}": (body, timedelta(hours=1))}))
    assert result["status"] == "success"
    assert result["content"] == expected
    assert result["summary"]["record_count"] == count


def test_empty_prefix_fails_rather_than_writing_empty_evidence(target):
    result = fetcher.collect(
        FakeS3({"tool/other/a.csv": ("a\n1\n", timedelta(hours=1))})
    )
    assert result["status"] == "error"
    assert result["error_code"] == "bad_config"
    assert "no file under s3://exports/tool/scans/" in result["message"]
    assert "content" not in result


def test_file_over_max_mb_is_not_read(target):
    target.setenv("S3_EXPORT_MAX_MB", "1")
    s3 = FakeS3({"tool/scans/big.csv": ("a\n" + "1\n" * 600_000, timedelta(hours=1))})
    result = fetcher.collect(s3)
    assert result["error_code"] == "bad_config"
    assert "over max_mb" in result["message"]
    assert s3.gets == []


def test_unreadable_file_fails_with_the_format(target):
    result = fetcher.collect(
        FakeS3({"tool/scans/a.json": ("{not json", timedelta(hours=1))})
    )
    assert result["error_code"] == "bad_config"
    assert "could not be read as json" in result["message"]


def test_binary_file_fails(target):
    result = fetcher.collect(
        FakeS3({"tool/scans/a.gz": (b"\x1f\x8b\x08\x00\xff", timedelta(hours=1))})
    )
    assert result["error_code"] == "bad_config"
    assert "not UTF-8" in result["message"]


@pytest.mark.parametrize(
    "error,code",
    [
        (client_error("AccessDenied", 403), "not_authorized"),
        (client_error("NoSuchBucket", 404), "bad_config"),
        (client_error("SlowDown", 503), "rate_limited"),
        (client_error("InternalError", 500), "target_unreachable"),
        (
            EndpointConnectionError(endpoint_url="https://s3.amazonaws.com"),
            "target_unreachable",
        ),
        (NoCredentialsError(), "auth_failed"),
    ],
)
def test_aws_errors_map_to_status_codes(target, error, code):
    result = fetcher.collect(FakeS3(error=error))
    assert result["status"] == "error"
    assert result["error_code"] == code
    assert result["metadata"]["api_failures"][0]["type"] == code


@pytest.mark.parametrize(
    "env,value,message",
    [
        ("S3_EXPORT_BUCKET", "", "S3_EXPORT_BUCKET is not set"),
        ("S3_EXPORT_BUCKET", "s3://exports/tool", "bucket name alone"),
        ("S3_EXPORT_FORMAT", "xml", "format must be one of"),
        ("S3_EXPORT_MAX_MB", "0", "max_mb must be"),
    ],
)
def test_bad_settings(target, env, value, message):
    target.setenv(env, value)
    result = fetcher.collect(FakeS3())
    assert result["error_code"] == "bad_config"
    assert message in result["message"]


def test_main_writes_per_target_file_and_exits_non_zero_on_failure(
    target, tmp_path, monkeypatch
):
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
    monkeypatch.setattr(fetcher, "make_client", lambda: FakeS3())
    assert fetcher.main() == 1
    evidence = json.loads((tmp_path / "aws_s3_export_scans.json").read_text())
    assert evidence["error_code"] == "bad_config"

    monkeypatch.setattr(
        fetcher,
        "make_client",
        lambda: FakeS3({"tool/scans/a.json": ("[]", timedelta(hours=2))}),
    )
    assert fetcher.main() == 0
    evidence = json.loads((tmp_path / "aws_s3_export_scans.json").read_text())
    assert evidence["status"] == "success" and evidence["content"] == []
