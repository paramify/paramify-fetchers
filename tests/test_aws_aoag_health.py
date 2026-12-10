"""aws_aoag_health: S3 download, CSV validation, health counting, error paths.

No real AWS credentials used. All S3 calls are answered by a fake client.
Covers: two healthy files, 403, 404, connection error, one-of-two failing,
unhealthy row, header-only file (no data rows), and missing expected column.
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
from datetime import datetime, timezone
from pathlib import Path

import pytest

# boto3 is in the optional "aws" extra, which the CI test job does not install.
pytest.importorskip("boto3")

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "aoag_health_fetcher", ROOT / "fetchers/aws/aoag_health/fetcher.py"
)
fetcher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fetcher)

botocore_exceptions = pytest.importorskip("botocore.exceptions")
ClientError = botocore_exceptions.ClientError
BotoCoreError = botocore_exceptions.BotoCoreError
EndpointConnectionError = botocore_exceptions.EndpointConnectionError

URI_A = "s3://my-bucket/AOAG-Health/nodeA_AOAG_State.csv"
URI_B = "s3://my-bucket/AOAG-Health/nodeB_AOAG_State.csv"

COLUMNS = "AG_Name,Replica,DatabaseName,SyncState,SyncHealth,IsSuspended"
LAST_MOD_A = datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)
LAST_MOD_B = datetime(2026, 12, 9, 8, 0, 0, tzinfo=timezone.utc)


def _csv(*rows) -> str:
    lines = [COLUMNS] + list(rows)
    return "\n".join(lines) + "\n"


def _healthy_row(ag="AG1", replica="server1\\replica", db="DB1"):
    return f"{ag},{replica},{db},SYNCHRONIZED,HEALTHY,0"


def _unhealthy_row(ag="AG1", replica="server1\\replica", db="DB1"):
    return f"{ag},{replica},{db},NOT_SYNCHRONIZING,UNHEALTHY,1"


def _client_error(code: str, http_status: int = 400):
    return ClientError(
        {"Error": {"Code": code, "Message": f"test {code}"},
         "ResponseMetadata": {"HTTPStatusCode": http_status}},
        "GetObject",
    )


class FakeS3:
    """Answers get_object() calls by URI (bucket+key) with configurable responses."""

    def __init__(self, responses: dict):
        # keys are "bucket/key" strings; values are either (body, last_modified) or an Exception
        self._responses = responses

    def get_object(self, Bucket: str, Key: str):
        item = self._responses[f"{Bucket}/{Key}"]
        if isinstance(item, Exception):
            raise item
        body, last_modified = item
        return {
            "Body": io.BytesIO(body.encode() if isinstance(body, str) else body),
            "LastModified": last_modified,
            "ContentLength": len(body),
            "ResponseMetadata": {"HTTPStatusCode": 200},
        }


def _key(uri: str) -> str:
    """'s3://bucket/path/to/key' → 'bucket/path/to/key'"""
    return uri.removeprefix("s3://")


def run(tmp_path: Path, uris: list[str], s3_map: dict, **env) -> tuple[dict, dict | None]:
    paths = ",".join(uris)
    status_file = tmp_path / "status.json"
    env_full = {
        "AOAG_S3_PATHS": paths,
        "FETCHER_STATUS_FILE": str(status_file),
        "EVIDENCE_DIR": str(tmp_path),
        **env,
    }
    old_env = {k: os.environ.get(k) for k in env_full}
    for k, v in env_full.items():
        os.environ[k] = v
    try:
        fetcher.main(_s3=FakeS3(s3_map))
    finally:
        for k, v in old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    out_path = tmp_path / "aws_aoag_health.json"
    evidence = json.loads(out_path.read_text()) if out_path.exists() else None
    status = json.loads(status_file.read_text()) if status_file.exists() else None
    return evidence, status


def test_two_healthy_files_produce_summary_counts(tmp_path):
    s3_map = {
        _key(URI_A): (_csv(_healthy_row(), _healthy_row(db="DB2")), LAST_MOD_A),
        _key(URI_B): (_csv(_healthy_row(replica="server2\\replica")), LAST_MOD_B),
    }
    evidence, status = run(tmp_path, [URI_A, URI_B], s3_map)

    assert evidence is not None
    assert evidence["metadata"]["partial_failure"] is False
    assert evidence["metadata"]["api_failures"] == []

    summary = evidence["summary"]
    assert summary["configured_paths"] == 2
    assert summary["total_files"] == 2
    assert summary["total_rows"] == 3
    assert summary["unhealthy_sync_health"] == 0
    assert summary["unsynchronized_rows"] == 0
    assert summary["suspended_rows"] == 0
    assert summary["oldest_file_age_hours"] is not None
    assert summary["oldest_file_age_hours"] >= 0

    assert status is None, "no failure means no status file written"


def test_forbidden_file_is_not_authorized(tmp_path):
    s3_map = {
        _key(URI_A): _client_error("AccessDenied", 403),
    }
    evidence, status = run(tmp_path, [URI_A], s3_map)

    assert evidence["metadata"]["partial_failure"] is True
    failure = evidence["metadata"]["api_failures"][0]
    assert failure["type"] == "not_authorized"
    assert "AccessDenied" in failure["message"]

    assert evidence["files"][0]["status"] == "unread"
    assert evidence["summary"]["total_files"] is None

    assert status is not None
    assert status["code"] == "not_authorized"


def test_missing_key_is_bad_config(tmp_path):
    s3_map = {
        _key(URI_A): _client_error("NoSuchKey", 404),
    }
    evidence, status = run(tmp_path, [URI_A], s3_map)

    assert evidence["metadata"]["partial_failure"] is True
    assert evidence["metadata"]["api_failures"][0]["type"] == "bad_config"
    assert status["code"] == "bad_config"


def test_connection_error_is_target_unreachable(tmp_path):
    network_err = EndpointConnectionError(endpoint_url="https://s3.amazonaws.com")
    s3_map = {_key(URI_A): network_err}
    evidence, status = run(tmp_path, [URI_A], s3_map)

    assert evidence["metadata"]["partial_failure"] is True
    assert evidence["metadata"]["api_failures"][0]["type"] == "target_unreachable"
    assert status["code"] == "target_unreachable"


def test_one_file_fails_other_still_collected(tmp_path):
    s3_map = {
        _key(URI_A): _client_error("AccessDenied", 403),
        _key(URI_B): (_csv(_healthy_row()), LAST_MOD_B),
    }
    evidence, status = run(tmp_path, [URI_A, URI_B], s3_map)

    assert evidence["metadata"]["partial_failure"] is True
    assert len(evidence["files"]) == 2
    assert evidence["files"][0]["status"] == "unread"
    assert evidence["files"][1]["status"] == "ok"
    assert evidence["files"][1]["row_count"] == 1

    assert evidence["summary"]["total_files"] is None, "partial failure nulls summary counts"
    assert status["code"] == "not_authorized"


def test_unhealthy_row_increments_counts(tmp_path):
    s3_map = {
        _key(URI_A): (_csv(_healthy_row(), _unhealthy_row()), LAST_MOD_A),
    }
    evidence, _ = run(tmp_path, [URI_A], s3_map)

    file_entry = evidence["files"][0]
    assert file_entry["unhealthy_sync_health"] == 1
    assert file_entry["unsynchronized_rows"] == 1
    assert file_entry["suspended_rows"] == 1

    summary = evidence["summary"]
    assert summary["unhealthy_sync_health"] == 1
    assert summary["unsynchronized_rows"] == 1
    assert summary["suspended_rows"] == 1


def test_header_only_file_is_unread_not_healthy(tmp_path):
    """A CSV with headers but no data rows must not read as healthy (zero violations)."""
    s3_map = {
        _key(URI_A): (COLUMNS + "\n", LAST_MOD_A),
    }
    evidence, status = run(tmp_path, [URI_A], s3_map)

    assert evidence["metadata"]["partial_failure"] is True
    assert evidence["files"][0]["status"] == "unread"
    assert "no data rows" in evidence["files"][0]["error"]
    assert status is not None


def test_missing_column_is_unread_not_healthy(tmp_path):
    """A file missing one of the 6 expected columns must not silently read as healthy."""
    truncated = "AG_Name,Replica,DatabaseName,SyncState,SyncHealth\n"  # IsSuspended missing
    truncated += "AG1,server1,DB1,SYNCHRONIZED,HEALTHY\n"
    s3_map = {
        _key(URI_A): (truncated, LAST_MOD_A),
    }
    evidence, status = run(tmp_path, [URI_A], s3_map)

    assert evidence["metadata"]["partial_failure"] is True
    file_entry = evidence["files"][0]
    assert file_entry["status"] == "unread"
    assert "IsSuspended" in file_entry["error"]
    assert status is not None


def test_oldest_file_age_hours_reflects_less_recent_file(tmp_path):
    # URI_B was modified 2 hours before URI_A.
    s3_map = {
        _key(URI_A): (_csv(_healthy_row()), LAST_MOD_A),
        _key(URI_B): (_csv(_healthy_row(replica="server2\\replica")), LAST_MOD_B),
    }
    evidence, _ = run(tmp_path, [URI_A, URI_B], s3_map)

    age_a = evidence["files"][0]["age_hours"]
    age_b = evidence["files"][1]["age_hours"]
    assert age_b > age_a, "nodeB is older"
    assert evidence["summary"]["oldest_file_age_hours"] == age_b


def test_no_paths_configured_is_bad_config(tmp_path):
    status_file = tmp_path / "status.json"
    old = os.environ.pop("AOAG_S3_PATHS", None)
    old_sf = os.environ.get("FETCHER_STATUS_FILE")
    os.environ["FETCHER_STATUS_FILE"] = str(status_file)
    try:
        rc = fetcher.main(_s3=FakeS3({}))
    finally:
        if old is None:
            os.environ.pop("AOAG_S3_PATHS", None)
        else:
            os.environ["AOAG_S3_PATHS"] = old
        if old_sf is None:
            os.environ.pop("FETCHER_STATUS_FILE", None)
        else:
            os.environ["FETCHER_STATUS_FILE"] = old_sf

    assert rc == 1
    assert status_file.exists()
    assert json.loads(status_file.read_text())["code"] == "bad_config"
