#!/usr/bin/env python3
"""AWS FSx encryption at rest.

For each FSx file system in the account and region: its type and KMS key, with
a coverage percentage.

Output: $EVIDENCE_DIR/aws_fsx_encryption_status_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def collect(run: aws.Run) -> None:
    status, unread = "enabled", False
    # One describe returns every file system's KMS key and type.
    answer = run.call("fsx", "describe_file_systems", label=False)
    if answer is None:
        if run.service_unavailable:
            status = "not-enabled"
        else:
            run.fail(f"aws fsx describe-file-systems (list) failed: {run.error}")
            unread = True
    rows = [{
        "id": fs.get("FileSystemId"),
        "type": fs.get("FileSystemType", "unknown"),
        "encrypted": fs.get("KmsKeyId", "None") != "None",
        "kms_key_id": fs.get("KmsKeyId", "None"),
    } for fs in (answer or {}).get("FileSystems", [])]
    encrypted = sum(row["encrypted"] for row in rows)
    summary = {
        "status": status,
        "total_file_systems": len(rows),
        "encrypted_file_systems": encrypted,
        "encryption_percentage": encrypted * 100 // len(rows) if rows else 0,
    }
    run.results["file_systems"] = None if unread else rows
    run.results["summary"] = dict.fromkeys(summary) if unread else summary


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_fsx_encryption_status", collect, results={"file_systems": [], "summary": {}}))
