#!/usr/bin/env python3
"""AWS EFS encryption at rest.

For each EFS file system in the account and region: the Encrypted flag and the
KMS key, with a coverage percentage.

Output: $EVIDENCE_DIR/aws_efs_encryption_status_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def collect(run: aws.Run) -> None:
    # One describe returns every file system's encryption fields.
    listed = aws.listed(run.call("efs", "describe_file_systems", label="aws efs describe-file-systems (list) failed"), "FileSystems")
    rows = [{
        "file_system_id": fs.get("FileSystemId"),
        "encrypted": fs.get("Encrypted"),
        "kms_key_id": fs.get("KmsKeyId") or "None",
    } for fs in listed or []]
    encrypted = sum(row["encrypted"] is True for row in rows)
    summary = {
        "total_file_systems": len(rows),
        "encrypted_file_systems": encrypted,
        "encryption_percentage": encrypted * 100 // len(rows) if rows else 0,
    }
    run.results["file_systems"] = None if listed is None else rows
    run.results["summary"] = dict.fromkeys(summary) if listed is None else summary


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_efs_encryption_status", collect, results={"file_systems": [], "summary": {}}))
