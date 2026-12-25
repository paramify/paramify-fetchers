#!/usr/bin/env python3
"""AWS DynamoDB encryption at rest.

For each DynamoDB table in the account and region: the server-side encryption type,
KMS key and status, with the percentage of tables encrypted with a KMS key.

Output: $EVIDENCE_DIR/aws_dynamodb_encryption_status_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def table_record(name: str, table: Dict[str, Any]) -> Dict[str, Any]:
    # AWS leaves SSEDescription out for a table on the default, AWS-owned key. KMS (an
    # AWS-managed or customer-managed key) is the hardened state for KSI-SVC-SIN.
    sse = table.get("SSEDescription") or {}
    return {
        "name": name,
        "sse_type": sse.get("SSEType", "AWS_OWNED"),
        "kms_arn": sse.get("KMSMasterKeyArn", "None"),
        "sse_status": sse.get("Status", "DEFAULT"),
    }


def collect(run: aws.Run) -> None:
    listed = run.call("dynamodb", "list_tables", label="aws dynamodb list-tables (list) failed") or {}
    names = listed.get("TableNames") or []
    if names == ["None"]:  # A lone table of this name has always read as an empty list.
        names = []
    rows = []
    for name in names:
        details = run.call("dynamodb", "describe_table", TableName=name,
                           label=f"aws dynamodb describe-table ({name}) failed")
        if details is not None:
            rows.append(table_record(name, details.get("Table") or {}))
    # A table that could not be described still counts in the total.
    total = len(names)
    kms_encrypted = sum(row["sse_type"] == "KMS" for row in rows)
    run.results = {
        "tables": rows,
        "summary": {
            "total_tables": total,
            "kms_encrypted_tables": kms_encrypted,
            "kms_encryption_percentage": kms_encrypted * 100 // total if total else 0,
        },
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_dynamodb_encryption_status", collect, results={"tables": [], "summary": {}}))
