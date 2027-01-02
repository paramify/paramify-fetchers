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
from typing import Any, Dict, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def table_record(name: str, details: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not details:  # An empty answer says nothing about the table either.
        return {"name": name, "sse_type": None, "kms_arn": None, "sse_status": None}
    # AWS leaves SSEDescription out for a table on the default, AWS-owned key. KMS (an
    # AWS-managed or customer-managed key) is the hardened state for KSI-SVC-SIN.
    sse = (details.get("Table") or {}).get("SSEDescription") or {}
    return {
        "name": name,
        "sse_type": sse.get("SSEType", "AWS_OWNED"),
        "kms_arn": sse.get("KMSMasterKeyArn", "None"),
        "sse_status": sse.get("Status", "DEFAULT"),
    }


def collect(run: aws.Run) -> None:
    names = aws.listed(run.call("dynamodb", "list_tables", label="aws dynamodb list-tables (list) failed"), "TableNames")
    rows = []
    for name in names or []:
        details = run.call("dynamodb", "describe_table", TableName=name, label=False)
        if not details:
            run.fail(f"aws dynamodb describe-table ({name}) failed")
        rows.append(table_record(name, details))
    # One table that was not read makes the number of encrypted ones unknown, not lower.
    types = None if names is None else [row["sse_type"] for row in rows]
    kms_encrypted = None if types is None or None in types else types.count("KMS")
    run.results = {
        "tables": None if names is None else rows,
        "summary": {
            "total_tables": None if names is None else len(rows),
            "kms_encrypted_tables": kms_encrypted,
            "kms_encryption_percentage": None if kms_encrypted is None else kms_encrypted * 100 // len(rows) if rows else 0,
        },
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_dynamodb_encryption_status", collect, results={"tables": [], "summary": {}}))
