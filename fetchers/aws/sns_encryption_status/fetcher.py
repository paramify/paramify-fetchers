#!/usr/bin/env python3
"""AWS SNS encryption at rest.

For each SNS topic in the account and region: the KMS key of its server-side
encryption, with a coverage percentage.

Output: $EVIDENCE_DIR/aws_sns_encryption_status_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def collect(run: aws.Run) -> None:
    listed = run.call("sns", "list_topics", label="aws sns list-topics (list) failed") or {}
    arns = [topic["TopicArn"] for topic in listed.get("Topics") or []]
    rows = []
    for arn in arns:
        answer = run.call("sns", "get_topic_attributes", TopicArn=arn, label=f"aws sns get-topic-attributes ({arn}) failed")
        if answer is None:
            continue
        kms_key = (answer.get("Attributes") or {}).get("KmsMasterKeyId", "None")
        rows.append({
            "name": arn.split(":")[-1],
            "arn": arn,
            "encrypted": kms_key != "None",
            "kms_master_key_id": kms_key,
        })
    encrypted = sum(row["encrypted"] for row in rows)
    run.results["topics"] = rows
    run.results["summary"] = {
        # Every listed topic, also one whose attributes could not be read.
        "total_topics": len(arns),
        "encrypted_topics": encrypted,
        "encryption_percentage": encrypted * 100 // len(arns) if arns else 0,
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_sns_encryption_status", collect, results={"topics": [], "summary": {}}))
