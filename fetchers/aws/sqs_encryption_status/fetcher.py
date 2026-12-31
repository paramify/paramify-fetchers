#!/usr/bin/env python3
"""AWS SQS queue encryption at rest.

For each SQS queue in the account and region: its server-side encryption (KMS
key or SQS-managed), with a coverage percentage.

Output: $EVIDENCE_DIR/aws_sqs_encryption_status_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def collect(run: aws.Run) -> None:
    urls = aws.listed(run.call("sqs", "list_queues", label="aws sqs list-queues (list) failed"), "QueueUrls")
    rows = []
    for url in urls or []:
        name = url.split("/")[-1]
        answer = run.call("sqs", "get_queue_attributes", QueueUrl=url, label=False,
                          AttributeNames=["KmsMasterKeyId", "SqsManagedSseEnabled"])
        if answer is None:
            run.fail(f"aws sqs get-queue-attributes ({name}) failed")
            rows.append({"name": name, "url": url, "encrypted": None, "kms_master_key_id": None, "sqs_managed_sse_enabled": None})
            continue
        attributes = answer.get("Attributes") or {}
        kms_key = attributes.get("KmsMasterKeyId", "None")
        # SQS answers "true" and "false" as text, and the evidence keeps the text.
        managed = attributes.get("SqsManagedSseEnabled", "false")
        rows.append({
            "name": name,
            "url": url,
            "encrypted": kms_key != "None" or managed == "true",
            "kms_master_key_id": kms_key,
            "sqs_managed_sse_enabled": managed,
        })
    # null when a queue was not read.
    known = urls is not None and all(row["encrypted"] is not None for row in rows)
    encrypted = sum(row["encrypted"] for row in rows) if known else None
    run.results["queues"] = None if urls is None else rows
    run.results["summary"] = {
        # Every listed queue, also one whose attributes could not be read.
        "total_queues": None if urls is None else len(urls),
        "encrypted_queues": encrypted,
        "encryption_percentage": None if encrypted is None else encrypted * 100 // len(urls) if urls else 0,
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_sqs_encryption_status", collect, results={"queues": [], "summary": {}}))
