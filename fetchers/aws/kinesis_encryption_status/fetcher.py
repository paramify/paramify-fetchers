#!/usr/bin/env python3
"""AWS Kinesis data stream encryption at rest.

For each Kinesis data stream in the account and region: the server-side
encryption type (NONE or KMS) and the KMS key id. Maps to KSI-SVC-SIN.

Output: $EVIDENCE_DIR/aws_kinesis_encryption_status_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def collect(run: aws.Run) -> None:
    listed = run.call("kinesis", "list_streams", label=False)
    if listed is None:
        if run.service_unavailable:
            run.results.append({"status": "not_enabled", "note": "Kinesis service not in use for this account"})
        else:
            run.fail("aws kinesis list-streams (list) failed")
            run.results = None
        return
    for name in listed.get("StreamNames", []):
        # The list has no encryption type.
        answer = run.call("kinesis", "describe_stream_summary", StreamName=name, label=False)
        if not answer:
            run.fail(f"aws kinesis describe-stream-summary ({name}) failed")  # An empty answer says nothing about it either.
            run.results.append({"name": name, **dict.fromkeys(("arn", "status", "encryption_type", "kms_key_id", "encrypted_at_rest"))})
            continue
        stream = answer.get("StreamDescriptionSummary", {})
        encryption = stream.get("EncryptionType", "NONE")
        run.results.append({
            "name": name,
            "arn": stream.get("StreamARN", "None"),
            "status": stream.get("StreamStatus", "None"),
            "encryption_type": encryption,
            "kms_key_id": stream.get("KeyId", "None"),
            "encrypted_at_rest": encryption == "KMS",
        })


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_kinesis_encryption_status", collect, results=[]))
