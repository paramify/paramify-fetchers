#!/usr/bin/env python3
"""AWS Firehose delivery stream encryption.

For each Firehose delivery stream in the account and region: the server-side
encryption status and the KMS key ARN.

Output: $EVIDENCE_DIR/aws_firehose_encryption_status_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def stream_names(run: aws.Run) -> Optional[List[str]]:
    """Every delivery stream's name, or None when Firehose is not in use or a page failed."""
    names: List[str] = []
    start: Dict[str, str] = {}
    while True:
        # boto3 has no paginator for this call. 10000 is the API's maximum; its default is 10.
        page = run.call("firehose", "list_delivery_streams", Limit=10000, label=False, **start)
        if page is None:
            # Only the first answer can say that the service is not in use.
            if not start and run.service_unavailable:
                run.results.append({"status": "NOT_ENABLED",
                                    "detail": "Firehose is not in use for this account/region (not subscribed/enabled)"})
            else:
                run.fail("aws firehose list-delivery-streams (list) failed")
                run.results = None
            return None
        found = page.get("DeliveryStreamNames", [])
        names += found
        if not page.get("HasMoreDeliveryStreams") or not found:
            return names
        start = {"ExclusiveStartDeliveryStreamName": found[-1]}


def collect(run: aws.Run) -> None:
    for name in stream_names(run) or []:
        # The list returns names only.
        answer = run.call("firehose", "describe_delivery_stream", DeliveryStreamName=name, label=False)
        if not answer:
            run.fail(f"aws firehose describe-delivery-stream ({name}) failed")  # An empty answer says nothing about it either.
            run.results.append({"name": name, **dict.fromkeys(("arn", "delivery_stream_type", "encryption_status", "kms_key_arn"))})
            continue
        stream = answer.get("DeliveryStreamDescription", {})
        encryption = stream.get("DeliveryStreamEncryptionConfiguration", {})
        run.results.append({
            "name": stream.get("DeliveryStreamName"),
            "arn": stream.get("DeliveryStreamARN"),
            "delivery_stream_type": stream.get("DeliveryStreamType"),
            "encryption_status": encryption.get("Status", "DISABLED"),
            "kms_key_arn": encryption.get("KeyARN", "None"),
        })


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_firehose_encryption_status", collect, results=[]))
