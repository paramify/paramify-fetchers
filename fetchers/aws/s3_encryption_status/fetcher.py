#!/usr/bin/env python3
"""AWS S3 encryption at rest.

For each S3 bucket in the account: the default server-side encryption
(algorithm, KMS key, bucket key), with a coverage percentage.

Output: $EVIDENCE_DIR/aws_s3_encryption_status_<target>.json
Optional env (else the ambient identity; the region defaults to us-east-1): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def bucket_record(name: str, answer: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """`answer` is what get-bucket-encryption said, None when it failed."""
    if not answer:
        return {"name": name, "type": "s3", "encrypted": False, "encryption_type": "None", "kms_key_id": "None",
                "bucket_key_enabled": False}
    rules = (answer.get("ServerSideEncryptionConfiguration") or {}).get("Rules") or [{}]
    default = rules[0].get("ApplyServerSideEncryptionByDefault") or {}
    return {
        "name": name,
        "type": "s3",
        "encrypted": True,
        "encryption_type": default.get("SSEAlgorithm", "None"),
        "kms_key_id": default.get("KMSMasterKeyID", "None"),
        "bucket_key_enabled": rules[0].get("BucketKeyEnabled") or False,
    }


def collect(run: aws.Run) -> None:
    listed = run.call("s3", "list_buckets", label="aws s3api list-buckets failed") or {}
    # A bucket with no encryption configured answers with an error. That is the data
    # point, not a failure: the bucket is recorded as unencrypted.
    buckets = [bucket_record(b["Name"], run.call("s3", "get_bucket_encryption", Bucket=b["Name"], label=False))
               for b in listed.get("Buckets") or []]
    encrypted = sum(b["encrypted"] for b in buckets)
    run.results = {
        "storage_inventory": {"object": buckets},
        "summary": {
            "total_storage": len(buckets),
            "encrypted_storage": encrypted,
            "encryption_percentage": encrypted * 100 // len(buckets) if buckets else 0,
        },
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_s3_encryption_status", collect, results={}, regional=False, default_region="us-east-1"))
