#!/usr/bin/env python3
"""AWS S3 encryption at rest.

For each S3 bucket in the account: the default server-side encryption
(algorithm, KMS key, bucket key), with a coverage percentage. What could not be read is null.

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
    """`answer` is what get-bucket-encryption said, {} when the bucket has no encryption
    configured and None when it was not read."""
    if answer is None:
        return {"name": name, "type": "s3", "encrypted": None, "encryption_type": None, "kms_key_id": None,
                "bucket_key_enabled": None}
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
    listed = run.call("s3", "list_buckets", label="aws s3api list-buckets failed")
    buckets = [bucket_record(b["Name"], run.call(
        "s3", "get_bucket_encryption", Bucket=b["Name"], absent="ServerSideEncryptionConfigurationNotFoundError",
        label=f"aws s3api get-bucket-encryption ({b['Name']}) failed")) for b in (listed or {}).get("Buckets") or []]
    flags = [b["encrypted"] for b in buckets]
    encrypted = None if None in flags else sum(flags)
    run.results = {
        "storage_inventory": {"object": buckets},
        "summary": {
            "total_storage": len(buckets),
            "encrypted_storage": encrypted,
            "encryption_percentage": None if encrypted is None else encrypted * 100 // len(buckets) if buckets else 0,
        },
    }
    if listed is None:
        run.results = {"storage_inventory": {"object": None}, "summary": dict.fromkeys(run.results["summary"])}


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_s3_encryption_status", collect, results={}, regional=False, default_region="us-east-1"))
