#!/usr/bin/env python3
"""AWS Glue encryption.

The Glue security configurations in the account and region (S3, CloudWatch and
job-bookmark encryption modes and KMS keys), and the data catalog's
encryption-at-rest and connection-password settings.

Output: $EVIDENCE_DIR/aws_glue_encryption_status_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def security_configuration(config: Dict[str, Any]) -> Dict[str, Any]:
    encryption = config.get("EncryptionConfiguration", {})
    s3 = (encryption.get("S3Encryption") or [{}])[0]
    logs = encryption.get("CloudWatchEncryption", {})
    bookmarks = encryption.get("JobBookmarksEncryption", {})
    return {
        "name": config.get("Name"),
        "s3_encryption": s3.get("S3EncryptionMode"),
        "s3_key_arn": s3.get("KmsKeyArn"),
        "cloudwatch_encryption": logs.get("CloudWatchEncryptionMode"),
        "cloudwatch_key_arn": logs.get("KmsKeyArn"),
        "job_bookmark_encryption": bookmarks.get("JobBookmarksEncryptionMode"),
        "job_bookmark_key_arn": bookmarks.get("KmsKeyArn"),
    }


def collect(run: aws.Run) -> None:
    listed = aws.listed(run.call("glue", "get_security_configurations"), "SecurityConfigurations")
    run.results["security_configurations"] = None if listed is None else [security_configuration(config) for config in listed]

    # Stays null when the settings could not be read.
    answer = run.call("glue", "get_data_catalog_encryption_settings")
    if answer:
        settings = answer.get("DataCatalogEncryptionSettings", {})
        at_rest = settings.get("EncryptionAtRest", {})
        password = settings.get("ConnectionPasswordEncryption", {})
        run.results["data_catalog_encryption"] = {
            "catalog_encryption_mode": at_rest.get("CatalogEncryptionMode"),
            "sse_kms_key_id": at_rest.get("SseAwsKmsKeyId"),
            "return_connection_password_encrypted": password.get("ReturnConnectionPasswordEncrypted"),
            "connection_password_kms_key_id": password.get("AwsKmsKeyId"),
        }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_glue_encryption_status", collect, results={"security_configurations": [], "data_catalog_encryption": None}))
