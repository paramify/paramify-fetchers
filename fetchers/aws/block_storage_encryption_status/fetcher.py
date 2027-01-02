#!/usr/bin/env python3
"""AWS block storage encryption at rest.

The region's EBS encryption defaults, then the encryption of each EBS volume and
each EFS file system, with a coverage percentage over both.

Output: $EVIDENCE_DIR/aws_block_storage_encryption_status_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def volume_record(volume: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "name": volume.get("VolumeId"),
        "type": "ebs",
        "encrypted": volume.get("Encrypted"),
        "kms_key_id": volume.get("KmsKeyId", "None"),
        "state": volume.get("State", "null"),
        "size_gb": volume.get("Size"),
    }


def file_system_record(fs: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "name": fs.get("FileSystemId"),
        "type": "efs",
        "encrypted": fs.get("Encrypted"),
        "kms_key_id": fs.get("KmsKeyId", "None"),
    }


def items(run: aws.Run, answer: Optional[Dict[str, Any]], key: str, label: str) -> Optional[List[Dict[str, Any]]]:
    """The list in `answer`, None when it was not read. A successful answer without one is a failed list too."""
    if answer is not None and key not in answer:
        run.fail(label)
    return (answer or {}).get(key)


def collect(run: aws.Run) -> None:
    by_default = run.call("ec2", "get_ebs_encryption_by_default") or {}
    default_key = run.call("ec2", "get_ebs_default_kms_key_id")

    # One describe per service: each list already has every encryption field.
    label = "aws ec2 describe-volumes (list) failed"
    volumes = items(run, run.call("ec2", "describe_volumes", label=label), "Volumes", label)
    label = "aws efs describe-file-systems (list) failed"
    file_systems = items(run, run.call("efs", "describe_file_systems", label=label), "FileSystems", label)

    ebs = None if volumes is None else [volume_record(volume) for volume in volumes]
    efs = None if file_systems is None else [file_system_record(fs) for fs in file_systems]
    storage = [*(ebs or []), *(efs or [])]
    total, encrypted = len(storage), sum(row["encrypted"] is True for row in storage)
    summary = {
        "total_storage": total,
        "encrypted_storage": encrypted,
        "encryption_percentage": encrypted * 100 // total if total else 0,
    }
    run.results = {
        "ebs_default_settings": {
            "encryption_enabled_by_default": by_default.get("EbsEncryptionByDefault") is True,
            "default_kms_key_id": "unknown" if default_key is None else default_key.get("KmsKeyId", "None"),
        },
        "storage_inventory": {"ebs": ebs, "efs": efs},
        "summary": dict.fromkeys(summary) if ebs is None or efs is None else summary,
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_block_storage_encryption_status", collect, results={}))
