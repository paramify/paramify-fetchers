#!/usr/bin/env python3
"""AWS Athena workgroup query-result encryption.

For each Athena workgroup in the account and region: the encryption of its query
results (SSE_S3, SSE_KMS or CSE_KMS) and whether its configuration is enforced.

Output: $EVIDENCE_DIR/aws_athena_encryption_status_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

ENCRYPTED = ("SSE_S3", "SSE_KMS", "CSE_KMS")


def workgroup_record(group: Dict[str, Any]) -> Dict[str, Any]:
    config = group.get("Configuration") or {}
    encryption = (config.get("ResultConfiguration") or {}).get("EncryptionConfiguration") or {}
    option = encryption.get("EncryptionOption", "")
    return {
        "name": group.get("Name"),
        "state": group.get("State", "UNKNOWN"),
        "enforce_workgroup_configuration": config.get("EnforceWorkGroupConfiguration", False),
        "encryption_option": option,
        "encrypted": option in ENCRYPTED,
    }


def collect(run: aws.Run) -> None:
    # boto3 has no paginator for this list: only its first page is read.
    listed = run.call("athena", "list_work_groups", label="aws athena list-work-groups (list) failed") or {}
    names = [group["Name"] for group in listed.get("WorkGroups") or [] if "Name" in group]
    if names == ["None"]:  # A lone workgroup of this name has always read as an empty list.
        names = []
    for name in names:
        # The list carries no configuration, so this is one call per workgroup.
        details = run.call("athena", "get_work_group", WorkGroup=name,
                           label=f"aws athena get-work-group ({name}) failed")
        if details:
            run.results.append(workgroup_record(details.get("WorkGroup") or {}))


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_athena_encryption_status", collect, results=[]))
