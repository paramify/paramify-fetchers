#!/usr/bin/env python3
"""AWS EFS high availability.

Each EFS file system in the account and region with its mount targets. How the
mount targets are spread over the availability zones is the evidence.

Output: $EVIDENCE_DIR/aws_efs_high_availability_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def collect(run: aws.Run) -> None:
    listed = aws.listed(run.call("efs", "describe_file_systems"), "FileSystems")
    if listed is None:
        run.results = None
    for fs in listed or []:
        # One call per file system: the API takes a single id.
        answer = run.call("efs", "describe_mount_targets", FileSystemId=fs["FileSystemId"],
                          label=f"aws efs describe-mount-targets ({fs['FileSystemId']}) failed")
        run.results.append({"Type": "EFS_FileSystem", "EFSInfo": fs,
                            "MountTargets": None if answer is None else answer.get("MountTargets")})


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_efs_high_availability", collect, results=[]))
