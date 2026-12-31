#!/usr/bin/env python3
"""AWS CloudFormation drift.

Each CloudFormation stack in the region with its drift status, last drift-check
time and termination protection setting.

Output: $EVIDENCE_DIR/aws_cloudformation_drift_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def collect(run: aws.Run) -> None:
    listed = run.call("cloudformation", "describe_stacks",
                      label="aws cloudformation describe-stacks (list) failed")
    if listed is None:
        run.results = None
        return
    for stack in listed.get("Stacks") or []:
        name = stack["StackName"]
        drift = stack.get("DriftInformation") or {}
        # AWS fills EnableTerminationProtection only when one stack is asked for by
        # name, so there is a second describe for each stack.
        detail = run.call("cloudformation", "describe_stacks", StackName=name,
                          label=f"aws cloudformation describe-stacks ({name} detail) failed") or {}
        described = detail.get("Stacks") or [{}]
        run.results.append({
            "StackName": name,
            "StackId": stack.get("StackId"),
            "StackStatus": stack.get("StackStatus"),
            "StackDriftStatus": drift.get("StackDriftStatus"),
            "LastDriftCheckTimestamp": drift.get("LastCheckTimestamp"),
            "EnableTerminationProtection": described[0].get("EnableTerminationProtection"),
        })


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_cloudformation_drift", collect, results=[]))
