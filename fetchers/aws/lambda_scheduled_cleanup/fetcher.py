#!/usr/bin/env python3
"""AWS scheduled cleanup Lambda.

Shows that a scheduled Lambda job that cleans up inactive users exists and is
wired to an EventBridge rule: the rule's schedule and state, its targets, and
the function's configuration.

Output: $EVIDENCE_DIR/aws_lambda_scheduled_cleanup_<target>.json
Required env: LAMBDA_CLEANUP_RULE_NAME (the EventBridge rule),
LAMBDA_CLEANUP_FUNCTION_NAME (the Lambda function)
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

TARGET_FIELDS = ("Id", "Arn", "Input", "InputPath")
FUNCTION_FIELDS = ("FunctionName", "FunctionArn", "Runtime", "Handler", "LastModified", "State", "StateReason",
                   "Timeout", "MemorySize", "Description")


def settings() -> Tuple[str, str]:
    """The rule and the function to read. Both are required."""
    rule, function = os.environ.get("LAMBDA_CLEANUP_RULE_NAME"), os.environ.get("LAMBDA_CLEANUP_FUNCTION_NAME")
    if not rule or not function:
        # Worded and coded as this fetcher always has, although no AWS call failed.
        raise aws.Stop("1 AWS API failure(s); first: LAMBDA_CLEANUP_RULE_NAME and LAMBDA_CLEANUP_FUNCTION_NAME "
                       "must be set", code="partial_failure")
    return rule, function


def check() -> None:
    settings()


def collect(run: aws.Run) -> None:
    rule_name, function_name = settings()
    rule = run.call("events", "describe_rule", Name=rule_name,
                    label=f"aws events describe-rule --name {rule_name} failed")
    targets = run.call("events", "list_targets_by_rule", Rule=rule_name,
                       label=f"aws events list-targets-by-rule --rule {rule_name} failed") or {}
    function = run.call("lambda", "get_function_configuration", FunctionName=function_name,
                        label=f"aws lambda get-function-configuration --function-name {function_name} failed")
    run.evidence = {
        "metadata": {**run.metadata, "rule_name": rule_name, "function_name": function_name},
        "results": {
            "eventbridge_rule": rule or {},
            "rule_targets": [{key: target.get(key) for key in TARGET_FIELDS} for target in targets.get("Targets") or []],
            # {} when the call failed; the null fields of a function that has none of them are kept.
            "lambda_function": {} if function is None else {key: function.get(key) for key in FUNCTION_FIELDS},
        },
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_lambda_scheduled_cleanup", collect, results={}, check=check))
