#!/usr/bin/env python3
"""AWS CloudWatch high availability.

The Auto Scaling policies and the CloudWatch metric alarms of the account and
region. Composite alarms are not included.

Output: $EVIDENCE_DIR/aws_cloudwatch_high_availability_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def collect(run: aws.Run) -> None:
    policies = run.call("autoscaling", "describe_policies") or {}
    run.results += [{"Type": "ScalingPolicy", "PolicyInfo": policy} for policy in policies.get("ScalingPolicies") or []]
    alarms = run.call("cloudwatch", "describe_alarms") or {}
    run.results += [{"Type": "CloudWatch_Alarm", "AlarmInfo": alarm} for alarm in alarms.get("MetricAlarms") or []]


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_cloudwatch_high_availability", collect, results=[]))
