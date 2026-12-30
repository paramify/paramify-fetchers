#!/usr/bin/env python3
"""AWS Auto Scaling high availability.

Every Auto Scaling group in the account and region, each with its EC2
instances and their availability zones.

Output: $EVIDENCE_DIR/aws_auto_scaling_high_availability_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def collect(run: aws.Run) -> None:
    listed = run.call("autoscaling", "describe_auto_scaling_groups") or {}
    groups = listed.get("AutoScalingGroups") or []
    if not groups:
        return
    # Every instance in the region in one paginated call, not one call per group.
    answer = run.call("autoscaling", "describe_auto_scaling_instances") or {}
    by_group: Dict[str, List[Dict[str, Any]]] = {}
    for instance in answer.get("AutoScalingInstances") or []:
        by_group.setdefault(instance["AutoScalingGroupName"], []).append(instance)
    run.results += [{"Type": "AutoScalingGroup", "ASGInfo": group,
                     "Instances": by_group.get(group["AutoScalingGroupName"], [])} for group in groups]


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_auto_scaling_high_availability", collect, results=[]))
