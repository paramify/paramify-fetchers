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
    groups = aws.listed(run.call("autoscaling", "describe_auto_scaling_groups"), "AutoScalingGroups")
    if not groups:
        run.results = groups
        return
    # Every instance in the region in one paginated call, not one call per group.
    instances = aws.listed(run.call("autoscaling", "describe_auto_scaling_instances"), "AutoScalingInstances")
    by_group: Dict[str, List[Dict[str, Any]]] = {}
    for instance in instances or []:
        by_group.setdefault(instance["AutoScalingGroupName"], []).append(instance)
    run.results += [{"Type": "AutoScalingGroup", "ASGInfo": group,
                     "Instances": None if instances is None else by_group.get(group["AutoScalingGroupName"], [])} for group in groups]


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_auto_scaling_high_availability", collect, results=[]))
