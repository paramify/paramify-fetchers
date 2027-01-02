#!/usr/bin/env python3
"""AWS load balancer high availability.

Each ELBv2 load balancer (ALB, NLB, GWLB) in the account and region with its
availability zones, target groups and attributes.

Output: $EVIDENCE_DIR/aws_load_balancer_high_availability_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def zones_text(zones: List[Dict[str, Any]]) -> str:
    """The availability zones as one line of JSON objects, "" when there are none: text,
    not a list, with the spaces of indented JSON, as this evidence has always been."""
    return "".join(json.dumps(zone, indent=2, ensure_ascii=False).replace("\n", " ") + " " for zone in zones)


def collect(run: aws.Run) -> None:
    listed = aws.listed(run.call("elbv2", "describe_load_balancers"), "LoadBalancers")
    if listed is None:
        run.results = None
    for balancer in listed or []:
        # Both calls take a single load balancer.
        arn = balancer["LoadBalancerArn"]
        groups = run.call("elbv2", "describe_target_groups", LoadBalancerArn=arn,
                          label=f"aws elbv2 describe-target-groups ({arn}) failed")
        attributes = run.call("elbv2", "describe_load_balancer_attributes", LoadBalancerArn=arn,
                              label=f"aws elbv2 describe-load-balancer-attributes ({arn}) failed")
        run.results.append({
            "Type": "LoadBalancer",
            "LoadBalancerInfo": balancer,
            "AvailabilityZones": zones_text(balancer.get("AvailabilityZones") or []),
            "TargetGroups": None if groups is None else groups.get("TargetGroups"),
            "Attributes": None if attributes is None else attributes.get("Attributes"),
        })


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_load_balancer_high_availability", collect, results=[]))
