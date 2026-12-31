#!/usr/bin/env python3
"""AWS Route 53 high availability.

Each Route 53 health check with what the checkers observe now (DNS failover
evidence).

Output: $EVIDENCE_DIR/aws_route53_high_availability_<target>.json
Optional env (else the ambient identity; the region defaults to us-east-1): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def collect(run: aws.Run) -> None:
    listed = aws.listed(run.call("route53", "list_health_checks"), "HealthChecks")
    if listed is None:
        run.results = None
    for check in listed or []:
        # One call per health check: the API has no batch form.
        answer = run.call("route53", "get_health_check_status", HealthCheckId=check["Id"],
                          label=f"aws route53 get-health-check-status ({check['Id']}) failed")
        run.results.append({"Type": "Route53_HealthCheck", "HealthCheckInfo": check,
                            "Status": None if answer is None else answer.get("HealthCheckObservations")})


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_route53_high_availability", collect, results=[], regional=False,
                             default_region="us-east-1"))
