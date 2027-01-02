#!/usr/bin/env python3
"""AWS network resilience and high availability.

The VPC subnets and NAT gateways of the account and region: how they are spread
over the availability zones.

Output: $EVIDENCE_DIR/aws_network_resilience_high_availability_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def collect(run: aws.Run) -> None:
    subnets = aws.listed(run.call("ec2", "describe_subnets"), "Subnets")
    gateways = aws.listed(run.call("ec2", "describe_nat_gateways"), "NatGateways")
    run.results = aws.joined(
        None if subnets is None else [{"Type": "VPC_Subnet", "SubnetInfo": subnet} for subnet in subnets],
        None if gateways is None else [{"Type": "NAT_Gateway", "NATInfo": gateway} for gateway in gateways])


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_network_resilience_high_availability", collect, results=[]))
