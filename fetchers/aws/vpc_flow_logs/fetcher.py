#!/usr/bin/env python3
"""AWS VPC flow logs.

Each VPC in the account and region: whether flow logging is on, and the
destination, traffic type and status of each of its flow logs. Maps to
KSI-MLA-LET.

Output: $EVIDENCE_DIR/aws_vpc_flow_logs_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def collect(run: aws.Run) -> None:
    # Two calls for the region, whatever the number of VPCs.
    vpcs = aws.listed(run.call("ec2", "describe_vpcs", label="aws ec2 describe-vpcs (list) failed"), "Vpcs")
    if not vpcs:
        run.results = vpcs
        return
    answer = aws.listed(run.call("ec2", "describe_flow_logs"), "FlowLogs")
    by_resource: Dict[Any, List[Dict[str, Any]]] = {}
    for log in answer or []:
        by_resource.setdefault(log.get("ResourceId"), []).append({
            "Destination": log.get("LogDestinationType"),
            "LogDestination": log.get("LogDestination"),
            "TrafficType": log.get("TrafficType"),
            "Status": log.get("FlowLogStatus"),
        })
    for vpc in vpcs:
        logs = None if answer is None else by_resource.get(vpc["VpcId"], [])
        name = next((tag.get("Value") for tag in vpc.get("Tags") or [] if tag.get("Key") == "Name"), None)
        run.results.append({
            "Id": vpc["VpcId"],
            "Name": name or "",
            "Default": vpc.get("IsDefault"),
            "CidrBlock": vpc.get("CidrBlock"),
            "FlowLogsEnabled": None if logs is None else bool(logs),
            "FlowLogs": logs,
        })


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_vpc_flow_logs", collect, results=[]))
