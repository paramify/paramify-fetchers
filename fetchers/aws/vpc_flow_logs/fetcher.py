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
    listed = run.call("ec2", "describe_vpcs", label="aws ec2 describe-vpcs (list) failed") or {}
    vpcs = listed.get("Vpcs") or []
    if not vpcs:
        return
    answer = run.call("ec2", "describe_flow_logs")
    if answer is None:
        return  # Without it no VPC's logging is known, so no VPC is listed.
    by_resource: Dict[Any, List[Dict[str, Any]]] = {}
    for log in answer.get("FlowLogs") or []:
        by_resource.setdefault(log.get("ResourceId"), []).append({
            "Destination": log.get("LogDestinationType"),
            "LogDestination": log.get("LogDestination"),
            "TrafficType": log.get("TrafficType"),
            "Status": log.get("FlowLogStatus"),
        })
    for vpc in vpcs:
        logs = by_resource.get(vpc["VpcId"], [])
        name = next((tag.get("Value") for tag in vpc.get("Tags") or [] if tag.get("Key") == "Name"), None)
        run.results.append({
            "Id": vpc["VpcId"],
            "Name": name or "",
            "Default": vpc.get("IsDefault"),
            "CidrBlock": vpc.get("CidrBlock"),
            "FlowLogsEnabled": bool(logs),
            "FlowLogs": logs,
        })


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_vpc_flow_logs", collect, results=[]))
