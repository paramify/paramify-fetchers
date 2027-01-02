#!/usr/bin/env python3
"""AWS Global Accelerator high availability.

Each accelerator with its listeners and their endpoint groups (multi-region
posture). An account that does not use Global Accelerator has one ServiceStatus
record instead.

Output: $EVIDENCE_DIR/aws_global_accelerator_ha_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

# Global Accelerator is a global service: its API lives in us-west-2 whatever the target's region.
REGION = "us-west-2"
NOT_SUBSCRIBED = {
    "Type": "ServiceStatus", "Service": "GlobalAccelerator", "Status": "NotSubscribed",
    "Detail": "ListAccelerators reported the service as unavailable to this account (not subscribed or not enabled).",
}


def with_groups(run: aws.Run, listener: Dict[str, Any]) -> Dict[str, Any]:
    arn = listener["ListenerArn"]
    answer = run.call("globalaccelerator", "list_endpoint_groups", region=REGION, ListenerArn=arn,
                      label=f"aws globalaccelerator list-endpoint-groups ({arn}) failed")
    return {**listener, "EndpointGroups": None if answer is None else answer.get("EndpointGroups")}


def collect(run: aws.Run) -> None:
    listed = run.call("globalaccelerator", "list_accelerators", region=REGION, label=False)
    if listed is None:
        if run.service_unavailable:
            run.results.append(NOT_SUBSCRIBED)
        else:
            run.fail("aws globalaccelerator list-accelerators failed")
            run.results = None
        return
    for accelerator in listed.get("Accelerators") or []:
        arn = accelerator["AcceleratorArn"]
        answer = run.call("globalaccelerator", "list_listeners", region=REGION, AcceleratorArn=arn,
                          label=f"aws globalaccelerator list-listeners ({arn}) failed")
        run.results.append({"Type": "Accelerator", "AcceleratorInfo": accelerator,
                            "Listeners": None if answer is None else [
                                with_groups(run, listener) for listener in answer.get("Listeners") or []]})


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_global_accelerator_ha", collect, results=[], regional=False))
