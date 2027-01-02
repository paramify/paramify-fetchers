#!/usr/bin/env python3
"""AWS Security Hub status.

Whether Security Hub is on in the region, its enabled standards and its enabled
product integrations. Security Hub not in use is valid evidence that it is not
enabled, not a failure.

Output: $EVIDENCE_DIR/aws_securityhub_status_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def collect(run: aws.Run) -> None:
    hub = run.call("securityhub", "describe_hub", label=False)
    if hub is None:
        if run.service_unavailable:
            run.results["status"] = "NOT_AVAILABLE"
        else:
            run.fail(f"aws securityhub describe-hub failed: {run.error}")
            run.results.update(standards=None, integrations=None)
        return
    run.results["status"] = "ACTIVE"
    run.results["hub"] = hub

    standards = aws.listed(run.call("securityhub", "get_enabled_standards"), "StandardsSubscriptions")
    run.results["standards"] = None if standards is None else [{
        "StandardsArn": standard.get("StandardsArn"),
        "SubscriptionArn": standard.get("StandardsSubscriptionArn"),
        "StandardsStatus": standard.get("StandardsStatus"),
    } for standard in standards]

    products = aws.listed(run.call("securityhub", "list_enabled_products_for_import"), "ProductSubscriptions")
    # Security Hub's integration with itself says nothing.
    run.results["integrations"] = None if products is None else [arn for arn in products if "/aws/securityhub" not in arn]


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_securityhub_status", collect,
                             results={"status": "UNKNOWN", "hub": {}, "standards": [], "integrations": []}))
