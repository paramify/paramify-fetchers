#!/usr/bin/env python3
"""AWS Systems Manager patch compliance.

The managed instances and the patch compliance of each resource, with counts.
Maps to KSI-SVC-EIS.

Output: $EVIDENCE_DIR/aws_ssm_patch_compliance_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

INSTANCE_FIELDS = ("InstanceId", "PingStatus", "PlatformName", "PlatformVersion", "ResourceType")
COMPLIANCE_FIELDS = ("ResourceId", "ResourceType", "Status", "OverallSeverity")


def collect(run: aws.Run) -> None:
    listed = aws.listed(run.call("ssm", "describe_instance_information"), "InstanceInformationList")
    instances = None if listed is None else [{field: row.get(field) for field in INSTANCE_FIELDS} for row in listed]
    answer = run.call("ssm", "list_resource_compliance_summaries",
                      Filters=[{"Key": "ComplianceType", "Values": ["Patch"]}])
    compliance = None if answer is None else [
        {field: row.get(field) for field in COMPLIANCE_FIELDS} for row in answer.get("ResourceComplianceSummaryItems") or []]
    statuses = None if compliance is None else [row["Status"] for row in compliance]
    run.results = {
        "managed_instances": instances,
        "patch_compliance": compliance,
        "summary": {
            "managed_instance_count": None if instances is None else len(instances),
            "compliant_count": None if statuses is None else statuses.count("COMPLIANT"),
            "non_compliant_count": None if statuses is None else statuses.count("NON_COMPLIANT"),
        },
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_ssm_patch_compliance", collect,
                             results={"managed_instances": [], "patch_compliance": [], "summary": {}}))
