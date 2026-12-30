#!/usr/bin/env python3
"""AWS Systems Manager compliance over all compliance types.

The counts of each compliance type, the status of each resource and every item
that is not compliant. A list that could not be read is null, and so are its counts.

Output: $EVIDENCE_DIR/aws_ssm_compliance_summary_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

SUMMARY_FIELDS = ("ComplianceType", "CompliantSummary", "NonCompliantSummary")
RESOURCE_FIELDS = ("ResourceId", "ResourceType", "ComplianceType", "Status", "OverallSeverity")
ITEM_FIELDS = ("ResourceId", "ResourceType", "ComplianceType", "Id", "Title", "Status", "Severity", "Details")


Rows = Optional[List[Dict[str, Any]]]


def rows(answer: Optional[Dict[str, Any]], key: str, fields: Tuple[str, ...]) -> Rows:
    return None if answer is None else [{field: row.get(field) for field in fields} for row in answer.get(key) or []]


def non_compliant_items(run: aws.Run, resources: Rows) -> Rows:
    """AWS lists items for one named resource at a time. None when one was not read: a
    list of the others would read as complete."""
    if resources is None:
        return None
    failing = {row["ResourceId"]: row["ResourceType"] or "ManagedInstance"
               for row in resources if row["Status"] == "NON_COMPLIANT" and row["ResourceId"]}
    items: List[Dict[str, Any]] = []
    complete = True
    for ident, kind in failing.items():
        found = rows(run.call("ssm", "list_compliance_items", ResourceIds=[ident], ResourceTypes=[kind],
                              Filters=[{"Key": "Status", "Values": ["NON_COMPLIANT"], "Type": "EQUAL"}],
                              label=f"aws ssm list-compliance-items ({ident}) failed"), "ComplianceItems", ITEM_FIELDS)
        complete = complete and found is not None
        items += found or []
    return items if complete else None


def count_resources(resources: Rows) -> Dict[str, Optional[int]]:
    """A resource has one row for each compliance type. It is not compliant when any of
    its rows is not."""
    if resources is None:
        return {"total_resources": None, "compliant_resources": None, "non_compliant_resources": None}
    total = {row["ResourceId"] for row in resources}
    failing = {row["ResourceId"] for row in resources if row["Status"] == "NON_COMPLIANT"}
    return {"total_resources": len(total), "compliant_resources": len(total) - len(failing),
            "non_compliant_resources": len(failing)}


def collect(run: aws.Run) -> None:
    summaries = rows(run.call("ssm", "list_compliance_summaries"), "ComplianceSummaryItems", SUMMARY_FIELDS)
    resources = rows(run.call("ssm", "list_resource_compliance_summaries"),
                     "ResourceComplianceSummaryItems", RESOURCE_FIELDS)
    run.results = {
        "compliance_summaries": summaries,
        "resource_compliance_summaries": resources,
        "non_compliant_items": non_compliant_items(run, resources),
        "summary": count_resources(resources),
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_ssm_compliance_summary", collect, results={
        "compliance_summaries": [], "resource_compliance_summaries": [], "non_compliant_items": [], "summary": {}}))
