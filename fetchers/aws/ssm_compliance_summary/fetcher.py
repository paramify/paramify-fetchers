#!/usr/bin/env python3
"""AWS Systems Manager compliance over all compliance types.

The counts of each compliance type, the status of each resource and every item
that is not compliant.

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


def rows(answer: Optional[Dict[str, Any]], key: str, fields: Tuple[str, ...]) -> List[Dict[str, Any]]:
    return [{field: row.get(field) for field in fields} for row in (answer or {}).get(key) or []]


def collect(run: aws.Run) -> None:
    summaries = rows(run.call("ssm", "list_compliance_summaries"), "ComplianceSummaryItems", SUMMARY_FIELDS)
    resources = rows(run.call("ssm", "list_resource_compliance_summaries"),
                     "ResourceComplianceSummaryItems", RESOURCE_FIELDS)
    items = rows(run.call("ssm", "list_compliance_items",
                          Filters=[{"Key": "Status", "Values": ["NON_COMPLIANT"], "Type": "EQUAL"}]),
                 "ComplianceItems", ITEM_FIELDS)

    # A resource has one row for each compliance type. It is not compliant when
    # any of its rows is not.
    total = {row["ResourceId"] for row in resources}
    non_compliant = {row["ResourceId"] for row in resources if row["Status"] == "NON_COMPLIANT"}
    run.results = {
        "compliance_summaries": summaries,
        "resource_compliance_summaries": resources,
        "non_compliant_items": items,
        "summary": {
            "total_resources": len(total),
            "compliant_resources": len(total) - len(non_compliant),
            "non_compliant_resources": len(non_compliant),
        },
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_ssm_compliance_summary", collect, results={
        "compliance_summaries": [], "resource_compliance_summaries": [], "non_compliant_items": [], "summary": {}}))
