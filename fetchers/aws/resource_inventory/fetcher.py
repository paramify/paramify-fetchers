#!/usr/bin/env python3
"""AWS resource inventory (KSI-PIY-GIV).

The Resource Explorer indexes and views of the account as an asset inventory,
with the default view and the number of resources that Resource Explorer counts.
An account that does not use Resource Explorer reads "status": "not_enabled".

Output: $EVIDENCE_DIR/aws_resource_inventory_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def pick(item: Optional[Dict[str, Any]], *keys: str) -> Optional[Dict[str, Any]]:
    return None if item is None else {key: item.get(key) for key in keys}


def read_optional(run: aws.Run, operation: str, **params: Any) -> Dict[str, Any]:
    """{} when this region has no index, which is an answer. Any other error is a failure."""
    answer = run.call("resource-explorer-2", operation, label=False, **params)
    if answer is None and "ResourceNotFoundException" not in run.error:
        run.fail(f"aws resource-explorer-2 {operation.replace('_', '-')} failed")
    return answer or {}


def collect(run: aws.Run) -> None:
    results = run.results
    listed = run.call("resource-explorer-2", "list_indexes", label=False)
    if listed is None:
        if run.service_unavailable:
            results["status"] = "not_enabled"
            return
        run.fail("aws resource-explorer-2 list-indexes failed")
    results["indexes"] = None if listed is None else [pick(index, "Arn", "Region", "Type") for index in listed.get("Indexes") or []]

    views = aws.listed(run.call("resource-explorer-2", "list_views"), "Views")
    if views is None:
        results["views"] = None
    for arn in views or []:
        answer = run.call("resource-explorer-2", "get_view", ViewArn=arn,
                          label=f"aws resource-explorer-2 get-view ({arn}) failed")
        view = {"ViewArn": arn} if answer is None else answer.get("View")
        results["views"].append(pick(view, "ViewArn", "Filters", "IncludedProperties"))

    results["default_view_arn"] = read_optional(run, "get_default_view").get("ViewArn") or None

    # A search uses the default view. With an index and no default view, AWS refuses it with a 401.
    if results["default_view_arn"] or run.error or not results["indexes"]:
        # The first page has the whole count, up to 1,000 resources.
        count = read_optional(run, "search", paginate=False, QueryString="*", MaxResults=1).get("Count") or {}
        results["resource_count"], results["resource_count_complete"] = count.get("TotalResources"), count.get("Complete")


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_resource_inventory", collect, results={
        "indexes": [], "views": [], "default_view_arn": None, "resource_count": None, "resource_count_complete": None},
        regional=False))
