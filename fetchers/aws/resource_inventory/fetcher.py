#!/usr/bin/env python3
"""AWS resource inventory (KSI-PIY-GIV).

The Resource Explorer indexes and views of the account as an asset inventory,
with the default view. Without an index, the number of resources that Resource
Explorer counts. An account that does not use Resource Explorer reads
"status": "not_enabled".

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


def collect(run: aws.Run) -> None:
    results = run.results
    listed = run.call("resource-explorer-2", "list_indexes", label=False)
    if listed is None:
        if run.service_unavailable:
            results["status"] = "not_enabled"
            # This outcome has always succeeded, also when the caller identity was not read.
            run.failures.clear()
            return
        run.fail("aws resource-explorer-2 list-indexes failed")
    results["indexes"] = [pick(index, "Arn", "Region", "Type") for index in (listed or {}).get("Indexes") or []]

    views = run.call("resource-explorer-2", "list_views") or {}
    for arn in views.get("Views") or []:
        answer = run.call("resource-explorer-2", "get_view", ViewArn=arn,
                          label=f"aws resource-explorer-2 get-view ({arn}) failed")
        if answer is not None:
            results["views"].append(pick(answer.get("View"), "ViewArn", "Filters", "IncludedProperties"))

    # No default view, or an error here, reads as null: it is not a failure.
    default = run.call("resource-explorer-2", "get_default_view", label=False) or {}
    results["default_view_arn"] = default.get("ViewArn") or None

    if not results["indexes"]:
        # A size signal when there is no index. The search needs one, so an error is
        # expected here and is not a failure. The first page has the whole count.
        found = run.call("resource-explorer-2", "search", label=False, paginate=False,
                         QueryString="*", MaxResults=1) or {}
        results["resource_count"] = (found.get("Count") or {}).get("TotalResources")


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_resource_inventory", collect, results={
        "indexes": [], "views": [], "default_view_arn": None, "resource_count": None}, regional=False))
