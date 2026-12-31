#!/usr/bin/env python3
"""AWS IAM Access Analyzer analyzers and their active findings (KSI-IAM-ELP).

Every analyzer, whatever its type. For each ACTIVE external-access analyzer, its
active external-access findings. For each unused-access analyzer, the configured
unused-access age and, when it is ACTIVE, the active unused-access findings (roles,
access keys, passwords, permissions).
No analyzers or no active findings is valid evidence, not a failure.

Output: $EVIDENCE_DIR/aws_access_analyzer_findings_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

ACCESS_TYPES = {
    "ACCOUNT": "external_access", "ORGANIZATION": "external_access",
    "ACCOUNT_UNUSED_ACCESS": "unused_access", "ORGANIZATION_UNUSED_ACCESS": "unused_access",
    "ACCOUNT_INTERNAL_ACCESS": "internal_access", "ORGANIZATION_INTERNAL_ACCESS": "internal_access",
}
ACTIVE_ONLY = {"status": {"eq": ["ACTIVE"]}}
EXTERNAL_FIELDS = ("id", "status", "resource", "resourceType", "principal", "isPublic")
UNUSED_FIELDS = ("id", "findingType", "status", "resource", "resourceType", "resourceOwnerAccount", "createdAt",
                 "updatedAt", "analyzedAt", "error")
UNUSED_TYPES = ("UnusedIAMRole", "UnusedIAMUserAccessKey", "UnusedIAMUserPassword", "UnusedPermission")


def pick(items: Optional[List[Dict[str, Any]]], fields: Tuple[str, ...]) -> Optional[List[Dict[str, Any]]]:
    """These fields of each item, null where AWS returned none. None when there is no list."""
    return None if items is None else [{field: item.get(field) for field in fields} for item in items]


def count_types(findings: List[Dict[str, Any]]) -> Dict[str, int]:
    counts = dict.fromkeys(UNUSED_TYPES, 0)
    for finding in findings:
        kind = "unknown" if finding["findingType"] is None else finding["findingType"]
        counts[kind] = counts.get(kind, 0) + 1
    return counts


def unused_access(run: aws.Run, analyzer: Dict[str, Any]) -> Dict[str, Any]:
    """The unused-access fields of one analyzer. A field that could not be read is null."""
    arn = analyzer["arn"]
    # list-analyzers leaves the configuration out; only get-analyzer returns it.
    label = f"aws accessanalyzer get-analyzer ({arn}) failed"
    answer = run.call("accessanalyzer", "get_analyzer", analyzerName=analyzer["name"], label=label)
    config = (((answer or {}).get("analyzer") or {}).get("configuration") or {}).get("unusedAccess") or None
    if answer is not None and config is None:
        run.fail(label)

    findings = None
    if analyzer["status"] == "ACTIVE":
        label = f"aws accessanalyzer list-findings-v2 ({arn}) failed"
        listed = run.call("accessanalyzer", "list_findings_v2", analyzerArn=arn, filter=ACTIVE_ONLY, label=label)
        findings = pick((listed or {}).get("findings"), UNUSED_FIELDS)
        if listed is not None and findings is None:
            run.fail(label)
    return {
        "unused_access_age_days": config and config.get("unusedAccessAge"),
        "unused_access_exclusions": None if config is None else (config.get("analysisRule") or {}).get("exclusions") or [],
        "unused_access_finding_counts": None if findings is None else count_types(findings),
        "unused_access_findings": findings,
    }


def analyzer_record(run: aws.Run, analyzer: Dict[str, Any]) -> Dict[str, Any]:
    """`findings` holds external-access findings only, so it is [] for every other
    analyzer, and null when they could not be read. findings_status says whether the analyzer's findings were read."""
    access_type = ACCESS_TYPES.get(analyzer["type"], "unknown")
    active = analyzer["status"] == "ACTIVE"
    findings: Optional[List[Dict[str, Any]]] = []
    unused: Dict[str, Any] = {}
    # list-findings supports external-access analyzers only. Any other type needs
    # list-findings-v2, which is called here for unused-access analyzers.
    if access_type == "unused_access":
        unused = unused_access(run, analyzer)
        status = "read" if unused["unused_access_findings"] is not None else "read_failed"
    elif access_type == "external_access":
        status = "read"
        if active:
            arn = analyzer["arn"]
            listed = run.call("accessanalyzer", "list_findings", analyzerArn=arn, filter=ACTIVE_ONLY,
                              label=f"aws accessanalyzer list-findings ({arn}) failed")
            if listed is None:
                status, findings = "read_failed", None
            else:
                findings = pick(listed.get("findings"), EXTERNAL_FIELDS)
    else:
        status = "not_collected"
    if status != "not_collected" and not active:
        status = "analyzer_not_active"
    return {**analyzer, "findings": findings, "access_type": access_type, "findings_status": status, **unused}


def collect(run: aws.Run) -> None:
    listed = run.call("accessanalyzer", "list_analyzers")
    # None tells "the analyzers could not be listed" from "no unused-access analyzer".
    analyzers = pick((listed or {}).get("analyzers"), ("arn", "name", "status", "type"))
    run.results = [analyzer_record(run, analyzer) for analyzer in analyzers or []]
    unused = [row for row in run.results if row["access_type"] == "unused_access"]
    known = analyzers is not None
    run.evidence = {
        "metadata": run.metadata,
        "results": None if listed is None else run.results,
        "unused_access": {
            "analyzer_status": "unknown" if not known else "configured" if unused else "not_configured",
            "analyzers": len(unused) if known else None,
            "active_analyzers": sum(row["status"] == "ACTIVE" for row in unused) if known else None,
        },
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_access_analyzer_findings", collect, results=[]))
