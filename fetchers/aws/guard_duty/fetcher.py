#!/usr/bin/env python3
"""AWS GuardDuty detectors.

Each GuardDuty detector's configuration, with the status of its data sources,
and a health summary. No detectors is valid evidence that GuardDuty is not
enabled, not a failure. `health_status` is HEALTHY when every detector was read and
is enabled, REQUIRES_ATTENTION when there is none or one is disabled, and UNKNOWN
when a detector could not be read.

Output: $EVIDENCE_DIR/aws_guard_duty_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def data_sources(detector: Dict[str, Any]) -> Dict[str, Any]:
    sources = detector.get("DataSources") or {}
    audit_logs = (sources.get("Kubernetes") or {}).get("AuditLogs") or {}
    return {
        "cloudtrail": {"status": (sources.get("CloudTrail") or {}).get("Status")},
        "dns_logs": {"status": (sources.get("DNSLogs") or {}).get("Status")},
        "flow_logs": {"status": (sources.get("FlowLogs") or {}).get("Status")},
        "s3_logs": {"status": (sources.get("S3Logs") or {}).get("Status")},
        "kubernetes": {"status": audit_logs.get("Status", "DISABLED")},
    }


def detector_summary(ident: str, detector: Dict[str, Any]) -> Dict[str, Any]:
    # A field AWS leaves out reads as the text "null", as this evidence always has.
    return {
        "detector_id": ident,
        "status": detector.get("Status", "null"),
        "created_at": detector.get("CreatedAt", "null"),
        "updated_at": detector.get("UpdatedAt", "null"),
        "finding_publishing_frequency": detector.get("FindingPublishingFrequency", "null"),
        "data_sources": data_sources(detector),
    }


def problems(idents: Optional[List[str]], detectors: Dict[str, Dict[str, Any]]) -> List[str]:
    """What keeps the account from being healthy. `idents` is None when the list was not read."""
    issues = []
    if idents == []:
        issues.append("no_detectors")
    if any(row["status"] != "ENABLED" for row in detectors.values()):
        issues.append("detectors_disabled")
    if idents is None or len(detectors) < len(idents):
        issues.append("detectors_not_read")
    return issues


def collect(run: aws.Run) -> None:
    # An account that never used GuardDuty answers with an empty list or with
    # SubscriptionRequiredException. Both mean "not enabled".
    listed = run.call("guardduty", "list_detectors", label=False)
    idents: Optional[List[str]] = (listed or {}).get("DetectorIds") or []
    if listed is None and not run.service_unavailable:
        run.fail(f"aws guardduty list-detectors failed: {run.error}")
        idents = None

    details: Dict[str, Dict[str, Any]] = {}
    for ident in idents or []:
        detector = run.call("guardduty", "get_detector", DetectorId=ident,
                            label=f"aws guardduty get-detector ({ident}) failed")
        if detector is not None:
            details[ident] = detector

    detectors = {ident: detector_summary(ident, detector) for ident, detector in details.items()}
    issues = problems(idents, detectors)
    summary: Dict[str, Any] = {
        "detector_count": None if idents is None else str(len(idents)),
        "health_status": "HEALTHY" if not issues else "UNKNOWN" if issues == ["detectors_not_read"] else "REQUIRES_ATTENTION",
        "issues": issues,
    }
    if detectors:
        # The data sources of the first detector stand for the account.
        summary["data_sources"] = next(iter(detectors.values()))["data_sources"]
    summary["detectors"] = detectors
    run.results = {"detectors": idents, "detector_details": details, "summary": summary}


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_guard_duty", collect,
                             results={"detectors": [], "detector_details": {}, "summary": {}}))
