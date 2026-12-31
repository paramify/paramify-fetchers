#!/usr/bin/env python3
"""AWS GuardDuty findings updated within a look-back window.

Every detector's findings in full, with counts by severity, type and archived
state. Complements aws_guard_duty, which reads the detector configuration only.
No detectors, or no findings in the window, is valid evidence, not a failure.
Stateless: each run finds "recent" from the finding timestamps again.

Output: $EVIDENCE_DIR/aws_guard_duty_findings_<target>.json
Optional env: GUARD_DUTY_FINDINGS_LOOKBACK_DAYS (default 7)
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import itertools
import os
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

DEFAULT_LOOKBACK_DAYS = 7
#: The most ids get-findings takes in one call, and the page size of list-findings.
BATCH = 50


def lookback_days() -> int:
    text = os.environ.get("GUARD_DUTY_FINDINGS_LOOKBACK_DAYS", "")
    return int(text) if re.fullmatch(r"[0-9]+", text) else DEFAULT_LOOKBACK_DAYS


def finding_ids(run: aws.Run, detector: str, since_epoch_ms: int) -> Tuple[List[str], bool]:
    """The ids of the detector's findings updated since then, and whether these are all. When a
    page fails, the failure is recorded and the pages before it are kept."""
    idents: List[str] = []
    token: Dict[str, str] = {}
    for number in itertools.count(1):
        page = run.call("guardduty", "list_findings", paginate=False, DetectorId=detector,
                        FindingCriteria={"Criterion": {"updatedAt": {"Gte": since_epoch_ms}}}, MaxResults=BATCH, **token,
                        label=f"aws guardduty list-findings ({detector} page {number}) failed")
        if page is None:
            return idents, False
        idents += page.get("FindingIds") or []
        if not page.get("NextToken"):
            break
        token = {"NextToken": page["NextToken"]}
    return idents, True


def summarize(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    severities = [finding["Severity"] for finding in findings]
    archived = sum((finding.get("Service") or {}).get("Archived") is True for finding in findings)
    return {
        "total": len(findings),
        # AWS severity: 1.0-3.9 low, 4.0-6.9 medium, 7.0-8.9 high, 9.0-10.0 critical.
        "by_severity": {
            "low": sum(severity < 4 for severity in severities),
            "medium": sum(4 <= severity < 7 for severity in severities),
            "high": sum(7 <= severity < 9 for severity in severities),
            "critical": sum(severity >= 9 for severity in severities),
        },
        "by_type": dict(sorted(Counter(finding["Type"] for finding in findings).items())),
        "archived": archived,
        "active": len(findings) - archived,
    }


def collect(run: aws.Run) -> None:
    days = lookback_days()
    since_epoch_ms = (int(run.now.timestamp()) - days * 86400) * 1000

    # Not subscribed means not enabled, as in aws_guard_duty.
    listed = run.call("guardduty", "list_detectors", label=False)
    detectors = aws.listed(listed, "DetectorIds")
    if listed is None and run.service_unavailable:
        detectors = []
    elif listed is None:
        run.fail(f"aws guardduty list-detectors failed: {run.error}")
    complete = detectors is not None

    findings: List[Dict[str, Any]] = []
    for detector in detectors or []:
        idents, whole = finding_ids(run, detector, since_epoch_ms)
        complete = complete and whole
        for offset in range(0, len(idents), BATCH):
            answer = run.call("guardduty", "get_findings", DetectorId=detector, FindingIds=idents[offset:offset + BATCH],
                              label=f"aws guardduty get-findings ({detector} offset {offset}) failed")
            complete = complete and answer is not None
            findings += (answer or {}).get("Findings") or []

    summary = summarize(findings)
    if not complete:
        summary = {**dict.fromkeys(summary), "by_severity": dict.fromkeys(summary["by_severity"])}
    run.evidence = {
        "metadata": {**run.metadata, "lookback_days": days, "since_epoch_ms": since_epoch_ms},
        "results": {"detectors": detectors, "findings": findings if complete or findings else None, "summary": summary},
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_guard_duty_findings", collect,
                             results={"detectors": [], "findings": [], "summary": {}}))
