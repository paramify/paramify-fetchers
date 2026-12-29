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

import os
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

DEFAULT_LOOKBACK_DAYS = 7
#: The most ids get-findings takes in one call, and the page size of list-findings.
BATCH = 50
#: Pages of ids read for each detector.
MAX_PAGES = 49


def lookback_days() -> int:
    text = os.environ.get("GUARD_DUTY_FINDINGS_LOOKBACK_DAYS", "")
    return int(text) if re.fullmatch(r"[0-9]+", text) else DEFAULT_LOOKBACK_DAYS


def window_days(days: int) -> int:
    """The days the window covers. A setting written with a leading 0 has always been
    read as octal here, "010" as 8 days, while the metadata says 10."""
    text = os.environ.get("GUARD_DUTY_FINDINGS_LOOKBACK_DAYS", "")
    return int(text, 8) if re.fullmatch(r"0[0-7]+", text) else days


def finding_ids(run: aws.Run, detector: str, since_epoch_ms: int) -> List[str]:
    """The ids of the detector's findings updated since then. When a page fails, the
    failure is recorded and the pages before it are kept."""
    idents: List[str] = []
    token: Dict[str, str] = {}
    for number in range(1, MAX_PAGES + 1):
        page = run.call("guardduty", "list_findings", paginate=False, DetectorId=detector,
                        FindingCriteria={"Criterion": {"updatedAt": {"Gte": since_epoch_ms}}}, MaxResults=BATCH, **token,
                        label=f"aws guardduty list-findings ({detector} page {number}) failed")
        if page is None:
            return idents
        idents += page.get("FindingIds") or []
        if not page.get("NextToken"):
            return idents
        token = {"NextToken": page["NextToken"]}
    run.logger.info("Reached maximum page limit for detector %s", detector)
    return idents


def summarize(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    severities = [finding["Severity"] for finding in findings]
    archived = sum((finding.get("Service") or {}).get("Archived") is True for finding in findings)
    return {
        "total": len(findings),
        # AWS severity: 0.1-3.9 low, 4.0-6.9 medium, 7.0 and up high.
        "by_severity": {
            "low": sum(severity < 4 for severity in severities),
            "medium": sum(4 <= severity < 7 for severity in severities),
            "high": sum(severity >= 7 for severity in severities),
        },
        "by_type": dict(sorted(Counter(finding["Type"] for finding in findings).items())),
        "archived": archived,
        "active": len(findings) - archived,
    }


def collect(run: aws.Run) -> None:
    days = lookback_days()
    since_epoch_ms = (int(run.now.timestamp()) - window_days(days) * 86400) * 1000

    # Not subscribed means not enabled, as in aws_guard_duty.
    listed = run.call("guardduty", "list_detectors", label=False)
    if listed is None and not run.service_unavailable:
        run.fail(f"aws guardduty list-detectors failed: {run.error}")
    detectors = (listed or {}).get("DetectorIds") or []

    findings: List[Dict[str, Any]] = []
    for detector in detectors:
        idents = finding_ids(run, detector, since_epoch_ms)
        for offset in range(0, len(idents), BATCH):
            answer = run.call("guardduty", "get_findings", DetectorId=detector, FindingIds=idents[offset:offset + BATCH],
                              label=f"aws guardduty get-findings ({detector} offset {offset}) failed") or {}
            findings += answer.get("Findings") or []

    run.evidence = {
        "metadata": {**run.metadata, "lookback_days": days, "since_epoch_ms": since_epoch_ms},
        "results": {"detectors": detectors, "findings": findings, "summary": summarize(findings)},
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_guard_duty_findings", collect,
                             results={"detectors": [], "findings": [], "summary": {}}))
