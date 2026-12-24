#!/usr/bin/env python3
"""AWS Security Hub findings of critical and high severity.

Counts of the passed and failed AWS Foundational Security Best Practices (FSBP)
findings for each severity, and the 20 controls that fail most.

Output: $EVIDENCE_DIR/aws_securityhub_fsbp_findings_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def equals(*values: str) -> List[Dict[str, str]]:
    return [{"Value": value, "Comparison": "EQUALS"} for value in values]


# Security Hub itself makes the FSBP findings. Suppressed findings are accepted
# risks and resolved ones are fixed: neither belongs in a count of open controls.
FILTERS = {
    "ProductName": equals("Security Hub"),
    "SeverityLabel": equals("CRITICAL", "HIGH"),
    "RecordState": equals("ACTIVE"),
    "WorkflowStatus": equals("NEW", "NOTIFIED"),
}


def summarize(found: List[Tuple[Any, Any]]) -> Dict[str, int]:
    """Counts of (severity, compliance status) pairs."""
    def count(severity: str) -> Dict[str, int]:
        statuses = [status for label, status in found if label == severity]
        failed, passed = statuses.count("FAILED"), statuses.count("PASSED")
        name = severity.lower()
        return {f"{name}_failed": failed, f"{name}_passed": passed, f"{name}_other": len(statuses) - failed - passed}

    every = [status for _, status in found]
    return {**count("CRITICAL"), **count("HIGH"), "total_failed": every.count("FAILED"),
            "total_passed": every.count("PASSED"), "total_findings": len(found)}


def top_failing_controls(failed: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    controls: Dict[str, Dict[str, Any]] = {}
    for finding in failed:
        generator = finding["GeneratorId"]
        control = controls.setdefault(generator, {
            "control_id": generator.split("/")[-1],
            "generator_id": generator,
            "severity": (finding.get("Severity") or {}).get("Label"),
            "failed_count": 0,
        })
        control["failed_count"] += 1
    return sorted(controls.values(), key=lambda c: (-c["failed_count"], c["generator_id"]))[:20]


def collect(run: aws.Run) -> None:
    answer = run.call("securityhub", "get_findings", Filters=FILTERS, PaginationConfig={"PageSize": 100}, label=False)
    if answer is None and not run.service_unavailable:
        run.fail("aws securityhub get-findings failed")
        return  # results stay null: the findings were not read
    findings = (answer or {}).get("Findings") or []
    compliance = [(finding.get("Compliance") or {}).get("Status") for finding in findings]
    run.results = {
        "hub_enabled": answer is not None,
        "summary": summarize([((finding.get("Severity") or {}).get("Label"), status)
                              for finding, status in zip(findings, compliance)]),
        "top_failing_controls": top_failing_controls(
            [finding for finding, status in zip(findings, compliance) if status == "FAILED"]),
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_securityhub_fsbp_findings", collect, results=None))
