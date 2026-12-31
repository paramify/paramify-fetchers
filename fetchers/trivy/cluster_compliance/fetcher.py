"""Trivy Operator's cluster compliance reports (NSA, CIS, Pod Security): what failed, and what Trivy did not decide."""

import logging
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
import trivy_reports as trivy  # noqa: E402
from fetcher_run import run_fetcher  # noqa: E402

NAME = "trivy_cluster_compliance"
logger = logging.getLogger(NAME)


def failed_resources(status: Dict[str, Any]) -> Dict[str, int]:
    """Failures per control id, from whichever form the spec's reportType makes Trivy write (summary or all)."""
    checks = (status.get("summaryReport") or {}).get("controlCheck") or []
    out = {str(c.get("id")): int(c["totalFail"]) for c in checks if c.get("totalFail") is not None}
    for r in (status.get("detailReport") or {}).get("results") or []:
        out.setdefault(str(r.get("id")), sum(1 for c in r.get("checks") or [] if c.get("success") is False))
    return out


def control_record(control: Dict[str, Any], failures: Dict[str, int]) -> Dict[str, Any]:
    """`manual` when the spec names no check for the control; Trivy's own pass count includes those."""
    checks = [str(c.get("id")) for c in control.get("checks") or []]
    failed = failures.get(str(control.get("id"))) if checks else None
    result = "manual" if not checks else "not_evaluated" if failed is None else "failed" if failed else "no_failures"
    severity = str(control.get("severity")).lower()
    return {"id": control.get("id"), "name": control.get("name"),
            "severity": severity if severity in trivy.SEVERITIES else "unknown", "checks": checks, "result": result,
            "failed_resources": failed}


def reads_infrastructure(control: Dict[str, Any]) -> bool:
    """Whether every check reads node or control plane settings (KCV ids) and not Kubernetes objects."""
    return bool(control["checks"]) and all("KCV-" in c for c in control["checks"])


def report_record(report: Dict[str, Any], now: datetime) -> Dict[str, Any]:
    spec, status = report.get("spec") or {}, report.get("status") or {}
    compliance = spec.get("compliance") or {}
    failures = failed_resources(status)
    controls = [control_record(c, failures) for c in compliance.get("controls") or []]
    by_result = {r: [c for c in controls if c["result"] == r] for r in ("failed", "no_failures", "manual", "not_evaluated")}
    age, trivy_counts = trivy.hours_since(status.get("updateTimestamp"), now), status.get("summary") or {}
    return {
        "report": (report.get("metadata") or {}).get("name"), "id": compliance.get("id"),
        "title": compliance.get("title"), "version": compliance.get("version"), "schedule": spec.get("cron"),
        "updated_at": status.get("updateTimestamp") if age is not None else None, "age_hours": age,
        "controls": len(controls), "controls_failed": len(by_result["failed"]),
        "controls_without_failures": len(by_result["no_failures"]), "controls_manual": len(by_result["manual"]),
        "controls_not_evaluated": len(by_result["not_evaluated"]),
        "infrastructure_controls_without_failures": sum(1 for c in by_result["no_failures"] if reads_infrastructure(c)),
        "trivy_pass_count": trivy_counts.get("passCount"), "trivy_fail_count": trivy_counts.get("failCount"),
        "failed_controls": by_result["failed"],
        "manual_controls": [{k: c[k] for k in ("id", "name", "severity")} for c in by_result["manual"]],
        "not_evaluated_controls": [{k: c[k] for k in ("id", "name", "severity")} for c in by_result["not_evaluated"]],
    }


def summarize(records: Optional[List[Dict[str, Any]]], control_plane: Optional[int], nodes: Optional[int],
              limit: Optional[int]) -> Dict[str, Any]:
    read, items = records is not None, records or []
    ages = [r["age_hours"] for r in items]
    ran = read and None not in ages

    def total(key: str) -> Optional[int]:
        return sum(r[key] for r in items) if read else None

    severities = [c["severity"] for r in items for c in r["failed_controls"]]
    return {
        "reports": len(items) if read else None,
        "report_names": sorted(str(r["report"]) for r in items) if read else None,
        "reports_never_run": sorted(str(r["report"]) for r in items if r["age_hours"] is None) if read else None,
        "max_report_age_hours": limit,
        "oldest_report_age_hours": trivy.oldest(ages) if read else None,
        "reports_older_than_max": sum(1 for a in ages if a > limit) if ran and limit is not None else None,
        "controls": total("controls"),
        "controls_failed": total("controls_failed") if ran else None,
        "controls_failed_by_severity": {s: severities.count(s) for s in trivy.SEVERITIES} if ran else None,
        "reports_with_failed_controls": sorted(str(r["report"]) for r in items if r["controls_failed"]) if ran else None,
        "controls_without_failures": total("controls_without_failures") if ran else None,
        "controls_manual": total("controls_manual"),
        "controls_not_evaluated": total("controls_not_evaluated"),
        "infrastructure_controls_without_failures": total("infrastructure_controls_without_failures") if ran else None,
        "control_plane_assessments": control_plane,
        "node_assessments": nodes,
    }


def collect(reader: trivy.ClusterReader, limit: Optional[int], now: datetime) -> Dict[str, Any]:
    reports = control_plane = nodes = None
    if reader.core:
        reports = reader.reports("clustercompliancereports")
        control_plane = reader.reports("infraassessmentreports")
        nodes = reader.reports("clusterinfraassessmentreports")
    records = None if reports is None else sorted((report_record(r, now) for r in reports), key=lambda r: str(r["report"]))
    return {
        **reader.failure(),
        "metadata": {"datetime": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "partial_failure": bool(reader.api_failures),
                     "api_failures": reader.api_failures},
        "summary": summarize(records, None if control_plane is None else len(control_plane),
                             None if nodes is None else len(nodes), limit),
        "results": {"reports": records},
    }


def run() -> Dict[str, Any]:
    reader = trivy.connect()
    return collect(reader, trivy.max_age_hours(reader), trivy.utc_now())


if __name__ == "__main__":
    sys.exit(run_fetcher(f"{NAME}.json", run, logger))
