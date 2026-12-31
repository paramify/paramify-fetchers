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


def failed_checks(status: Dict[str, Any]) -> Dict[str, int]:
    """Failed checks per control id, from whichever form the spec's reportType makes Trivy write (summary or all)."""
    checks = (status.get("summaryReport") or {}).get("controlCheck") or []
    out = {str(c.get("id")): int(c["totalFail"]) for c in checks if c.get("totalFail") is not None}
    for r in (status.get("detailReport") or {}).get("results") or []:
        out.setdefault(str(r.get("id")), sum(1 for c in r.get("checks") or [] if c.get("success") is False))
    return out


def control_record(control: Dict[str, Any], failures: Dict[str, int], audited: bool) -> Dict[str, Any]:
    """`manual` when the spec names no check for the control, or calls it Manual, which makes Trivy leave its count out;
    Trivy's own pass count includes those. Without a configuration audit, no failures means that nothing was read."""
    checks = [str(c.get("id")) for c in control.get("checks") or []]
    failed = failures.get(str(control.get("id"))) if checks else None
    if failed == 0 and not audited:
        failed = None
    manual = not checks or ("Manual" in str(control.get("name")) and not failed)
    result = "manual" if manual else "not_evaluated" if failed is None else "failed" if failed else "no_failures"
    severity = str(control.get("severity")).lower()
    return {"id": control.get("id"), "name": control.get("name"),
            "severity": severity if severity in trivy.SEVERITIES else "unknown", "checks": checks, "result": result,
            "failed_checks": failed}


def reads_infrastructure(control: Dict[str, Any]) -> bool:
    """Whether every check reads node or control plane settings (KCV ids) and not Kubernetes objects."""
    return bool(control["checks"]) and all("KCV-" in c for c in control["checks"])


def report_record(report: Dict[str, Any], audited: bool, now: datetime) -> Dict[str, Any]:
    spec, status = report.get("spec") or {}, report.get("status") or {}
    compliance = spec.get("compliance") or {}
    failures = failed_checks(status)
    controls = [control_record(c, failures, audited) for c in compliance.get("controls") or []]
    by_result = {r: [c for c in controls if c["result"] == r] for r in ("failed", "no_failures", "manual", "not_evaluated")}
    updated, trivy_counts = status.get("updateTimestamp"), status.get("summary") or {}
    return {
        "report": (report.get("metadata") or {}).get("name"), "id": compliance.get("id"),
        "title": compliance.get("title"), "version": compliance.get("version"), "schedule": spec.get("cron"),
        "updated_at": updated if trivy.parse_time(updated) else None, "age_hours": trivy.hours_since(updated, now),
        "controls": len(controls), "controls_failed": len(by_result["failed"]),
        "controls_without_failures": len(by_result["no_failures"]), "controls_manual": len(by_result["manual"]),
        "controls_not_evaluated": len(by_result["not_evaluated"]),
        "infrastructure_controls_without_failures": sum(1 for c in by_result["no_failures"] if reads_infrastructure(c)),
        "trivy_pass_count": trivy_counts.get("passCount"), "trivy_fail_count": trivy_counts.get("failCount"),
        "failed_controls": by_result["failed"],
        "manual_controls": [{k: c[k] for k in ("id", "name", "severity")} for c in by_result["manual"]],
        "not_evaluated_controls": [{k: c[k] for k in ("id", "name", "severity")} for c in by_result["not_evaluated"]],
    }


def summarize(records: Optional[List[Dict[str, Any]]], audit_ages: Optional[List[Optional[float]]],
              control_plane: Optional[int], node_ages: Optional[List[Optional[float]]], nodes_with_pods: Optional[int],
              limit: Optional[int]) -> Dict[str, Any]:
    """Failure fields are null unless every report ran, over at least one configuration audit."""
    read, items = records is not None, records or []
    ages = [r["age_hours"] for r in items]
    judged = bool(items) and all(r["updated_at"] for r in items) and bool(audit_ages)

    def total(key: str) -> Optional[int]:
        return sum(r[key] for r in items) if read else None

    severities = [c["severity"] for r in items for c in r["failed_controls"]]
    undecided = {c["severity"] for r in items for c in r["not_evaluated_controls"]}
    complete = judged and not undecided
    return {
        "reports": len(items) if read else None,
        "report_names": sorted(str(r["report"]) for r in items) if read else None,
        "reports_never_run": sorted(str(r["report"]) for r in items if not r["updated_at"]) if read else None,
        "config_audits": None if audit_ages is None else len(audit_ages),
        "oldest_config_audit_age_hours": trivy.oldest(audit_ages or []),
        "max_report_age_hours": limit,
        "oldest_report_age_hours": trivy.oldest(ages),
        "reports_older_than_max": trivy.older_than(ages, limit),
        "controls": total("controls"),
        "controls_failed": total("controls_failed") if complete else None,
        "controls_failed_by_severity": {s: None if s in undecided else severities.count(s)
                                        for s in trivy.SEVERITIES} if judged else None,
        "reports_with_failed_controls": sorted(
            str(r["report"]) for r in items if r["controls_failed"]) if complete else None,
        "controls_without_failures": total("controls_without_failures") if judged else None,
        "controls_manual": total("controls_manual"),
        "controls_not_evaluated": total("controls_not_evaluated"),
        "infrastructure_controls_without_failures": total("infrastructure_controls_without_failures") if judged else None,
        "control_plane_assessments": control_plane,
        "node_assessments": None if node_ages is None else len(node_ages),
        "oldest_node_assessment_age_hours": trivy.oldest(node_ages or []),
        "nodes_with_pods": nodes_with_pods,
    }


def collect(reader: trivy.ClusterReader, limit: Optional[int], now: datetime) -> Dict[str, Any]:
    reports = audits = control_plane = nodes = pods = None
    if reader.core:
        reports = reader.reports("clustercompliancereports")
        audits = reader.reports("configauditreports")
        control_plane = reader.reports("infraassessmentreports")
        nodes = reader.reports("clusterinfraassessmentreports")
        pods = reader.pods()
    records = None if reports is None else sorted((report_record(r, bool(audits), now) for r in reports),
                                                  key=lambda r: str(r["report"]))
    audit_ages = None if audits is None else [
        trivy.hours_since((a.get("report") or {}).get("updateTimestamp"), now) for a in audits]
    # A node assessment has no time of its own, and is written once.
    node_ages = None if nodes is None else [
        trivy.hours_since((n.get("metadata") or {}).get("creationTimestamp"), now) for n in nodes]
    hosts = None if pods is None else {(p.get("spec") or {}).get("nodeName") for p in trivy.in_scope(pods, set())} - {None}
    return {
        **reader.failure(),
        "metadata": {"datetime": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "partial_failure": bool(reader.api_failures),
                     "api_failures": reader.api_failures},
        "summary": summarize(records, audit_ages, None if control_plane is None else len(control_plane), node_ages,
                             None if hosts is None else len(hosts), limit),
        "results": {"reports": records},
    }


def run() -> Dict[str, Any]:
    reader = trivy.connect()
    return collect(reader, trivy.max_age_hours(reader), trivy.utc_now())


if __name__ == "__main__":
    sys.exit(run_fetcher(f"{NAME}.json", run, logger))
