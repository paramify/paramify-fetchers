"""Whether each running container has a current Trivy Operator vulnerability report, and each workload a config audit."""

import logging
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
import trivy_reports as trivy  # noqa: E402
from fetcher_run import run_fetcher  # noqa: E402

NAME = "trivy_scan_coverage"
AUDIT_SEVERITIES = ("critical", "high", "medium", "low")  # a config audit has no unknown severity
logger = logging.getLogger(NAME)


def report_fields(report: Optional[Dict[str, Any]], now: datetime) -> Optional[Dict[str, Any]]:
    """What both kinds of report say about themselves."""
    if report is None:
        return None
    body, meta = report.get("report") or {}, report.get("metadata") or {}
    return {"name": meta.get("name"), "updated_at": body.get("updateTimestamp"),
            "age_hours": trivy.hours_since(body.get("updateTimestamp"), now),
            "scanner_version": (body.get("scanner") or {}).get("version"),
            "kept_for": (meta.get("annotations") or {}).get("trivy-operator.aquasecurity.github.io/report-ttl")}


def container_record(container: Dict[str, Any], report: Optional[Dict[str, Any]], status: str,
                     now: datetime) -> Dict[str, Any]:
    record = {k: v for k, v in container.items() if k != "owner_uid"}
    record["scan_status"], record["vulnerability_report"] = status, report_fields(report, now)
    if report is not None:
        body = report.get("report") or {}
        artifact, system = body.get("artifact") or {}, body.get("os") or {}
        record["vulnerability_report"].update({
            "matched_by": trivy.matched_by(container, report), "image_tag": artifact.get("tag"),
            "image_digest": artifact.get("digest"), "os": f"{system.get('family') or ''} {system.get('name') or ''}".strip(),
            "os_end_of_support": bool(system.get("eosl")),
            "vulnerabilities": trivy.severity_counts(body.get("summary"))})
    return record


def workload_records(containers: List[Dict[str, Any]], records: Optional[List[Dict[str, Any]]],
                     audits: Optional[List[Dict[str, Any]]], now: datetime) -> List[Dict[str, Any]]:
    """One record per controller whose pods run (two ReplicaSets of a Deployment in rollout are two)."""
    by_owner = {trivy.owner_uid(a): a for a in audits or []}
    out: Dict[Any, Dict[str, Any]] = {}
    for i, c in enumerate(containers):
        if c["owner_uid"] not in out:
            audit = by_owner.get(c["owner_uid"])
            fields = report_fields(audit, now)
            if audit is not None and fields is not None:
                counts = trivy.severity_counts((audit.get("report") or {}).get("summary"))
                fields["failed_checks"] = {s: counts[s] for s in AUDIT_SEVERITIES}
            out[c["owner_uid"]] = {"namespace": c["namespace"], "workload": c["workload"],
                                   "has_config_audit": None if audits is None else audit is not None,
                                   "config_audit_report": fields, "containers": []}
        out[c["owner_uid"]]["containers"].append(
            records[i] if records is not None else
            {**{k: v for k, v in c.items() if k != "owner_uid"}, "scan_status": None, "vulnerability_report": None})
    return list(out.values())


def summarize(workloads: Optional[List[Dict[str, Any]]], vulnerabilities_read: bool, audits_read: bool,
              scan_pods: int, limit: Optional[int]) -> Dict[str, Any]:
    """Null where a read the field depends on failed."""
    read = workloads is not None
    items = workloads or []
    containers = [c for w in items for c in w["containers"]]
    scanned = [c["vulnerability_report"] for c in containers if c["scan_status"] == "scanned"]
    audits = [w["config_audit_report"] for w in items if w["has_config_audit"]]
    vuln, audit = read and vulnerabilities_read, read and audits_read
    count = {s: sum(1 for c in containers if c["scan_status"] == s) for s in ("scanned", "other_image", "no_report")}
    namespaces = {w["namespace"] for w in items}
    covered = {w["namespace"] for w in items if any(c["scan_status"] != "no_report" for c in w["containers"])}
    ages, audit_ages = [r["age_hours"] for r in scanned], [a["age_hours"] for a in audits]

    def names(selected: List[Dict[str, Any]]) -> List[str]:
        return sorted({f"{w['namespace']}/{w['workload']}" for w in selected})

    def over(values: List[Optional[float]]) -> Optional[int]:
        return None if limit is None or None in values else sum(1 for v in values if v is not None and v > limit)

    return {
        "namespaces": len(namespaces) if read else None,
        "workloads": len(items) if read else None,
        "containers": len(containers) if read else None,
        "trivy_scan_pods_left_out": scan_pods if read else None,
        "containers_scanned": count["scanned"] if vuln else None,
        "containers_scanned_percentage": trivy.percentage(count["scanned"], len(containers)) if vuln else None,
        "containers_report_for_other_image": count["other_image"] if vuln else None,
        "containers_without_report": count["no_report"] if vuln else None,
        "containers_matched_by_tag_only": sum(1 for r in scanned if r["matched_by"] == "tag") if vuln else None,
        "workloads_not_fully_scanned": names([w for w in items if any(
            c["scan_status"] != "scanned" for c in w["containers"])]) if vuln else None,
        "namespaces_without_reports": sorted(namespaces - covered) if vuln else None,
        "max_report_age_hours": limit,
        "oldest_report_age_hours": trivy.oldest(ages) if vuln else None,
        "containers_report_older_than_max": over(ages) if vuln else None,
        "scanner_versions": sorted({str(r["scanner_version"]) for r in scanned}) if vuln else None,
        "vulnerabilities_by_severity": trivy.add_counts([r["vulnerabilities"] for r in scanned]) if vuln else None,
        "containers_on_unsupported_os": sum(1 for r in scanned if r["os_end_of_support"]) if vuln else None,
        "containers_no_os_and_no_findings": sum(1 for r in scanned if not r["os"] and not any(
            r["vulnerabilities"].values())) if vuln else None,
        "workloads_with_config_audit": len(audits) if audit else None,
        "workloads_without_config_audit": names([w for w in items if not w["has_config_audit"]]) if audit else None,
        "oldest_config_audit_age_hours": trivy.oldest(audit_ages) if audit else None,
        "config_audits_older_than_max": over(audit_ages) if audit else None,
        "failed_config_checks_by_severity": trivy.add_counts([a["failed_checks"] for a in audits],
                                                             AUDIT_SEVERITIES) if audit else None,
    }


def collect(reader: trivy.ClusterReader, excluded: Set[str], limit: Optional[int], now: datetime) -> Dict[str, Any]:
    pods = reader.pods() if reader.core else None
    workloads, vulnerabilities, audits, scan_pods = None, None, None, 0
    if pods is not None:
        pods = trivy.in_scope(pods, excluded)
        kept = [p for p in pods if not trivy.is_trivy_scan(p)]
        scan_pods = len(pods) - len(kept)
        jobs = reader.jobs() if trivy.needs_jobs(kept) else []
        vulnerabilities = reader.reports("vulnerabilityreports")
        audits = reader.reports("configauditreports")
        if jobs is not None:
            containers = trivy.running_containers(kept, jobs)
            records = None if vulnerabilities is None else [
                container_record(c, r, status, now) for c, r, status in trivy.attach(containers, vulnerabilities)]
            workloads = workload_records(containers, records, audits, now)
    return {
        **reader.failure(),
        "metadata": {"datetime": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "excluded_namespaces": sorted(excluded),
                     "partial_failure": bool(reader.api_failures), "api_failures": reader.api_failures},
        "summary": summarize(workloads, vulnerabilities is not None, audits is not None, scan_pods, limit),
        "results": {"workloads": workloads},
    }


def run() -> Dict[str, Any]:
    reader = trivy.connect()
    return collect(reader, trivy.excluded_namespaces(), trivy.max_age_hours(reader), trivy.utc_now())


if __name__ == "__main__":
    sys.exit(run_fetcher(f"{NAME}.json", run, logger))
