#!/usr/bin/env python3
"""AWS EKS cluster version support.

Each EKS cluster's Kubernetes version against the AWS support calendar: its
support status, when standard support ends and the days left.

Output: $EVIDENCE_DIR/aws_eks_cluster_version_support_<target>.json
Optional env: EKS_MIN_DAYS_BEFORE_EOS (default 60), the days of standard support a cluster must have left;
EKS_SUPPORT_CALENDAR, a JSON object keyed by Kubernetes version, used when eks:DescribeClusterVersions fails.
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def version_key(version: str) -> List[Tuple[int, int, str]]:
    """Orders versions by number: as text, 1.9 sorts after 1.32. A part that is not a number sorts last."""
    return [(0, int(part), "") if re.fullmatch("[0-9]+", part) else (1, 0, part) for part in version.split(".")]


def calendar_epoch(date: Any) -> Optional[int]:
    """The Unix time of a calendar date. A configured one can be a day only; a time needs its zone."""
    if re.fullmatch(r"\d{4}-\d\d-\d\d", str(date)):
        date = f"{date}T00:00:00Z"
    return aws.epoch(date) if re.search(r"(Z|[+-]\d\d:\d\d)$", str(date)) else None


def support_status(value: Any) -> Any:
    """AWS writes one status two ways: STANDARD_SUPPORT in versionStatus, standard-support in the deprecated status."""
    return value.upper().replace("-", "_") if isinstance(value, str) else value


def configured_calendar() -> Optional[Dict[str, Any]]:
    text = os.environ.get("EKS_SUPPORT_CALENDAR", "")
    if not text:
        return None
    try:
        calendar = json.loads(text)
    except ValueError:
        calendar = None
    if not isinstance(calendar, dict):
        raise aws.Stop("EKS_SUPPORT_CALENDAR must be a JSON object keyed by Kubernetes version")
    return calendar


def calendar_from_config(configured: Dict[str, Any]) -> List[Dict[str, Any]]:
    calendar = []
    for version, entry in configured.items():
        if not isinstance(entry, (dict, type(None))):
            raise aws.Stop(f"EKS_SUPPORT_CALENDAR must hold a JSON object for each version, not {entry!r} ({version})")
        # false reads as null, as this evidence always has.
        known = {key: None if value is False else value for key, value in (entry or {}).items()}
        calendar.append({
            "version": version,
            "support_status": support_status(known.get("status")),
            "end_of_standard_support": known.get("end_of_standard_support"),
            "end_of_extended_support": known.get("end_of_extended_support"),
            "release_date": known.get("release_date"),
        })
    return calendar


def read_calendar(run: aws.Run, configured: Optional[Dict[str, Any]]) -> Tuple[str, List[Dict[str, Any]]]:
    """The support calendar and where it came from. eks:DescribeClusterVersions is
    not in every partition, so a run that cannot reach it uses the configured
    calendar. The evidence names the source: dates from a hand-maintained map and
    dates from AWS are not the same evidence."""
    answer = run.call("eks", "describe_cluster_versions", label=False)
    if answer is not None:
        return "api", [{
            "version": v["clusterVersion"],
            "support_status": support_status(v.get("versionStatus") or v.get("status")),
            "end_of_standard_support": v.get("endOfStandardSupportDate"),
            "end_of_extended_support": v.get("endOfExtendedSupportDate"),
            "release_date": v.get("releaseDate"),
        } for v in answer.get("clusterVersions") or []]
    if configured is not None:
        run.logger.info("eks:DescribeClusterVersions is unavailable here; using the configured support_calendar")
        return "config", calendar_from_config(configured)
    run.fail("aws eks describe-cluster-versions failed and no support_calendar is configured")
    return "none", []


def status_of(version: Optional[str], reference: Dict[str, Any], newest: Dict[str, Any],
              days_left: Optional[int], min_days: int) -> str:
    if not reference:
        return "unavailable"
    if reference["support_status"] != "STANDARD_SUPPORT" or days_left is None or days_left < min_days:
        return "past_threshold"
    return "behind" if newest and version != newest["version"] else "current"


def collect(run: aws.Run) -> None:
    setting = os.environ.get("EKS_MIN_DAYS_BEFORE_EOS") or "60"
    if not re.fullmatch("[0-9]+", setting):
        raise aws.Stop(f"EKS_MIN_DAYS_BEFORE_EOS must be a whole number, got '{setting}'")
    min_days = int(setting)
    configured = configured_calendar()

    clusters = []
    listed = aws.listed(run.call("eks", "list_clusters"), "clusters")
    for name in listed or []:
        # A cluster that could not be read keeps its row, with nulls.
        answer = run.call("eks", "describe_cluster", name=name, label=f"aws eks describe-cluster ({name}) failed") or {}
        clusters.append((name, answer.get("cluster") or {}))
    source, calendar = read_calendar(run, configured)

    now = int(run.now.timestamp())
    by_version = {entry["version"]: entry for entry in calendar}
    supported = [entry for entry in calendar if entry["support_status"] == "STANDARD_SUPPORT"]
    # Of two entries for one version the later counts, here as in by_version.
    newest: Dict[str, Any] = max(reversed(supported), key=lambda entry: version_key(entry["version"]), default={})
    released = calendar_epoch(newest.get("release_date"))

    results = []
    for name, cluster in clusters:
        version = cluster.get("version")
        reference = by_version.get(version or "", {})
        ends = calendar_epoch(reference.get("end_of_standard_support"))
        days_left = None if ends is None else (ends - now) // 86400
        results.append({
            "resource": name,
            "observed": version,
            "latest_available": newest.get("version"),
            "available_since": newest.get("release_date"),
            "days_behind": None if released is None or version == newest["version"] else (now - released) // 86400,
            "reference_source": source,
            "reference_retrieved_at": run.datetime,
            "support_status": reference.get("support_status"),
            "end_of_standard_support": reference.get("end_of_standard_support"),
            "end_of_extended_support": reference.get("end_of_extended_support"),
            "days_until_end_of_standard_support": days_left,
            "platform_version": cluster.get("platformVersion"),
            "cluster_status": cluster.get("status"),
            "status": status_of(version, reference, newest, days_left, min_days),
        })

    def count(status: str) -> Optional[int]:
        return None if listed is None else sum(r["status"] == status for r in results)

    run.evidence = {
        "metadata": {**run.metadata, "reference_source": source, "support_calendar_versions": len(calendar),
                     **run.failed_calls()},
        "summary": {
            "clusters": None if listed is None else len(results),
            "min_days_before_end_of_standard_support": min_days,
            "current": count("current"),
            "behind": count("behind"),
            "past_threshold": count("past_threshold"),
            "unavailable": count("unavailable"),
            "clusters_past_threshold": None if listed is None else [r["resource"] for r in results if r["status"] == "past_threshold"],
            "reference_source": source,
            "latest_available_version": newest.get("version"),
            "reference_retrieved_at": run.datetime,
        },
        "results": None if listed is None else sorted(results, key=lambda r: r["resource"]),
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_eks_cluster_version_support", collect, results=[]))
