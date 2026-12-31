#!/usr/bin/env python3
"""Argo CD applications: whether the cluster matches Git, how each one is synced, and which revision it follows."""

import logging
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from argocd_client import (  # noqa: E402
    REFS_OPERATION, ArgoClient, clean_url, collect_with, glob_match, nulls, parse_time, positive_int, sources_of,
)
from fetcher_run import run_fetcher  # noqa: E402

logger = logging.getLogger("argocd_application_sync")

SYNC_STATUSES = ("Synced", "OutOfSync", "Unknown")
HEALTH_STATUSES = ("Healthy", "Progressing", "Degraded", "Suspended", "Missing", "Unknown")
FIXED = frozenset({"commit", "tag", "chart_version", "digest"})
MOVING = frozenset({"branch", "version_range"})
SKIP_RECONCILE = "argocd.argoproj.io/skip-reconcile"
TRUE = frozenset({"1", "t", "T", "true", "True", "TRUE"})
DAY_MINUTES = 24 * 60
DIFFERENCE_KEYS = {"group": "group", "kind": "kind", "name": "name", "namespace": "namespace", "jsonPointers": "json_pointers",
                   "jqPathExpressions": "jq_path_expressions", "managedFieldsManagers": "managed_fields_managers"}


def reference_type(source: Dict[str, Any], client: ArgoClient) -> str:
    """What the target revision names, by the kinds in FIXED and MOVING, or unresolved."""
    target, repo = source.get("targetRevision") or "", source.get("repoURL") or ""
    if repo.startswith("oci://") and not source.get("chart"):
        return "digest" if target.startswith("sha256:") else "tag" if target else "unresolved"
    if source.get("chart"):
        return "chart_version" if re.fullmatch(r"v?\d+\.\d+\.\d+([-+][\w.+-]+)?", target) else "version_range"
    if target in ("", "HEAD"):
        return "branch"
    if re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", target):
        return "commit"
    refs = client.refs(repo)
    if refs is None:
        return "unresolved"
    name = re.sub(r"^refs/(heads|tags)/", "", target)
    if name in refs["branches"]:
        return "branch"
    if name in refs["tags"]:
        return "tag"
    if re.search(r"[*<>=~^|]|\.x\b", target):
        return "version_range"
    return "commit" if re.fullmatch(r"[0-9a-f]{7,39}", target) else "unresolved"


def window_applies(window: Dict[str, Any], app: Dict[str, Any]) -> bool:
    """Argo CD's own match: any of the lists that are set, or all of them with andOperator."""
    target = app["spec"].get("destination") or {}
    values = {"applications": [app["metadata"]["name"]], "clusters": [v for v in (target.get("name"), target.get("server")) if v],
              "namespaces": [target.get("namespace") or ""]}
    matches = [any(glob_match(p, v) for p in window[key] for v in found) for key, found in values.items() if window.get(key)]
    return bool(matches) and (all if window.get("andOperator") else any)(matches)


def sync_windows(apps: List[Dict[str, Any]], client: ArgoClient) -> Dict[str, Optional[List[Dict[str, Any]]]]:
    """The sync windows of each project in use, with those of its global projects; None when these could not be read."""
    out: Dict[str, Optional[List[Dict[str, Any]]]] = {}
    for name in sorted({a["spec"].get("project") or "default" for a in apps} & set(client.projects_by_name)):
        inherited = client.global_projects(name)
        out[name] = None if inherited is None else [
            w for p in (client.projects_by_name[name], *inherited) for w in p["spec"].get("syncWindows") or []]
    return out


def application_record(app: Dict[str, Any], client: ArgoClient, windows: Optional[List[Dict[str, Any]]]) -> Dict[str, Any]:
    spec, status = app["spec"], app.get("status") or {}
    policy = spec.get("syncPolicy") or {}
    automated = policy.get("automated")
    is_auto = automated is not None and automated.get("enabled") is not False
    operation, sync = status.get("operationState") or {}, status.get("sync") or {}
    sources = [{"repo_url": clean_url(s.get("repoURL")), "path": s.get("path"), "chart": s.get("chart"),
                "target_revision": s.get("targetRevision") or "HEAD", "reference_type": reference_type(s, client)}
               for s in sources_of(spec)]
    kinds = {s["reference_type"] for s in sources}
    return {
        "name": app["metadata"]["name"],
        "namespace": app["metadata"].get("namespace"),
        "project": spec.get("project") or "default",
        "destination": {k: (spec.get("destination") or {}).get(k) for k in ("server", "name", "namespace")},
        "sync_status": sync.get("status") or "Unknown",
        "health_status": (status.get("health") or {}).get("status") or "Unknown",
        "sync_mode": "automated" if is_auto else "manual",
        "automation_switched_off": automated is not None and not is_auto,
        "self_heal": is_auto and automated.get("selfHeal") is True,
        "reconcile_paused": (app["metadata"].get("annotations") or {}).get(SKIP_RECONCILE) in TRUE,
        "has_sync_window": None if windows is None else any(window_applies(w, app) for w in windows),
        "prune": is_auto and automated.get("prune") is True,
        "sync_options": policy.get("syncOptions") or [],
        "sources": sources,
        "revision_reference": "moving" if kinds & MOVING else "fixed" if kinds and kinds <= FIXED else "unresolved",
        "compared_revisions": sync.get("revisions") or [r for r in [sync.get("revision")] if r],
        # After a sync of manifests uploaded by a person, Argo CD compares with those and not with the source.
        "compared_with_local_manifests": bool(((operation.get("operation") or {}).get("sync") or {}).get("manifests")),
        "compared_at": status.get("reconciledAt"),
        "last_sync_result": operation.get("phase"),
        "last_sync_finished_at": operation.get("finishedAt"),
        "ever_synced": bool(operation or status.get("history")),
        "ignore_differences": [{new: rule[old] for old, new in DIFFERENCE_KEYS.items() if rule.get(old)}
                               for rule in spec.get("ignoreDifferences") or []],
        # Messages are left out: they can hold repository addresses and manifest text.
        "error_conditions": sorted({c.get("type") or "" for c in status.get("conditions") or []
                                    if (c.get("type") or "").endswith("Error")}),
    }


def instance_ignore_rules(settings: Optional[Dict[str, Any]]) -> Optional[List[Dict[str, Any]]]:
    """The ignoreDifferences rules that Argo CD applies to every application."""
    if settings is None:
        return None
    rules = []
    for resource, override in sorted((settings.get("resourceOverrides") or {}).items()):
        rule = yaml.safe_load((override or {}).get("ignoreDifferences") or "") or {}
        kept = {new: rule[old] for old, new in DIFFERENCE_KEYS.items() if rule.get(old)}
        if kept:
            rules.append({"resource": resource, **kept})
    return rules


def summarize(apps: List[Dict[str, Any]], max_age: Optional[int], now: datetime) -> Dict[str, Any]:
    def count(test) -> int:
        return sum(1 for a in apps if test(a))

    drifted = [a for a in apps if a["sync_status"] == "OutOfSync"]
    ages = [None if a["compared_at"] is None else (now - parse_time(a["compared_at"])).total_seconds() / 60 for a in apps]
    unknown_windows = any(a["has_sync_window"] is None for a in apps)
    known = [age for age in ages if age is not None]
    return {
        "total_applications": len(apps),
        "applications_by_sync_status": {**dict.fromkeys(SYNC_STATUSES, 0), **Counter(a["sync_status"] for a in apps)},
        "applications_not_compared_in_24_hours": sum(1 for age in ages if age is None or age > DAY_MINUTES),
        "out_of_sync_automated_applications": sum(1 for a in drifted if a["sync_mode"] == "automated"),
        "out_of_sync_manual_applications": sum(1 for a in drifted if a["sync_mode"] == "manual"),
        "applications_by_health": {**dict.fromkeys(HEALTH_STATUSES, 0), **Counter(a["health_status"] for a in apps)},
        "applications_compared_with_local_manifests": count(lambda a: a["compared_with_local_manifests"]),
        "applications_with_errors": count(lambda a: a["error_conditions"]),
        "never_compared_applications": len(ages) - len(known),
        "oldest_comparison_minutes": round(max(known), 1) if known else None,
        "max_comparison_age_minutes": max_age,
        "stale_comparison_applications": sum(1 for age in ages if age is None or age > max_age) if max_age else None,
        "automated_sync_applications": count(lambda a: a["sync_mode"] == "automated"),
        "self_heal_applications": None if unknown_windows else count(
            lambda a: a["self_heal"] and not a["reconcile_paused"] and not a["has_sync_window"]),
        "prune_applications": count(lambda a: a["prune"]),
        "reconcile_paused_applications": count(lambda a: a["reconcile_paused"]),
        "applications_with_sync_windows": None if unknown_windows else count(lambda a: a["has_sync_window"]),
        "manual_sync_applications": count(lambda a: a["sync_mode"] == "manual"),
        "automation_switched_off_applications": count(lambda a: a["automation_switched_off"]),
        "last_sync_failed_applications": count(lambda a: a["last_sync_result"] in ("Failed", "Error")),
        "never_synced_applications": count(lambda a: not a["ever_synced"]),
        "multi_source_applications": count(lambda a: len(a["sources"]) > 1),
        "applications_by_revision_reference": {**dict.fromkeys(("fixed", "moving", "unresolved"), 0),
                                               **Counter(a["revision_reference"] for a in apps)},
        "applications_ignoring_differences": count(lambda a: a["ignore_differences"]),
    }


def build(client: ArgoClient) -> Dict[str, Any]:
    max_age = positive_int("ARGOCD_MAX_COMPARISON_AGE_MINUTES")
    raw = client.applications()
    now = datetime.now(timezone.utc)
    windows = sync_windows(raw or [], client)
    # An application whose project does not exist has no windows.
    apps = None if raw is None else [application_record(a, client, windows.get(a["spec"].get("project") or "default", [])) for a in raw]
    rules = instance_ignore_rules(client.get("read settings", "/api/v1/settings"))
    summary = summarize(apps or [], max_age, now)
    summary = nulls(summary) if apps is None else summary
    if any(f["operation"] == REFS_OPERATION for f in client.api_failures):
        summary["applications_by_revision_reference"] = None
    return {"results": {"applications": apps, "instance_ignore_rules": rules},
            "summary": {**summary, "instance_ignore_rules": None if rules is None else len(rules)}}


if __name__ == "__main__":
    sys.exit(run_fetcher("argocd_application_sync.json", lambda: collect_with(build), logger))
