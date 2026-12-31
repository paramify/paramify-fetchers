#!/usr/bin/env python3
"""Argo CD deployment history: which revision each application deployed, when, and whether Argo CD or a person started it."""

import logging
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from argocd_client import ArgoClient, clean_url, collect_with, nulls, parse_time, sources_of  # noqa: E402
from fetcher_run import run_fetcher  # noqa: E402

logger = logging.getLogger("argocd_deployment_history")

DEFAULT_LIMIT = 10
RESULTS = ("Succeeded", "Failed", "Error", "Running", "Terminating")


def started_by(holder: Dict[str, Any]) -> Dict[str, Optional[str]]:
    who = holder.get("initiatedBy") or {}
    kind = "automated" if who.get("automated") else "user" if who.get("username") else "unknown"
    return {"trigger": kind, "user": who.get("username") if kind == "user" else None}


def seconds(start: Optional[str], end: Optional[str]) -> Optional[int]:
    return int((parse_time(end) - parse_time(start)).total_seconds()) if start and end else None


def deployments(history: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The retained deployments, oldest first. One returns to an earlier revision when an older entry deployed the same
    revisions and the entry just before it deployed others."""
    records: List[Dict[str, Any]] = []
    for entry in sorted(history, key=lambda h: h.get("id") or 0):
        revisions = entry.get("revisions") or [r for r in [entry.get("revision")] if r]
        earlier = [r["revisions"] for r in records]
        records.append({
            "id": entry.get("id"), "revisions": revisions,
            "sources": [{"repo_url": clean_url(s.get("repoURL")), "target_revision": s.get("targetRevision") or "HEAD"} for s in sources_of(entry)],
            "deployed_at": entry.get("deployedAt"), "duration_seconds": seconds(entry.get("deployStartedAt"), entry.get("deployedAt")),
            **started_by(entry),
            "returns_to_earlier_revision": bool(revisions) and revisions in earlier and earlier[-1] != revisions,
        })
    return records


def application_record(app: Dict[str, Any]) -> Dict[str, Any]:
    spec, status = app["spec"], app.get("status") or {}
    limit = spec.get("revisionHistoryLimit")
    limit = DEFAULT_LIMIT if limit is None else int(limit)
    entries, state = deployments(status.get("history") or []), status.get("operationState") or {}
    operation = state.get("operation") or {}
    sync = operation.get("sync") or {}
    return {
        "name": app["metadata"]["name"], "namespace": app["metadata"].get("namespace"), "project": spec.get("project") or "default",
        "history_limit": limit, "history_full": bool(entries) and len(entries) >= limit, "deployments": entries,
        "last_operation": {
            "result": state.get("phase"), "started_at": state.get("startedAt"), "finished_at": state.get("finishedAt"),
            "duration_seconds": seconds(state.get("startedAt"), state.get("finishedAt")), **started_by(operation),
            "self_heal": bool(sync.get("autoHealAttemptsCount")), "partial": bool(sync.get("resources")), "dry_run": bool(sync.get("dryRun")),
            "from_local_manifests": bool(sync.get("manifests")),
        } if state else None,
    }


def summarize(apps: List[Dict[str, Any]]) -> Dict[str, Any]:
    entries = [d for a in apps for d in a["deployments"]]
    operations = [a["last_operation"] for a in apps if a["last_operation"]]
    times = sorted(d["deployed_at"] for d in entries if d["deployed_at"])
    return {
        "total_applications": len(apps),
        "applications_with_history": sum(1 for a in apps if a["deployments"]),
        "applications_with_full_history": sum(1 for a in apps if a["history_full"]),
        "applications_keeping_no_history": sum(1 for a in apps if a["history_limit"] == 0),
        "deployments_retained": len(entries),
        "earliest_deployment_at": times[0] if times else None,
        "latest_deployment_at": times[-1] if times else None,
        "automated_deployments": sum(1 for d in entries if d["trigger"] == "automated"),
        "user_deployments": sum(1 for d in entries if d["trigger"] == "user"),
        "unattributed_deployments": sum(1 for d in entries if d["trigger"] == "unknown"),
        "deploying_users": len({d["user"] for d in entries if d["user"]}),
        "deployments_without_revision": sum(1 for d in entries if not d["revisions"]),
        "deployments_returning_to_earlier_revision": sum(1 for d in entries if d["returns_to_earlier_revision"]),
        "last_operations_by_result": {**dict.fromkeys(RESULTS, 0), **Counter(o["result"] for o in operations)},
        "last_operations_self_heal": sum(1 for o in operations if o["self_heal"]),
        "last_operations_partial": sum(1 for o in operations if o["partial"]),
        "last_operations_from_local_manifests": sum(1 for o in operations if o["from_local_manifests"]),
    }


def build(client: ArgoClient) -> Dict[str, Any]:
    raw = client.applications()
    apps = None if raw is None else [application_record(a) for a in raw]
    summary = summarize(apps or [])
    return {"results": {"applications": apps}, "summary": nulls(summary) if apps is None else summary}


if __name__ == "__main__":
    sys.exit(run_fetcher("argocd_deployment_history.json", lambda: collect_with(build), logger))
