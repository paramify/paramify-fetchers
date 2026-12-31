#!/usr/bin/env python3
"""Argo CD projects: which repositories, destinations and resource kinds each allows, its sync windows and roles, and which
applications sit in an unrestricted project."""

import logging
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import quote

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from argocd_client import ArgoClient, clean_url, collect_with, utc  # noqa: E402
from fetcher_run import run_fetcher  # noqa: E402

logger = logging.getLogger("argocd_project_restrictions")

# What a global project adds to the projects it matches.
INHERITED = ("sourceRepos", "destinations", "clusterResourceWhitelist", "clusterResourceBlacklist", "namespaceResourceWhitelist",
             "namespaceResourceBlacklist", "syncWindows")
WINDOW_KEYS = {"kind": "kind", "schedule": "schedule", "duration": "duration", "timeZone": "time_zone", "applications": "applications",
               "namespaces": "namespaces", "clusters": "clusters", "manualSync": "manual_sync_allowed", "andOperator": "match_all"}
ANY = frozenset({"*", "**"})
APPLICATION_FIELDS = ("applications_in_default_project", "applications_in_unrestricted_projects", "applications_with_missing_project")


def project_record(project: Dict[str, Any], global_projects: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The project's effective restrictions: its own plus those of the global projects that match it."""
    own, status = project["spec"], project.get("status") or {}
    spec = {k: [item for p in [project, *global_projects] for item in p["spec"].get(k) or []] for k in INHERITED}
    destinations = [{k: d.get(k) for k in ("server", "name", "namespace")} for d in spec["destinations"]]
    any_repo = bool(ANY.intersection(spec["sourceRepos"]))
    any_destination = any((d["server"] in ANY or d["name"] in ANY) and d["namespace"] in ANY for d in destinations)
    any_cluster_resource = any(r.get("group") in ANY and r.get("kind") in ANY and not r.get("name") for r in spec["clusterResourceWhitelist"])
    by_role = status.get("jwtTokensByRole") or {}
    orphaned = own.get("orphanedResources")
    return {
        "name": project["metadata"]["name"],
        "inherits_from": [p["metadata"]["name"] for p in global_projects],
        "source_repos": [clean_url(r) for r in spec["sourceRepos"]],
        "destinations": destinations,
        "cluster_resources_allowed": spec["clusterResourceWhitelist"],
        "cluster_resources_denied": spec["clusterResourceBlacklist"],
        "namespace_resources_allowed": spec["namespaceResourceWhitelist"],
        "namespace_resources_denied": spec["namespaceResourceBlacklist"],
        "allows_any_repository": any_repo,
        "allows_any_destination": any_destination,
        "allows_any_cluster_resource": any_cluster_resource,
        "limits_namespace_resources": bool(spec["namespaceResourceWhitelist"] or spec["namespaceResourceBlacklist"]),
        "unrestricted": any_repo and any_destination,
        "requires_signed_commits": bool(own.get("signatureKeys")),
        "orphaned_resources_monitored": orphaned is not None,
        "source_namespaces": own.get("sourceNamespaces") or [],
        "sync_windows": [{new: w.get(old) for old, new in WINDOW_KEYS.items() if w.get(old) is not None} for w in spec["syncWindows"]],
        "roles": [{"name": r.get("name"), "policies": r.get("policies") or [], "groups": r.get("groups") or [],
                   "tokens": [{"issued_at": utc(t.get("iat")), "expires_at": utc(t.get("exp"))}
                              for t in (by_role.get(r.get("name")) or {}).get("items") or r.get("jwtTokens") or []]}
                  for r in own.get("roles") or []],
    }


def summarize(projects: List[Dict[str, Any]], used: Counter) -> Dict[str, Any]:
    def count(key: str) -> int:
        return sum(1 for p in projects if p[key])

    tokens = [t for p in projects for r in p["roles"] for t in r["tokens"]]
    names = {p["name"] for p in projects}
    return {
        "total_projects": len(projects),
        "projects_allowing_any_repository": count("allows_any_repository"),
        "projects_allowing_any_destination": count("allows_any_destination"),
        "projects_allowing_any_cluster_resource": count("allows_any_cluster_resource"),
        "projects_limiting_namespace_resources": count("limits_namespace_resources"),
        "unrestricted_projects": count("unrestricted"),
        "projects_inheriting_from_global": count("inherits_from"),
        "applications_in_default_project": used["default"],
        "applications_in_unrestricted_projects": sum(used[p["name"]] for p in projects if p["unrestricted"]),
        "applications_with_missing_project": sum(n for name, n in used.items() if name not in names),
        "projects_with_sync_windows": count("sync_windows"),
        "projects_monitoring_orphaned_resources": count("orphaned_resources_monitored"),
        "projects_requiring_signed_commits": count("requires_signed_commits"),
        "project_roles": sum(len(p["roles"]) for p in projects),
        "project_role_tokens": len(tokens),
        "project_role_tokens_without_expiry": sum(1 for t in tokens if not t["expires_at"]),
    }


def read_projects(client: ArgoClient, used: Counter) -> Optional[List[Dict[str, Any]]]:
    raw = client.projects()
    if raw is None:
        return None
    # A project that applications name but the list lacks is missing (404) or hidden from this account (403).
    for name in sorted(set(used) - {p["metadata"]["name"] for p in raw}):
        if client.get(f"read project {name}", f"/api/v1/projects/{quote(name, safe='')}", "projects, get", tolerate=(404,)) is None:
            return None
    records = []
    for project in sorted(raw, key=lambda p: p["metadata"]["name"]):
        name = project["metadata"]["name"]
        body = client.get(f"read global projects of {name}", f"/api/v1/projects/{quote(name, safe='')}/globalprojects", "projects, get")
        if body is None:
            return None
        records.append(project_record(project, body.get("items") or []))
    return records


def build(client: ArgoClient) -> Dict[str, Any]:
    apps = client.applications()
    used = Counter((a["spec"].get("project") or "default") for a in apps or [])
    projects = read_projects(client, used)
    summary = summarize(projects or [], used)
    unknown = [k for k in summary if projects is None or (apps is None and k in APPLICATION_FIELDS)]
    for p in projects or []:
        p["applications"] = None if apps is None else used[p["name"]]
    return {"results": {"projects": projects}, "summary": {**summary, **dict.fromkeys(unknown)}}


if __name__ == "__main__":
    sys.exit(run_fetcher("argocd_project_restrictions.json", lambda: collect_with(build), logger))
