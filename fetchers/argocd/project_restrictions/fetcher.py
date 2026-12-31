#!/usr/bin/env python3
"""Argo CD projects: which repositories, destinations and resource kinds each allows, its sync windows and roles, and which
applications sit in an unrestricted project."""

import logging
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import quote

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from argocd_client import ArgoClient, clean_url, collect_with, glob_match, utc  # noqa: E402
from fetcher_run import run_fetcher  # noqa: E402

logger = logging.getLogger("argocd_project_restrictions")

# What a global project adds to the projects it matches.
INHERITED = ("sourceRepos", "destinations", "clusterResourceWhitelist", "clusterResourceBlacklist", "namespaceResourceWhitelist",
             "namespaceResourceBlacklist", "syncWindows")
WINDOW_KEYS = {"kind": "kind", "schedule": "schedule", "duration": "duration", "timeZone": "time_zone", "applications": "applications",
               "namespaces": "namespaces", "clusters": "clusters", "manualSync": "manual_sync_allowed", "andOperator": "match_all"}
ANY = frozenset({"*", "**"})
# Names that nobody uses. A pattern that lets them in lets in everything, or everything with that scheme.
NOBODY = "zz-nobody"
ANY_REPOSITORY = tuple(f"{start}{NOBODY}.invalid/{NOBODY}/{NOBODY}" for start in ("https://", "http://", "git@", "oci://"))
ANY_SERVER = tuple(f"{scheme}://{NOBODY}.invalid:6443" for scheme in ("https", "http"))
APPLICATION_FIELDS = ("applications_in_default_project", "applications_in_unrestricted_projects", "applications_with_missing_project")


def allows(pattern: Optional[str], value: str, separator: str = "") -> bool:
    """One entry of a project's list. `!x` allows everything except x."""
    pattern = pattern or ""
    if pattern.startswith("!"):
        return not glob_match(pattern[1:], value, separator)
    return pattern == "*" or glob_match(pattern, value, separator)


def git_url(url: str) -> str:
    """The form in which Argo CD compares repositories: lower case, without .git, and git@host/path for SSH."""
    url = re.sub(r"^([^/@:]+@[^/:]+):", r"\1/", url.strip().lower().removeprefix("ssh://"))
    return url.removesuffix(".git")


def permits_repository(patterns: List[str], url: str) -> bool:
    """Any entry may allow it, and every `!` entry must."""
    found = [(p.startswith("!"), allows("!" + git_url(p[1:]) if p.startswith("!") else git_url(p), git_url(url), "/")) for p in patterns]
    return any(hit for _, hit in found) and all(hit for deny, hit in found if deny)


def permits_destination(destinations: List[Dict[str, Any]], server: str, name: str, namespace: str) -> bool:
    found = False
    for d in destinations:
        in_namespace = allows(d["namespace"], namespace)
        clusters = [(d["server"] or "", allows(d["server"], server)), (d["name"] or "", allows(d["name"], name))]
        on_cluster = any(hit for _, hit in clusters)
        if in_namespace and any(p.startswith("!") and not hit for p, hit in clusters):
            return False
        if not in_namespace and (d["namespace"] or "").startswith("!") and on_cluster:
            return False
        found = found or (in_namespace and on_cluster)
    return found


def signature_policies(spec: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The signature policies in force: sourceIntegrity.git if it is set, else signatureKeys for every repository."""
    git = (spec.get("sourceIntegrity") or {}).get("git")
    if git is not None:
        return [{"repos": [r.get("url") or "" for r in p.get("repos") or []], "mode": (p.get("gpg") or {}).get("mode")}
                for p in git.get("policies") or []]
    return [{"repos": ["*"], "mode": "head"}] if spec.get("signatureKeys") else []


def signature_checked(policies: List[Dict[str, Any]], url: str) -> bool:
    """Whether exactly one policy is for the repository, and it checks signatures. With two, Argo CD refuses every sync."""
    modes = [p["mode"] for p in policies if any(glob_match(r, url) for r in p["repos"] if not r.startswith("!"))
             and not any(glob_match(r[1:], url) for r in p["repos"] if r.startswith("!"))]
    return len(modes) == 1 and modes[0] in ("head", "strict")


def all_signatures_checked(policies: List[Dict[str, Any]], source_repos: List[str]) -> bool:
    """Tried on one repository for each pattern the project allows, and for each one that a policy names."""
    def example(pattern: str) -> str:
        return re.sub(r"\*+", NOBODY, pattern.removeprefix("!"))

    allowed = [example(r) for r in source_repos if not r.startswith("!")]
    named = [example(r) for p in policies for r in p["repos"]]
    return bool(allowed) and all(signature_checked(policies, url) for url in
                                 allowed + [url for url in named if permits_repository(source_repos, url)])


def project_record(project: Dict[str, Any], global_projects: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The project's effective restrictions: its own plus those of the global projects that match it."""
    own, status = project["spec"], project.get("status") or {}
    spec = {k: [item for p in [project, *global_projects] for item in p["spec"].get(k) or []] for k in INHERITED}
    destinations = [{k: d.get(k) for k in ("server", "name", "namespace")} for d in spec["destinations"]]
    any_repo = any(permits_repository(spec["sourceRepos"], url) for url in ANY_REPOSITORY)
    any_destination = any(permits_destination(destinations, server, NOBODY, NOBODY) for server in ANY_SERVER)
    any_cluster_resource = any(r.get("group") in ANY and r.get("kind") in ANY and not r.get("name") for r in spec["clusterResourceWhitelist"])
    any_namespace_resource = any(r.get("group") in ANY and r.get("kind") in ANY for r in spec["namespaceResourceWhitelist"])
    signatures = signature_policies(own)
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
        "limits_namespace_resources": bool(
            spec["namespaceResourceBlacklist"] or (spec["namespaceResourceWhitelist"] and not any_namespace_resource)),
        "unrestricted": any_repo and any_destination,
        "signature_policies": [{"repos": [clean_url(r) for r in p["repos"]], "mode": p["mode"]} for p in signatures],
        "checks_signatures_for_every_repository": all_signatures_checked(signatures, spec["sourceRepos"]),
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
        "projects_checking_signatures_for_every_repository": count("checks_signatures_for_every_repository"),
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
        inherited = client.global_projects(name)
        if inherited is None:
            return None
        records.append(project_record(project, inherited))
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
