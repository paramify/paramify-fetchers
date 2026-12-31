#!/usr/bin/env python3
"""What each Harbor project does with vulnerable, unsigned and replaced images."""

import logging
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from fetcher_run import run_fetcher  # noqa: E402
from harbor_client import (  # noqa: E402
    NO_PROJECTS,
    HarborClient,
    collect_with,
    connect,
    count,
    evidence,
    iso,
    list_projects,
    runs_on_schedule,
    scheduler_paused,
)

logger = logging.getLogger("harbor_project_policy")

SEVERITIES = ("critical", "high", "medium", "low", "none")
LIMITS = ("Harbor's signature rule checks that a signature is attached to the image. It does not check who signed it, "
          "and Harbor holds no key to check it with. The rules apply when an image is pulled, not to one that already runs.")


def allowlist(entry: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """The vulnerabilities that a list lets through, and until when."""
    if entry is None or "items" not in entry:
        return None
    return {"cves": sorted(i["cve_id"] for i in entry["items"] or []), "expires": iso(entry.get("expires_at"))}


def covers_all(rule: Dict[str, Any]) -> bool:
    """True for a rule on every tag of every repository."""
    tags, repositories = rule.get("tag_selectors") or [], (rule.get("scope_selectors") or {}).get("repository") or []
    return bool(tags and repositories) and all(
        s.get("pattern") == "**" and s.get("decoration") in ("matches", "repoMatches") for s in [*tags, *repositories])


def can_match(rule: Dict[str, Any]) -> bool:
    """False for a rule that is off, or that says it covers no tag or no repository."""
    parts = (rule.get("tag_selectors"), (rule.get("scope_selectors") or {}).get("repository"))
    return not rule.get("disabled") and all(parts) and not any(
        s.get("pattern") == "**" and s.get("decoration") in ("excludes", "repoExcludes") for part in parts for s in part)


def read_project(client: HarborClient, project: Dict[str, Any], paused: Optional[bool]) -> Dict[str, Any]:
    name, meta = project["name"], project["metadata"]
    on = {key: meta.get(key) == "true" for key in ("public", "auto_scan", "auto_sbom_generation", "prevent_vul",
                                                    "enable_content_trust", "enable_content_trust_cosign")}
    found = client.get_all(f"list the immutable tag rules of {name}", f"/projects/{project['project_id']}/immutabletagrules", "id",
                           needs="Tag Immutability: List")
    rules = None if found is None else [r for r in found if can_match(r)]
    scheduled: Optional[bool] = False
    retention: Optional[List[Any]] = []
    if meta.get("retention_id"):
        policy = client.get(f"read the tag retention of {name}", f"/retentions/{meta['retention_id']}", needs="Tag Retention: Read",
                            field="rules")
        retention = None if policy is None else [r.get("template") for r in policy["rules"] or [] if not r.get("disabled")]
        scheduled = None if policy is None else bool(retention) and runs_on_schedule((policy.get("trigger") or {}).get("settings"), paused)
    # Harbor uses the system list when a project does not say.
    own = meta.get("reuse_sys_cve_allowlist") == "false"
    severity = (meta.get("severity") or "").lower()
    return {
        "name": name, "public": on["public"], "proxy_cache": bool(project.get("registry_id")), "repositories": project.get("repo_count"),
        "scan_on_push": on["auto_scan"], "sbom_on_push": on["auto_sbom_generation"],
        "blocks_vulnerable_images": on["prevent_vul"],
        "blocks_from_severity": (severity if severity in SEVERITIES else "unknown") if on["prevent_vul"] else None,
        "requires_cosign_signature": on["enable_content_trust_cosign"], "requires_notation_signature": on["enable_content_trust"],
        "immutable_tag_rules": None if rules is None else len(rules),
        "every_tag_immutable": None if rules is None else any(covers_all(r) for r in rules),
        "tag_retention_rules": retention, "tag_retention_scheduled": scheduled,
        "cve_allowlist_used": "project" if own else "system",
        "cve_allowlist": allowlist(project.get("cve_allowlist")) if own else None,
    }


def summarize(projects: Optional[List[Dict[str, Any]]], listed: Dict[str, Any], system_list: Optional[Dict[str, Any]],
              paused: Optional[bool]) -> Dict[str, Any]:
    levels = [*SEVERITIES, "unknown", "not_blocking"]
    lists = None if projects is None or system_list is None else [
        system_list, *(p["cve_allowlist"] for p in projects if p["cve_allowlist_used"] == "project")]
    if lists is not None and any(entry is None for entry in lists):
        lists = None
    return {
        **listed,
        "projects_public": count(projects, lambda p: p["public"]),
        "projects_proxy_cache": count(projects, lambda p: p["proxy_cache"]),
        "projects_without_scan_on_push": count(projects, lambda p: not p["scan_on_push"]),
        "projects_not_blocking_vulnerable_images": count(projects, lambda p: not p["blocks_vulnerable_images"]),
        "projects_by_blocking_severity": None if projects is None else {
            level: sum(1 for p in projects if (p["blocks_from_severity"] or "not_blocking") == level) for level in levels},
        "system_cve_allowlist_entries": None if system_list is None else len(system_list["cves"]),
        "projects_with_own_cve_allowlist": count(projects, lambda p: p["cve_allowlist_used"] == "project"),
        "cve_allowlists_without_expiry": count(lists, lambda entry: bool(entry["cves"]) and entry["expires"] is None),
        "projects_not_requiring_signature": count(
            projects, lambda p: not (p["requires_cosign_signature"] or p["requires_notation_signature"])),
        "projects_without_immutable_tag_rule": count(
            projects, lambda p: None if p["immutable_tag_rules"] is None else p["immutable_tag_rules"] == 0),
        "projects_with_every_tag_immutable": count(projects, lambda p: p["every_tag_immutable"]),
        "scheduler_paused": paused,
        "projects_with_scheduled_tag_retention": count(projects, lambda p: p["tag_retention_scheduled"]),
    }


def read() -> Dict[str, Any]:
    client = connect()
    found, listed = list_projects(client)
    paused = scheduler_paused(client)
    projects = client.each("projects", found, lambda p: read_project(client, p, paused))
    system_list = allowlist(client.get("read the system CVE allowlist", "/system/CVEAllowlist", field="items"))
    return evidence(client, summarize(projects, listed, system_list, paused), {"system_cve_allowlist": system_list, "projects": projects}, LIMITS)


def collect() -> Dict[str, Any]:
    return collect_with(read, summarize(None, dict(NO_PROJECTS), None, None))


if __name__ == "__main__":
    sys.exit(run_fetcher("harbor_project_policy.json", collect, logger))
