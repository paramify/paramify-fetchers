#!/usr/bin/env python3
"""Which images in Harbor were scanned for vulnerabilities, when, and with what database."""

import logging
import sys
from datetime import timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from fetcher_run import run_fetcher  # noqa: E402
from harbor_client import (  # noqa: E402
    NO_PROJECTS,
    HarborClient,
    age_of,
    collect_with,
    connect,
    count,
    evidence,
    int_setting,
    list_projects,
    runs_on_schedule,
    scheduler_paused,
)

logger = logging.getLogger("harbor_scan_coverage")

MAX_AGE_ENV = "HARBOR_MAX_SCAN_AGE_DAYS"
SEVERITIES = ("critical", "high", "medium", "low", "none", "unknown")
RUNNING = ("Pending", "Scheduled", "Running")
DATABASE_DATE = "harbor.scanner-adapter/vulnerability-database-updated-at"
SCANNER = "Scanner: List and Read"
LIMITS = ("A scan with no findings does not prove that the scanner knows the software in the image. The database date is the "
          "scanner's current one, not the one of each scan. Harbor's last pull date is not used, because a scan also sets it.")


def scan_of(image: Dict[str, Any]) -> Dict[str, Any]:
    """The state of an image's newest scan. Harbor keeps one overview for each report format."""
    overviews = list((image.get("scan_overview") or {}).values())
    if not overviews:
        return {"scan_state": "never_scanned", "scanned_at": None, "scanner": None, "severity": None}
    newest = max(overviews, key=lambda o: o.get("start_time") or "")
    status = newest.get("scan_status")
    if status == "Success":
        # For a multi-platform image Harbor says Success when any one platform was scanned; only the percentage shows the rest.
        state = "scanned" if newest.get("complete_percent") == 100 else "incomplete"
    else:
        state = "running" if status in RUNNING else "failed"
    # Harbor gives the earliest start and the latest end of the platforms, so only the start shows an old scan of one of them.
    done, scanner = status == "Success", newest.get("scanner") or {}
    severity = (newest.get("severity") or "").lower()
    return {"scan_state": state, "scanned_at": newest.get("start_time") if done else None,
            "scanner": f"{scanner.get('name')} {scanner.get('version')}" if scanner else None,
            "severity": (severity if severity in SEVERITIES else "unknown") if done else None}


def read_images(client: HarborClient, project: Dict[str, Any], max_age: Optional[int]) -> Optional[List[Dict[str, Any]]]:
    artifacts = client.get_all(f"list the images of {project['name']}", f"/projects/{project['project_id']}/artifacts", "id",
                               {"with_tag": "true", "with_scan_overview": "true", "with_accessory": "true"}, needs="Artifact: List")
    if artifacts is None:
        return None
    records = []
    for artifact in artifacts:
        image = artifact.get("type") == "IMAGE"
        scan = scan_of(artifact) if image else {}
        age = age_of(scan.get("scanned_at"))
        records.append({
            "project": project["name"], "repository": artifact.get("repository_name"), "digest": artifact.get("digest"),
            "tags": sorted(t["name"] for t in artifact.get("tags") or []), "type": artifact.get("type"), "pushed": artifact.get("push_time"),
            "image": image, **scan,
            **({"days_since_scan": age.days if age is not None else None,
                "older_than_max_age": age > timedelta(days=max_age) if max_age and age is not None else None,
                "signature_attached": any(str(a.get("type")).startswith("signature.") for a in artifact.get("accessories") or [])} if image else {}),
        })
    return records


def read_scanners(client: HarborClient) -> Optional[List[Dict[str, Any]]]:
    def read_scanner(scanner: Dict[str, Any]) -> Dict[str, Any]:
        metadata = client.get(f"read the scanner {scanner.get('name')}", f"/scanners/{scanner['uuid']}/metadata", needs=SCANNER, field="scanner")
        updated = ((metadata or {}).get("properties") or {}).get(DATABASE_DATE)
        age = age_of(updated)
        if metadata and age is None:
            client.unavailable[f"read the database date of {scanner.get('name')}"] = "the scanner gives no date, or one that cannot be read"
        return {"name": scanner.get("name"), "default": scanner.get("is_default") is True, "version": ((metadata or {}).get("scanner") or {}).get("version"),
                "database_updated": updated, "days_since_database_update": age.days if age is not None else None}
    found = client.get_all("list scanners", "/scanners", "uuid", needs=SCANNER)
    return client.each("scanners", None if found is None else [s for s in found if not s.get("disabled")], read_scanner)


def summarize(listed: Dict[str, Any], artifacts: Optional[List[Dict[str, Any]]], scanners: Optional[List[Dict[str, Any]]],
              rescan: Optional[Dict[str, Any]], paused: Optional[bool], max_age: Optional[int]) -> Dict[str, Any]:
    images = None if artifacts is None else [a for a in artifacts if a["image"]]
    finished = None if images is None else [i for i in images if i["scan_state"] in ("scanned", "incomplete")]
    ages = None if finished is None else [i["days_since_scan"] for i in finished]
    default = next((s for s in scanners or [] if s["default"]), {})

    def state(name: str) -> Optional[int]:
        return count(images, lambda i: i["scan_state"] == name)

    return {
        **listed,
        "images": count(images, lambda i: True),
        "other_artifacts": count(artifacts, lambda a: not a["image"]),
        "images_scanned": state("scanned"),
        "images_never_scanned": state("never_scanned"),
        "images_scan_failed": state("failed"),
        "images_scan_incomplete": state("incomplete"),
        "images_scan_running": state("running"),
        "max_scan_age_days": max_age,
        "images_scanned_before_max_age": count(finished, lambda i: i["older_than_max_age"]) if max_age else None,
        "oldest_scan_days": None if ages is None or None in ages else max(ages, default=None),
        "images_by_severity": None if images is None else {
            s: sum(1 for i in images if i["scan_state"] == "scanned" and i["severity"] == s) for s in SEVERITIES},
        "scanners_enabled": count(scanners, lambda s: True),
        "default_scanner": f"{default['name']} {default['version']}" if default.get("version") else None,
        "days_since_database_update": default.get("days_since_database_update"),
        "scheduler_paused": paused,
        # Without a default scanner the schedule still starts, and Harbor then refuses to scan each image.
        "scheduled_rescan": None if rescan is None or scanners is None else bool(default) and runs_on_schedule(
            rescan.get("schedule"), paused),
        "images_with_signature": count(images, lambda i: i["signature_attached"]),
        "images_without_signature": count(images, lambda i: not i["signature_attached"]),
    }


def read() -> Dict[str, Any]:
    max_age = int_setting(MAX_AGE_ENV)
    client = connect()
    projects, listed = list_projects(client)
    found = client.each("projects", projects, lambda p: read_images(client, p, max_age))
    artifacts = None if found is None or any(f is None for f in found) else [a for f in found for a in f]
    scanners = read_scanners(client)
    rescan = client.get("read the schedule for scanning everything", "/system/scanAll/schedule", needs="Scan All: Read")
    return evidence(client, summarize(listed, artifacts, scanners, rescan, scheduler_paused(client), max_age), {
        "scanners": scanners, "rescan_schedule": (rescan or {}).get("schedule"), "artifacts": artifacts}, LIMITS)


def collect() -> Dict[str, Any]:
    return collect_with(read, summarize(dict(NO_PROJECTS), None, None, None, None, None))


if __name__ == "__main__":
    sys.exit(run_fetcher("harbor_scan_coverage.json", collect, logger))
