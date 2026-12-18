#!/usr/bin/env python3
"""SentinelOne sites with their license, retention settings and groups."""

import json
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

import requests
from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))

from fetcher_status import report_failure  # noqa: E402

logger = logging.getLogger("sentinelone_sites")

PAGE_SIZE = 100
CODES = {401: "auth_failed", 403: "not_authorized", 429: "rate_limited"}

# Allowlists: both endpoints return a registrationToken, which can enroll an agent.
SITE_FIELDS = (
    "id", "name", "description", "accountId", "accountName", "state", "isDefault", "siteType", "sku",
    "healthStatus", "activeLicenses", "totalLicenses", "unlimitedLicenses", "expiration",
    "unlimitedExpiration", "inheritAccountExpiration", "createdAt", "updatedAt",
)
GROUP_FIELDS = (
    "id", "name", "description", "siteId", "type", "isDefault", "inherits", "totalAgents", "rank",
    "filterName", "createdAt", "updatedAt",
)


class CollectionError(Exception):
    def __init__(self, operation: str, kind: str, message: str, code: str):
        super().__init__(message)
        self.code = code
        self.entry = {"operation": operation, "type": kind, "message": message}


def get_page(url: str, token: str, params: Dict[str, Any], operation: str) -> Dict[str, Any]:
    headers = {"Accept": "application/json", "Authorization": f"ApiToken {token}"}
    try:
        response = requests.get(url, headers=headers, params=params, timeout=30)
    except requests.exceptions.RequestException as e:
        # requests quotes a malformed header in its message, so str(e) could hold the token.
        raise CollectionError(operation, type(e).__name__, "the request did not complete", "target_unreachable") from None
    if response.status_code != 200:
        status = response.status_code
        raise CollectionError(operation, "HTTPError", f"HTTP {status}", CODES.get(status, "target_unreachable"))
    try:
        body = response.json()
    except ValueError:
        body = None
    if not isinstance(body, dict) or body.get("errors"):
        raise CollectionError(operation, "UnexpectedResponse", "the response is not a SentinelOne result", "internal_error")
    return body


def fetch_all(api_url: str, token: str, resource: str) -> List[Dict[str, Any]]:
    """Every record of `resource`, or CollectionError if the list is not complete."""
    operation = f"GET /web/api/v2.1/{resource}"

    def fail(message: str) -> CollectionError:
        return CollectionError(operation, "IncompleteResponse", message, "internal_error")

    records: Dict[str, Dict[str, Any]] = {}
    cursors = set()
    params: Dict[str, Any] = {"limit": PAGE_SIZE}
    while True:
        body = get_page(f"{api_url}/web/api/v2.1/{resource}", token, params, operation)
        data = body.get("data")
        # /sites nests its list beside the license totals; /groups returns the list itself.
        page = data.get("sites") if resource == "sites" and isinstance(data, dict) else data
        pagination = body.get("pagination")
        if not isinstance(page, list) or not isinstance(pagination, dict):
            raise fail("the response has no record list or no pagination")
        for record in page:
            if not isinstance(record, dict) or not record.get("id"):
                raise fail("a record has no id")
            records[str(record["id"])] = record

        cursor = pagination.get("nextCursor")
        if not cursor:
            total = pagination.get("totalItems")
            if total != len(records):
                raise fail(f"SentinelOne reports {total} records but returned {len(records)}")
            return list(records.values())
        if cursor in cursors:
            raise fail("the page cursor repeated")
        cursors.add(cursor)
        params = {"limit": PAGE_SIZE, "cursor": cursor}


def license_details(site: Dict[str, Any]) -> Dict[str, Any]:
    licenses = site.get("licenses") or {}
    return {
        "bundles": [b.get("displayName") or b.get("name") for b in licenses.get("bundles") or []],
        "modules": [m.get("displayName") or m.get("name") for m in licenses.get("modules") or []],
        "settings": {s["groupName"]: s.get("setting") for s in licenses.get("settings") or [] if s.get("groupName")},
    }


def summarize(sites: List[Dict[str, Any]], groups: List[Dict[str, Any]], complete: bool) -> Dict[str, Any]:
    site_ids = {s["id"] for s in sites}
    active = [s for s in sites if s["state"] == "active"]
    # The API writes every time as ISO 8601 in UTC, so the earliest sorts first.
    expirations = [s["expiration"] for s in active if s["expiration"] and not s["unlimitedExpiration"]]
    summary = {
        "total_sites": len(sites),
        "active_sites": len(active),
        "next_license_expiration": min(expirations, default=None),
        "total_groups": len(groups),
        "groups_inheriting_policy": sum(g["inherits"] is True for g in groups),
        "groups_overriding_policy": sum(g["inherits"] is False for g in groups),
        "groups_policy_unknown": sum(not isinstance(g["inherits"], bool) for g in groups),
        "groups_without_listed_site": sum(g["siteId"] not in site_ids for g in groups),
        "total_agents": sum(g["totalAgents"] or 0 for g in groups),
    }
    return summary if complete else dict.fromkeys(summary)


def collect(api_url: str, token: str) -> Tuple[Dict[str, Any], List[CollectionError]]:
    raw: Dict[str, List[Dict[str, Any]]] = {"sites": [], "groups": []}
    failures: List[CollectionError] = []
    for resource in raw:
        try:
            raw[resource] = fetch_all(api_url, token, resource)
            # Every account has a default site, so none means the token can't see them.
            if resource == "sites" and not raw[resource]:
                raise CollectionError("GET /web/api/v2.1/sites", "NoSites", "the token can see no sites", "not_authorized")
        except CollectionError as e:
            failures.append(e)

    groups = [{k: g.get(k) for k in GROUP_FIELDS} for g in raw["groups"]]
    sites = [{**{k: s.get(k) for k in SITE_FIELDS}, "licenses": license_details(s)} for s in raw["sites"]]
    summary = summarize(sites, groups, complete=not failures)
    site_ids = {s["id"] for s in sites}
    for site in sites:
        site["groups"] = [g for g in groups if g["siteId"] == site["id"]]

    evidence = {
        "collected_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "api_url": api_url,
        "metadata": {"partial_failure": bool(failures), "api_failures": [f.entry for f in failures]},
        "summary": summary,
        "sites": sites,
        "groups_without_listed_site": [g for g in groups if g["siteId"] not in site_ids],
    }
    return evidence, failures


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()
    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    output_dir.mkdir(parents=True, exist_ok=True)

    api_url = os.environ.get("SENTINELONE_API_URL", "").strip().rstrip("/")
    token = os.environ.get("SENTINELONE_API_TOKEN", "").strip()
    missing = [n for n, v in (("SENTINELONE_API_URL", api_url), ("SENTINELONE_API_TOKEN", token)) if not v]
    if missing:
        report_failure(f"Missing required env var: {', '.join(missing)}", "bad_config")
        return 1

    evidence, failures = collect(api_url, token)
    output_path = output_dir / "sentinelone_sites.json"
    output_path.write_text(json.dumps(evidence, indent=2))
    logger.info("Evidence saved to %s", output_path)

    if failures:
        reason = "; ".join(f"{f.entry['operation']}: {f.entry['message']}" for f in failures)
        report_failure(f"SentinelOne collection failed: {reason}", failures[0].code)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
