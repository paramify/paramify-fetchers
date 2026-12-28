#!/usr/bin/env python3
"""
DataDog Agent Hosts Retrieval

Purpose: Retrieve real-time inventory of all hosts reporting via DataDog agent.

Inherited rules (shared code; see each module):
- datadog_paging: a failure on the first page is a failure, coded 401
  auth_failed, 403 not_authorized, 429 rate_limited (after 3 retries),
  connection error or timeout target_unreachable, anything else no code. A
  failure on a later page is partial_failure: the records read are kept and the
  summary counts are null. So is a walk that ends with fewer hosts than
  total_matching reports, with no request error, counted after a host read
  twice is dropped.
- fetcher_run / failure_rules: exit 0 only for success or partial_or_empty with
  nothing failed; otherwise exit 1, with that code (if any) in the status file.
"""

import json
import logging
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

# The shared run step (fetcher_run) lives in fetchers/_lib/ — the same import
# mechanism as a category `_shared` module, one directory up.
SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
# Paging shared by the Datadog fetchers lives in the category's _shared/.
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))

from datadog_client import current_timestamp, get_base_url, get_dd_headers  # noqa: E402
from datadog_paging import (  # noqa: E402
    PagedRecords,
    PagingError,
    error_result,
    failure_result,
    paginate_offset,
    with_paging_status,
)
from fetcher_run import run_fetcher  # noqa: E402
from fetcher_status import error_text  # noqa: E402

logger = logging.getLogger("datadog_agent_hosts")

# The hosts API's documented order and identity: Datadog gives no default sort, an EC2 host
# carries `aws_id` in place of `id`, and a host with neither is known by its name.
HOST_ORDER = {"sort_field": "name", "sort_dir": "asc"}
HOST_ID_KEYS = ("id", "aws_id", "name")


def fetch_all_hosts(base_url: str, headers: Dict[str, str]) -> PagedRecords:
    """Every host, once. GET /api/v1/hosts pages with `start` and `count` (max 1000),
    sorted by name so the order holds between pages. Raises PagingError if the
    first page fails; a later failure, or a walk whose unique hosts fall short of
    `total_matching`, comes back on the returned list's `.error`."""
    return paginate_offset(
        f"{base_url}/api/v1/hosts",
        headers,
        operation="Datadog list hosts",
        page_size=1000,
        size_param="count",
        offset_param="start",
        records_key="host_list",
        total_key="total_matching",  # a walk that ends short of this count is partial_failure
        dedupe_keys=HOST_ID_KEYS,  # a host read twice counts once, so it can't hide a skipped one
        params=HOST_ORDER,
        timeout=60,
    )


def parse_gohai(gohai_str: Optional[str]) -> Dict[str, Any]:
    if not gohai_str:
        return {}
    try:
        return json.loads(gohai_str) if isinstance(gohai_str, str) else gohai_str
    except (json.JSONDecodeError, TypeError):
        return {}


def detect_cloud_provider(host: Dict[str, Any], gohai: Dict[str, Any]) -> str:
    # Prefer explicit gohai.cloud.provider when present (some agent configs set this)
    provider = gohai.get("cloud", {}).get("provider", "")
    if provider:
        return provider
    # EC2 instance IDs start with "i-" followed by hex chars
    aliases = host.get("aliases", [])
    if any(a.startswith("i-") and len(a) >= 10 for a in aliases):
        return "aws"
    # AWS internal DNS suffixes
    name = host.get("name", "")
    if ".compute.internal" in name or ".ec2.internal" in name:
        return "aws"
    # VPC ID in meta.network
    meta_network = host.get("meta", {}).get("network", {})
    if isinstance(meta_network, dict) and str(meta_network.get("network-id", "")).startswith("vpc-"):
        return "aws"
    return ""


def extract_host_fields(host: Dict[str, Any]) -> Dict[str, Any]:
    meta = host.get("meta", {})
    gohai = parse_gohai(meta.get("gohai"))
    cloud_provider = detect_cloud_provider(host, gohai)

    last_reported = host.get("last_reported_time")
    if isinstance(last_reported, (int, float)):
        last_reported = datetime.fromtimestamp(last_reported, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    return {
        "id": host.get("id"),
        "name": host.get("name"),
        "aliases": host.get("aliases", []),
        "platform": meta.get("platform"),
        "agent_version": meta.get("agent_version"),
        "cloud_provider": cloud_provider,
        "last_reported_time": last_reported,
        "up": host.get("up"),
        "is_muted": host.get("is_muted"),
        "tags_by_source": host.get("tags_by_source", {}),
    }


def get_agent_hosts() -> Dict[str, Any]:
    try:
        base_url = get_base_url()
        headers = get_dd_headers()
    except RuntimeError as e:
        return error_result(str(e), current_timestamp(), "bad_config")
    endpoint = f"{base_url}/api/v1/hosts"

    try:
        hosts = fetch_all_hosts(base_url, headers)

        if not hosts:
            return with_paging_status({
                "status": "partial_or_empty",
                "message": "No hosts found",
                "api_endpoint": endpoint,
                "record_count": 0,
                "data": [],
                "summary": {
                    "total_hosts": 0,
                    "active_hosts": 0,
                    "muted_hosts": 0,
                    "hosts_by_platform": {},
                    "hosts_by_cloud_provider": {},
                    "agent_version_distribution": {},
                },
                "retrieved_at": current_timestamp(),
            }, hosts)

        extracted = [extract_host_fields(h) for h in hosts]

        active_hosts = [h for h in extracted if h.get("up")]
        muted_hosts = [h for h in extracted if h.get("is_muted")]

        platform_counts: Dict[str, int] = dict(Counter(
            h.get("platform", "unknown") or "unknown" for h in extracted
        ))
        cloud_counts: Dict[str, int] = dict(Counter(
            h.get("cloud_provider", "unknown") or "unknown" for h in extracted
            if h.get("cloud_provider")
        ))
        version_counts: Dict[str, int] = dict(Counter(
            h.get("agent_version", "unknown") or "unknown" for h in extracted
        ))

        current_version = max(version_counts, key=lambda v: version_counts[v]) if version_counts else None
        hosts_outdated = sum(
            1 for h in extracted
            if (h.get("agent_version") or "unknown") != current_version
        ) if current_version else 0

        return with_paging_status({
            "status": "success",
            "api_endpoint": endpoint,
            "record_count": len(extracted),
            "data": extracted,
            "summary": {
                "total_hosts": len(extracted),
                "active_hosts": len(active_hosts),
                "muted_hosts": len(muted_hosts),
                "hosts_by_platform": platform_counts,
                "hosts_by_cloud_provider": cloud_counts,
                "agent_version_distribution": version_counts,
                "hosts_with_outdated_agent": hosts_outdated,
            },
            "retrieved_at": current_timestamp(),
        }, hosts)

    except PagingError as e:
        return failure_result(e, endpoint, current_timestamp())
    except Exception as e:
        return error_result(error_text(e), current_timestamp())


def main() -> int:
    return run_fetcher("datadog_agent_hosts.json", get_agent_hosts, logger)


if __name__ == "__main__":
    sys.exit(main())
