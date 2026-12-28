#!/usr/bin/env python3
"""
DataDog Infrastructure Agent Checks Retrieval

Purpose: Retrieve per-host agent check results to prove configuration evaluation is actively
running and passing across the fleet. Check data is sourced from meta.agent_checks on each
host record returned by GET /api/v1/hosts — no separate check endpoint is required.

Each agent_checks entry is a list: [check_name, module, instance_id, STATUS, message, _, tags]
Status values: "OK", "WARNING", "ERROR", "UNKNOWN"
"""

import json
import logging
import os
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests
from dotenv import load_dotenv

# The shared failure-reporting helper lives in fetchers/_lib/ — the same import
# mechanism as a category `_shared` module, one directory up.
SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
# Paging shared by the Datadog fetchers lives in the category's _shared/.
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))

from datadog_paging import (  # noqa: E402
    PagedRecords,
    PagingError,
    error_result,
    failure_result,
    paginate_offset,
    request_json,
    with_paging_status,
)
from fetcher_status import error_text, report_failure  # noqa: E402

logger = logging.getLogger("datadog_infra_agent_checks")

# The hosts API's documented order and identity: Datadog gives no default sort, an EC2 host
# carries `aws_id` in place of `id`, and a host with neither is known by its name.
HOST_ORDER = {"sort_field": "name", "sort_dir": "asc"}
HOST_ID_KEYS = ("id", "aws_id", "name")


def current_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_env(name: str, default: Optional[str] = None) -> str:
    value = os.environ.get(name, default)
    if value is None or value == "":
        raise RuntimeError(f"Missing required env var: {name}")
    return value


def get_dd_headers() -> Dict[str, str]:
    return {
        "Content-Type": "application/json",
        "DD-API-KEY": get_env("DATADOG_API_KEY"),
        "DD-APPLICATION-KEY": get_env("DATADOG_APP_KEY"),
    }


def get_base_url() -> str:
    return os.environ.get("DATADOG_BASE_URL", "https://api.ddog-gov.com").rstrip("/")


# Map DataDog agent check status strings to lowercase compliance-friendly names.
# "ERROR" maps to "critical" since a failed check is a critical configuration finding.
STATUS_NORMALIZE = {"OK": "ok", "WARNING": "warning", "ERROR": "critical", "UNKNOWN": "unknown"}


def get_total_hosts(base_url: str, headers: Dict[str, str]) -> int:
    """`total_matching` from a one-host page. Raises PagingError on any failure,
    so a timeout or an auth error can never read as "no hosts"."""
    operation = "Datadog count hosts"
    try:
        payload = request_json("GET", f"{base_url}/api/v1/hosts", headers, params={"count": 1})
        total = payload["total_matching"]
        if not isinstance(total, int):
            raise ValueError(f"total_matching is not an integer: {total!r}")
        return total
    except (requests.exceptions.RequestException, ValueError, KeyError, TypeError) as e:
        raise PagingError(operation, "the total-count request", 0, [], e) from e


def fetch_hosts_with_checks(base_url: str, headers: Dict[str, str]) -> List[Dict[str, Any]]:
    """Every host, once. GET /api/v1/hosts pages with `start` and `count` (max 1000),
    sorted by name so the order holds between pages. Raises PagingError if the
    count or the first page fails; a later failure, or a walk whose unique hosts
    fall short of `total_matching`, comes back on the returned list's `.error`."""
    total_matching = get_total_hosts(base_url, headers)
    if total_matching == 0:
        return PagedRecords()

    return paginate_offset(
        f"{base_url}/api/v1/hosts",
        headers,
        operation="Datadog list hosts",
        page_size=1000,
        size_param="count",
        offset_param="start",
        records_key="host_list",
        total_key="total_matching",  # a walk that ends short of this count is partial_failure
        dedupe_keys=HOST_ID_KEYS,  # a host read twice counts once, before its checks are expanded
        params=HOST_ORDER,
        timeout=60,
    )


def parse_agent_checks(host: Dict[str, Any]) -> List[Tuple[str, str, str]]:
    """Extract (check_name, status, message) tuples from meta.agent_checks.

    Each entry in agent_checks is a list:
      [check_name, module, instance_id, STATUS, message, extra, tags]
    """
    checks = host.get("meta", {}).get("agent_checks", [])
    results = []
    for entry in checks:
        if not isinstance(entry, list) or len(entry) < 4:
            continue
        check_name = entry[0] or "unknown"
        raw_status = (entry[3] or "UNKNOWN").upper()
        message = entry[4] if len(entry) > 4 else ""
        status = STATUS_NORMALIZE.get(raw_status, "unknown")
        results.append((check_name, status, str(message) if message else ""))
    return results


def get_infra_agent_checks() -> Dict[str, Any]:
    try:
        base_url = get_base_url()
        headers = get_dd_headers()
    except RuntimeError as e:
        return error_result(str(e), current_timestamp(), "bad_config")
    endpoint = f"{base_url}/api/v1/hosts"

    try:
        hosts = fetch_hosts_with_checks(base_url, headers)

        if not hosts:
            return with_paging_status({
                "status": "partial_or_empty",
                "message": "No hosts found",
                "api_endpoint": endpoint,
                "record_count": 0,
                "data": [],
                "summary": {
                    "total_check_runs": 0,
                    "checks_by_status": {},
                    "unique_check_names": 0,
                    "hosts_with_critical_checks": 0,
                    "hosts_with_warning_checks": 0,
                    "checks_by_name": {},
                },
                "retrieved_at": current_timestamp(),
            }, hosts)

        all_check_records = []
        checks_by_name: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
        critical_hosts: set = set()
        warning_hosts: set = set()
        status_counter: Counter = Counter()

        for host in hosts:
            host_name = host.get("name", "unknown")
            check_tuples = parse_agent_checks(host)
            for check_name, status, message in check_tuples:
                all_check_records.append({
                    "check_name": check_name,
                    "host_name": host_name,
                    "status": status,
                    "message": message if message else None,
                })
                checks_by_name[check_name][status] += 1
                status_counter[status] += 1
                if status == "critical":
                    critical_hosts.add(host_name)
                elif status == "warning":
                    warning_hosts.add(host_name)

        checks_by_name_final = {k: dict(v) for k, v in checks_by_name.items()}

        if not all_check_records:
            return with_paging_status({
                "status": "partial_or_empty",
                "message": "Hosts found but no agent_checks data returned",
                "api_endpoint": endpoint,
                "record_count": 0,
                "data": [],
                "summary": {
                    "total_check_runs": 0,
                    "checks_by_status": {},
                    "unique_check_names": 0,
                    "hosts_with_critical_checks": 0,
                    "hosts_with_warning_checks": 0,
                    "checks_by_name": {},
                },
                "retrieved_at": current_timestamp(),
            }, hosts)

        return with_paging_status({
            "status": "success",
            "api_endpoint": endpoint,
            "record_count": len(all_check_records),
            "data": all_check_records,
            "summary": {
                "total_check_runs": len(all_check_records),
                "checks_by_status": dict(status_counter),
                "unique_check_names": len(checks_by_name_final),
                "hosts_with_critical_checks": len(critical_hosts),
                "hosts_with_warning_checks": len(warning_hosts),
                "checks_by_name": checks_by_name_final,
            },
            "retrieved_at": current_timestamp(),
        }, hosts)

    except PagingError as e:
        return failure_result(e, endpoint, current_timestamp())
    except Exception as e:
        return error_result(error_text(e), current_timestamp())


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    output_dir.mkdir(parents=True, exist_ok=True)

    result = get_infra_agent_checks()

    output_json = output_dir / "datadog_infra_agent_checks.json"
    with open(output_json, "w") as f:
        json.dump(result, f, indent=2, default=str)

    logger.info("Evidence saved to %s", output_json)

    # Last line on stderr wins: the runner reads its tail into the envelope's metadata.error.
    if result.get("status") not in {"success", "partial_or_empty"}:
        reason = result.get("message", "unknown error")
        report_failure(reason, result.get("error_code"))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
