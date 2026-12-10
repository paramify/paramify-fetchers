#!/usr/bin/env python3
"""
Wiz Scan Coverage

Lists every cloud account (AWS account, Azure subscription, GCP project) Wiz
knows about, with its connection status and last scan time, plus the Wiz
connectors that feed them.

Why this fetcher exists: every other Wiz fetcher reports what Wiz *found*. A
clean vulnerability or configuration summary is only meaningful if Wiz is
actually connected to, and recently scanning, every account in the boundary.
This is the evidence for that "ongoing basis" claim.

Speaks to KSI-PIY-GIV (inventory) and KSI-CNA-EIS (persistent automated
assessment). It reports coverage; it does not decide whether coverage is
complete, because only the customer knows which accounts are in the boundary.
"""

import fnmatch
import logging
import os
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))

from wiz_client import (  # type: ignore  # noqa: E402
    WizClient,
    age_days,
    collect_guarded,
    env_int,
    evidence,
    run_fetcher,
)

logger = logging.getLogger("wiz_scan_coverage")

EXPECTED_ENV = "WIZ_EXPECTED_CONNECTORS"
# The connector statuses that count as healthy. The same allowlist the Wiz connector validators read.
HEALTHY_CONNECTOR_STATUSES = ("CONNECTED", "INITIAL_SCANNING")

ACCOUNTS_QUERY = """
query WizCloudAccounts($first: Int, $after: String) {
  cloudAccounts(first: $first, after: $after) {
    nodes { id name cloudProvider status lastScannedAt resourceCount virtualMachineCount containerCount }
    pageInfo { hasNextPage endCursor }
  }
}
"""

CONNECTORS_QUERY = """
query WizConnectors($first: Int, $after: String) {
  connectors(first: $first, after: $after) {
    nodes { id name enabled status }
    pageInfo { hasNextPage endCursor }
  }
}
"""


HEALTH_QUERY = """
query WizSystemHealthIssues {
  systemHealthIssues(first: 1) { totalCount }
}
"""


def expected_connector_patterns(raw: Optional[str]) -> Optional[List[str]]:
    """Comma-separated connector name globs from the setting; None when it is unset or blank."""
    patterns = [p.strip() for p in (raw or "").split(",") if p.strip()]
    return patterns or None


def expected_connectors(patterns: Optional[List[str]], connectors: Optional[List[Dict[str, Any]]]) -> Dict[str, Any]:
    """Which expected connectors have no enabled, healthy connector matching them.

    A pattern is a case-insensitive glob on the connector name. It is satisfied only by a connector that is
    enabled and in a healthy status, so an expected connector that is disabled or in ERROR counts as missing,
    exactly like one that was removed or renamed. Every field is null while the setting is unset, and the
    missing fields are null when the connectors were not read, so a failed read never reads as "none missing".
    """
    if patterns is None:
        return {"expected_connectors": None, "expected_connectors_missing": None,
                "expected_connectors_missing_patterns": None}
    if connectors is None:
        return {"expected_connectors": patterns, "expected_connectors_missing": None,
                "expected_connectors_missing_patterns": None}
    healthy = [(c.get("name") or "").lower() for c in connectors
               if c.get("enabled") is True and (c.get("status") or "").upper() in HEALTHY_CONNECTOR_STATUSES]
    missing = [p for p in patterns if not any(fnmatch.fnmatchcase(name, p.lower()) for name in healthy)]
    return {"expected_connectors": patterns, "expected_connectors_missing": len(missing),
            "expected_connectors_missing_patterns": missing}


def summarize(accounts: List[Dict[str, Any]], connectors: Optional[List[Dict[str, Any]]],
              stale_days: int, now: Optional[datetime] = None,
              expected: Optional[List[str]] = None, connectors_read: bool = True) -> Dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    rows = []
    for a in accounts:
        age = age_days(a.get("lastScannedAt"), now)
        rows.append({
            "id": a.get("id"),
            "name": a.get("name"),
            "cloud_provider": a.get("cloudProvider"),
            "status": a.get("status"),
            "last_scanned_at": a.get("lastScannedAt"),
            "days_since_last_scan": age,
            "resource_count": a.get("resourceCount"),
            "virtual_machine_count": a.get("virtualMachineCount"),
            "container_count": a.get("containerCount"),
        })

    not_connected = [r for r in rows if (r["status"] or "").upper() != "CONNECTED"]
    never_scanned = [r for r in rows if r["days_since_last_scan"] is None]
    stale = [r for r in rows if r["days_since_last_scan"] is not None and r["days_since_last_scan"] > stale_days]
    ages = [r["days_since_last_scan"] for r in rows if r["days_since_last_scan"] is not None]

    analysis: Dict[str, Any] = {
        "cloud_account_count": len(rows),
        "by_cloud_provider": dict(Counter(r["cloud_provider"] or "unknown" for r in rows)),
        "by_status": dict(Counter(r["status"] or "unknown" for r in rows)),
        "not_connected_count": len(not_connected),
        "not_connected_accounts": [{"name": r["name"], "status": r["status"]} for r in not_connected],
        "stale_scan_threshold_days": stale_days,
        "stale_scan_count": len(stale),
        "stale_scan_accounts": [{"name": r["name"], "last_scanned_at": r["last_scanned_at"]} for r in stale],
        "never_scanned_count": len(never_scanned),
        "max_days_since_last_scan": max(ages) if ages else None,
        "total_resources": sum(r["resource_count"] or 0 for r in rows),
        "total_virtual_machines": sum(r["virtual_machine_count"] or 0 for r in rows),
        "total_containers": sum(r["container_count"] or 0 for r in rows),
        "boundary_note": "Compare cloud_account_count and names against the authorization boundary; "
                         "an account missing here is not being scanned by Wiz.",
    }
    if connectors is not None:
        analysis["connector_count"] = len(connectors)
        analysis["connectors_by_status"] = dict(Counter(c.get("status") or "unknown" for c in connectors))
        disabled = [c.get("name") for c in connectors if c.get("enabled") is False]
        analysis["connectors_disabled_count"] = len(disabled)
        analysis["connectors_disabled"] = disabled
    analysis.update(expected_connectors(expected, connectors if connectors_read else None))
    return {"accounts": rows, "analysis": analysis}


def body(client: WizClient) -> Dict[str, Any]:
    stale_days = env_int("WIZ_STALE_SCAN_DAYS", 7)
    accounts = client.paginate("cloudAccounts", ACCOUNTS_QUERY, "cloudAccounts")
    raw_connectors = client.paginate("connectors", CONNECTORS_QUERY, "connectors")
    connectors = [{"id": c.get("id"), "name": c.get("name"), "enabled": c.get("enabled"),
                   "status": c.get("status")} for c in raw_connectors]
    # A connectors read that failed (or was cut short) is not a connector list: the expected-connector check
    # reports null rather than counting every expected connector as missing, or none.
    connectors_read = not any(f.get("operation") == "connectors" for f in client.api_failures)
    result = summarize(accounts, connectors, stale_days,
                       expected=expected_connector_patterns(os.environ.get(EXPECTED_ENV)),
                       connectors_read=connectors_read)
    # System health issues are Wiz's own "your scanning is degraded" signals
    # (missing permissions, failed scans). Only the count is taken here.
    health = client.graphql("systemHealthIssues", HEALTH_QUERY)
    if health is not None:
        result["analysis"]["system_health_issue_count"] = (health.get("systemHealthIssues") or {}).get("totalCount")
    return evidence(
        client=client,
        operations=["cloudAccounts", "connectors", "systemHealthIssues"],
        records=result["accounts"],
        analysis=result["analysis"],
        empty_message="Wiz returned no cloud accounts. Either no cloud is connected to this tenant, "
                      "or the service account cannot see them (check read:cloud_accounts and project scope).",
        connectors=connectors,
    )


collect = collect_guarded(body)

if __name__ == "__main__":
    sys.exit(run_fetcher(collect, "wiz_scan_coverage.json", logger))
