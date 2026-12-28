#!/usr/bin/env python3
"""SentinelOne audit activities, alert status changes, analyst verdicts, and unresolved alert aging."""

import json
import logging
import os
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests
from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))

from fetcher_status import report_failure  # noqa: E402

logger = logging.getLogger("sentinelone_activities")

API = "/web/api/v2.1"
PAGE_SIZE = 100
REQUEST_TIMEOUT = 60
DEFAULT_REVIEW_WINDOW_DAYS = 7
CODES = {401: "auth_failed", 403: "not_authorized", 429: "rate_limited"}

FEDRAMP_ACTIVITY_TYPE_IDS = [
    5125, 5232, 4112, 7803, 104, 111, 5040, 5041, 5042,
    7700, 7800, 7853, 7881, 70, 77, 5044, 3750, 3752,
    5228, 65, 153, 1025, 5027, 7834, 7854, 13029,
]

ALERT_STATUS_CHANGE_TYPES = {
    2028: "Threat Incident Status Changed",
    6054: "Mobile Incident Status Changed",
    22001: "Incident status changed",
}

ANALYST_VERDICT_TYPES = {
    2030: "Analyst Verdict Changes",
    6055: "Mobile Incident Analyst Verdict Changed",
    22002: "Incident analyst verdict changed",
}

ALL_ACTIVITY_TYPE_IDS = list(
    dict.fromkeys([*FEDRAMP_ACTIVITY_TYPE_IDS, *ALERT_STATUS_CHANGE_TYPES, *ANALYST_VERDICT_TYPES])
)


def get_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"Missing required env var: {name}")
    return value


def parse_review_window_days() -> int:
    raw = os.environ.get("SENTINELONE_REVIEW_WINDOW_DAYS", "").strip()
    if not raw:
        return DEFAULT_REVIEW_WINDOW_DAYS
    try:
        days = int(raw)
    except ValueError:
        raise RuntimeError(f"SENTINELONE_REVIEW_WINDOW_DAYS must be a positive integer, got {raw!r}") from None
    if days <= 0:
        raise RuntimeError(f"SENTINELONE_REVIEW_WINDOW_DAYS must be a positive integer, got {days}")
    return days


def parse_iso_timestamp(value: Optional[str]) -> Optional[datetime]:
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def http_get(url: str, headers: Dict[str, str], params: Optional[Dict[str, Any]] = None) -> requests.Response:
    return requests.get(url, headers=headers, params=params, timeout=REQUEST_TIMEOUT)


def fetch_paginated(
    base_url: str,
    path: str,
    headers: Dict[str, str],
    api_failures: List[Dict[str, Any]],
    extra_params: Optional[Dict[str, Any]] = None,
) -> Tuple[List[Dict[str, Any]], bool, Optional[str]]:
    """Fetch every page of a SentinelOne v2.1 endpoint. Returns (records, ok, failure_code)."""
    all_records: List[Dict[str, Any]] = []
    seen_cursors = set()
    cursor: Optional[str] = None
    endpoint = f"{base_url}{API}/{path}"
    operation = f"GET {API}/{path}"

    while True:
        params: Dict[str, Any] = {"limit": PAGE_SIZE}
        if extra_params:
            params.update(extra_params)
        if cursor is not None:
            params["cursor"] = cursor
        try:
            response = http_get(endpoint, headers=headers, params=params)
        except requests.exceptions.RequestException as e:
            # Avoid str(e) in case a malformed header echoed the ApiToken.
            api_failures.append({"operation": operation, "type": type(e).__name__, "message": "the request did not complete"})
            return all_records, False, "target_unreachable"

        if response.status_code != 200:
            # Any other 4xx is a request SentinelOne rejected, not an outage.
            rejected = 400 <= response.status_code < 500
            code = CODES.get(response.status_code, "internal_error" if rejected else "target_unreachable")
            api_failures.append({"operation": operation, "type": "HTTPError", "message": f"HTTP {response.status_code}"})
            return all_records, False, code

        try:
            payload = response.json()
        except ValueError:
            payload = None

        if not isinstance(payload, dict) or payload.get("errors") or not isinstance(payload.get("data"), list):
            api_failures.append({"operation": operation, "type": "UnexpectedResponse", "message": "unexpected SentinelOne response"})
            return all_records, False, "internal_error"

        all_records.extend(r for r in payload["data"] if isinstance(r, dict))
        cursor = (payload.get("pagination") or {}).get("nextCursor")
        if not cursor:
            return all_records, True, None
        if cursor in seen_cursors:
            api_failures.append({"operation": operation, "type": "IncompleteResponse", "message": "pagination cursor repeated"})
            return all_records, False, "internal_error"
        seen_cursors.add(cursor)


def _first(*values: Any) -> Any:
    for v in values:
        if v is not None and v != "":
            return v
    return None


def _normalize_status_change(record: Dict[str, Any]) -> Dict[str, Any]:
    d = record.get("data") if isinstance(record.get("data"), dict) else {}
    atype = record.get("activityType")
    return {
        "id": record.get("id"),
        "activity_type": atype,
        "activity_action": ALERT_STATUS_CHANGE_TYPES.get(atype, str(atype)),
        "created_at": record.get("createdAt"),
        "threat_id": _first(record.get("threatId"), d.get("threatId")),
        "user_id": record.get("userId"),
        "actor": _first(d.get("username"), d.get("byUser"), d.get("user_full_name"), d.get("user_name")),
        "subject": _first(d.get("fileDisplayName"), d.get("threatName"), d.get("incidentName"), d.get("incident_name")),
        "old_status": _first(d.get("oldIncidentStatus"), d.get("old_status"), d.get("oldStatus")),
        "old_status_title": d.get("oldIncidentStatusTitle"),
        "new_status": _first(d.get("newIncidentStatus"), d.get("status"), d.get("incidentStatus")),
        "new_status_title": d.get("newIncidentStatusTitle"),
        "account_name": _first(record.get("accountName"), d.get("accountName")),
        "site_name": _first(record.get("siteName"), d.get("siteName")),
        "group_name": _first(record.get("groupName"), d.get("groupName")),
        "primary_description": record.get("primaryDescription"),
    }


def _normalize_verdict_change(record: Dict[str, Any]) -> Dict[str, Any]:
    d = record.get("data") if isinstance(record.get("data"), dict) else {}
    atype = record.get("activityType")
    return {
        "id": record.get("id"),
        "activity_type": atype,
        "activity_action": ANALYST_VERDICT_TYPES.get(atype, str(atype)),
        "created_at": record.get("createdAt"),
        "threat_id": _first(record.get("threatId"), d.get("threatId")),
        "user_id": record.get("userId"),
        "actor": _first(d.get("username"), d.get("byUser"), d.get("user_full_name"), d.get("user_name")),
        "subject": _first(d.get("fileDisplayName"), d.get("threatName"), d.get("incidentName"), d.get("incident_name")),
        "old_verdict": _first(d.get("oldAnalystVerdict"), d.get("old_analyst_verdict")),
        "old_verdict_title": d.get("oldAnalystVerdictTitle"),
        "new_verdict": _first(d.get("newAnalystVerdict"), d.get("analyst_verdict"), d.get("verdict")),
        "new_verdict_title": d.get("newAnalystVerdictTitle"),
        "account_name": _first(record.get("accountName"), d.get("accountName")),
        "site_name": _first(record.get("siteName"), d.get("siteName")),
        "group_name": _first(record.get("groupName"), d.get("groupName")),
        "primary_description": record.get("primaryDescription"),
    }


def _age_fields(created_at: Optional[str], now: datetime, review_window_days: int) -> Tuple[Optional[float], Optional[bool]]:
    dt = parse_iso_timestamp(created_at)
    if dt is None:
        return None, None
    age_days = max(0.0, round((now - dt).total_seconds() / 86400.0, 2))
    return age_days, age_days > review_window_days


def _has_status(alert: Dict[str, Any], status: str) -> bool:
    return str(alert["incident_status"] or "").strip().lower() == status


def _normalize_threat(record: Dict[str, Any], now: datetime, review_window_days: int) -> Dict[str, Any]:
    ti = record.get("threatInfo") if isinstance(record.get("threatInfo"), dict) else {}
    agent = record.get("agentRealtimeInfo") if isinstance(record.get("agentRealtimeInfo"), dict) else {}
    created_at = _first(ti.get("createdAt"), ti.get("identifiedAt"), record.get("createdAt"))
    age_days, overdue = _age_fields(created_at, now, review_window_days)
    return {
        "id": _first(record.get("id"), ti.get("threatId")),
        "source": "threat",
        "name": _first(ti.get("threatName"), ti.get("filePath")),
        "incident_status": ti.get("incidentStatus"),
        "analyst_verdict": ti.get("analystVerdict"),
        "severity": ti.get("confidenceLevel"),
        "mitigation_status": _first(ti.get("mitigationStatus"), record.get("mitigationStatus")),
        "created_at": created_at,
        "updated_at": ti.get("updatedAt"),
        "age_days": age_days,
        "exceeds_review_window": overdue,
        "account_name": agent.get("accountName"),
        "site_name": agent.get("siteName"),
        "group_name": agent.get("groupName"),
        "agent_computer_name": agent.get("agentComputerName"),
    }


def _normalize_cloud_alert(record: Dict[str, Any], now: datetime, review_window_days: int) -> Dict[str, Any]:
    ai = record.get("alertInfo") if isinstance(record.get("alertInfo"), dict) else {}
    ri = record.get("ruleInfo") if isinstance(record.get("ruleInfo"), dict) else {}
    agent = record.get("agentRealtimeInfo") if isinstance(record.get("agentRealtimeInfo"), dict) else {}
    created_at = _first(ai.get("createdAt"), ai.get("reportedAt"), record.get("createdAt"))
    age_days, overdue = _age_fields(created_at, now, review_window_days)
    return {
        "id": _first(record.get("id"), ai.get("alertId")),
        "source": "cloud_detection_alert",
        "name": _first(ri.get("name"), ai.get("srcProcName"), ai.get("eventType")),
        "incident_status": ai.get("incidentStatus"),
        "analyst_verdict": ai.get("analystVerdict"),
        "severity": _first(ai.get("severity"), ri.get("severity")),
        "mitigation_status": None,
        "created_at": created_at,
        "updated_at": ai.get("updatedAt"),
        "age_days": age_days,
        "exceeds_review_window": overdue,
        "account_name": agent.get("accountName"),
        "site_name": agent.get("siteName"),
        "group_name": agent.get("groupName"),
        "agent_computer_name": agent.get("name") or agent.get("agentComputerName"),
    }


def get_activities(
    api_url: str,
    api_token: str,
    review_window_days: int = DEFAULT_REVIEW_WINDOW_DAYS,
    now: Optional[datetime] = None,
) -> Tuple[Dict[str, Any], Optional[str]]:
    api_url = api_url.rstrip("/")
    now = now or datetime.now(timezone.utc)
    headers = {"Accept": "application/json", "Content-Type": "application/json", "Authorization": f"ApiToken {api_token}"}
    api_failures: List[Dict[str, Any]] = []
    failure_code: Optional[str] = None

    type_filter = ",".join(map(str, ALL_ACTIVITY_TYPE_IDS))
    records, activities_ok, act_code = fetch_paginated(
        api_url, "activities", headers, api_failures, extra_params={"activityTypes": type_filter}
    )
    failure_code = failure_code or act_code

    raw_threats, threats_ok, thr_code = fetch_paginated(
        api_url, "threats", headers, api_failures, extra_params={"resolved": "false"}
    )
    failure_code = failure_code or thr_code

    raw_alerts, alerts_ok, alt_code = fetch_paginated(
        api_url, "cloud-detection/alerts", headers, api_failures, extra_params={"incidentStatus": "UNRESOLVED,IN_PROGRESS"}
    )
    failure_code = failure_code or alt_code

    status_changes = [_normalize_status_change(r) for r in records if r.get("activityType") in ALERT_STATUS_CHANGE_TYPES]
    verdict_changes = [_normalize_verdict_change(r) for r in records if r.get("activityType") in ANALYST_VERDICT_TYPES]

    returned_alerts = [
        *(_normalize_threat(r, now, review_window_days) for r in raw_threats),
        *(_normalize_cloud_alert(r, now, review_window_days) for r in raw_alerts),
    ]
    # The status filters are not trusted: a resolved alert that comes back anyway must not be counted.
    unresolved_alerts = [a for a in returned_alerts if not _has_status(a, "resolved")]
    if len(unresolved_alerts) < len(returned_alerts):
        logger.warning("Left out %d resolved alert(s) that the status filters returned", len(returned_alerts) - len(unresolved_alerts))
    unresolved_alerts.sort(key=lambda a: (a["age_days"] is None, -(a["age_days"] or 0.0), str(a["id"] or "")))
    # An in-progress alert has been picked up, so only the others can be overdue for review.
    awaiting_review = [a for a in unresolved_alerts if not _has_status(a, "in_progress")]
    overdue_alerts = [a for a in awaiting_review if a["exceeds_review_window"] is True]
    within_window = sum(1 for a in awaiting_review if a["exceeds_review_window"] is False)
    missing_ts = sum(1 for a in awaiting_review if a["exceeds_review_window"] is None)

    activity_type = [r.get("activityType") for r in records if "activityType" in r]
    created_at = [r.get("createdAt") for r in records if "createdAt" in r]
    primary_description = [r.get("primaryDescription") for r in records if "primaryDescription" in r]
    status_change_counts = dict(Counter(c["new_status"] for c in status_changes if c.get("new_status")))
    verdict_counts = dict(Counter(v["new_verdict"] for v in verdict_changes if v.get("new_verdict")))

    alerts_complete = threats_ok and alerts_ok
    partial_failure = bool(api_failures)

    summary = {
        "review_window_days": review_window_days,
        "total_activities": len(records) if activities_ok else None,
        "alert_status_changes_count": len(status_changes) if activities_ok else None,
        "analyst_verdicts_count": len(verdict_changes) if activities_ok else None,
        "unresolved_alerts_total": len(unresolved_alerts) if alerts_complete else None,
        "unresolved_alerts_in_progress": len(unresolved_alerts) - len(awaiting_review) if alerts_complete else None,
        "unresolved_alerts_within_window": within_window if alerts_complete else None,
        "unresolved_alerts_older_than_window": len(overdue_alerts) if alerts_complete else None,
        "unresolved_alerts_missing_timestamp": missing_ts if alerts_complete else None,
    }

    result = {
        "status": "error" if partial_failure else "success",
        "api_endpoint": f"{api_url}{API}/activities",
        "record_count": len(records),
        "data": records,
        "alert_status_changes": status_changes,
        "analyst_verdicts": verdict_changes,
        "unresolved_alerts": unresolved_alerts,
        "unresolved_alerts_overdue": overdue_alerts,
        "analysis": {
            "total_activities_collected": len(records),
            "activity_type": dict(Counter(activity_type)) if activity_type else {},
            "created_at": created_at,
            "primary_description": primary_description,
            "alert_status_change_counts": status_change_counts,
            "analyst_verdict_counts": verdict_counts,
        },
        "summary": summary,
        "metadata": {
            "partial_failure": partial_failure,
            "api_failures": api_failures,
        },
        "retrieved_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    return result, failure_code


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    output_dir.mkdir(parents=True, exist_ok=True)

    try:
        api_url = get_env("SENTINELONE_API_URL")
        api_token = get_env("SENTINELONE_API_TOKEN")
        review_window_days = parse_review_window_days()
    except RuntimeError as e:
        report_failure(str(e), "bad_config")
        return 1

    result, failure_code = get_activities(api_url, api_token, review_window_days=review_window_days)

    output_path = output_dir / "sentinelone_activities.json"
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, default=str)
    logger.info("Evidence saved to %s", output_path)

    api_failures = result["metadata"]["api_failures"]
    if api_failures:
        detail = "; ".join(f"{f['operation']}: {f['message']}" for f in api_failures[:3])
        msg = f"{len(api_failures)} SentinelOne API failure(s) during collection: {detail}"
        report_failure(msg, failure_code or "partial_failure")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
