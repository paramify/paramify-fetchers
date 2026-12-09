#!/usr/bin/env python3
"""Open Paramify issues past the remediation timeline their detection date and risk level imply."""

import json
import logging
import os
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests
from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
import ver_common as vc  # noqa: E402
from fetcher_status import report_failure  # noqa: E402

logger = logging.getLogger("paramify_issues_past_sla")

BUCKETS = ("critical", "high", "moderate", "low")
BUCKET_KEYS = BUCKETS + ("unmapped",)
DEFAULT_SLA_DAYS = {"critical": 2, "high": 30, "moderate": 90, "low": 180}
DEFAULT_LEVEL_MAP = "CRITICAL=critical,HIGH=high,MODERATE=moderate,LOW=low"
TYPE_BUCKETS = ("vulnerability", "configuration")
DETECTION_SOURCES = ("observation", "issue_created_at", "unavailable")


def parse_level_map(raw: str) -> Dict[str, str]:
    mapping: Dict[str, str] = {}
    for pair in raw.split(","):
        pair = pair.strip()
        if not pair:
            continue
        level, sep, bucket = pair.partition("=")
        level, bucket = level.strip().upper(), bucket.strip().lower()
        if not sep or not level or bucket not in BUCKETS:
            raise RuntimeError(
                f"PARAMIFY_SLA_LEVEL_MAP entry {pair!r} is not LEVEL=bucket with a bucket "
                f"from {', '.join(BUCKETS)}"
            )
        mapping[level] = bucket
    if not mapping:
        raise RuntimeError("PARAMIFY_SLA_LEVEL_MAP maps no level to a bucket")
    return mapping


def resolve_env() -> Dict[str, Any]:
    """Everything the run reads from the environment, with every bad value named."""
    token = os.environ.get("PARAMIFY_API_TOKEN") or os.environ.get("PARAMIFY_UPLOAD_API_TOKEN")
    if not token:
        raise RuntimeError("Missing required env var: PARAMIFY_API_TOKEN (or PARAMIFY_UPLOAD_API_TOKEN)")

    sla_days: Dict[str, int] = {}
    for bucket in BUCKETS:
        name = f"PARAMIFY_SLA_DAYS_{bucket.upper()}"
        raw = os.environ.get(name, "").strip()
        if not raw:
            sla_days[bucket] = DEFAULT_SLA_DAYS[bucket]
            continue
        try:
            days = int(raw)
        except ValueError:
            raise RuntimeError(f"{name}={raw!r} is not a whole number of days") from None
        if days < 0:
            raise RuntimeError(f"{name}={raw!r} is negative")
        sla_days[bucket] = days

    as_of_raw = os.environ.get("PARAMIFY_SLA_AS_OF", "").strip()
    as_of = vc._parse_iso(as_of_raw) if as_of_raw else datetime.now(timezone.utc)
    if as_of is None:
        raise RuntimeError(f"PARAMIFY_SLA_AS_OF={as_of_raw!r} is not an ISO date or timestamp")

    return {
        "token": token,
        "base_url": os.environ.get("PARAMIFY_API_BASE_URL", "https://app.paramify.com/api/v0"),
        "project_id": vc.get_env("PARAMIFY_PROJECT_ID"),
        "program_name": os.environ.get("PARAMIFY_PROGRAM_NAME", ""),
        "sla_days": sla_days,
        "level_map": parse_level_map(os.environ.get("PARAMIFY_SLA_LEVEL_MAP") or DEFAULT_LEVEL_MAP),
        "due_date_sla_sources": {
            s.strip().upper()
            for s in (os.environ.get("PARAMIFY_SLA_DUE_DATE_SOURCES") or "").split(",")
            if s.strip()
        },
        "as_of": as_of,
    }


def classify(exc: Exception) -> str:
    """The contract status code for a failed read."""
    response = getattr(exc, "response", None)
    if response is not None:
        status = response.status_code
        if status == 401:
            return "auth_failed"
        if status == 403:
            return "not_authorized"
        if status == 404:
            return "bad_config"
        if status == 429:
            return "rate_limited"
        if status >= 500:
            return "target_unreachable"
        return "internal_error"
    if isinstance(exc, (requests.exceptions.ConnectionError, requests.exceptions.Timeout)):
        return "target_unreachable"
    return "internal_error"


def _reported_total(payload: Dict[str, Any]) -> Optional[int]:
    meta = payload.get("meta")
    if not isinstance(meta, dict):
        meta = {}
    for value in (payload.get("total"), payload.get("totalCount"), meta.get("total")):
        if isinstance(value, int) and not isinstance(value, bool):
            return value
    return None


def fetch_open_issues(
    env: Dict[str, Any], api_failures: List[Dict[str, Any]]
) -> Tuple[List[Dict], Optional[str]]:
    """Every OPEN issue in the program.

    The endpoint answers with the whole set in one response (a ~2k-issue program
    is a single ~1.9 MB body) and documents no paging, so a count that comes back
    short of the total the response itself reports is recorded as a failed read
    rather than reported as if it were the whole program.
    """
    try:
        payload = vc.paramify_get(env["base_url"], env["token"], "/issues", {"projectId": env["project_id"]})
    except requests.exceptions.RequestException as e:
        api_failures.append({"query": "all_issues", "type": type(e).__name__, "message": str(e)})
        return [], classify(e)
    if not isinstance(payload, dict) or not isinstance(payload.get("issues"), list):
        api_failures.append({"query": "all_issues", "type": "UnexpectedResponse",
                             "message": "GET /issues did not return an issues list"})
        return [], "internal_error"

    issues = [i for i in payload["issues"] if isinstance(i, dict)]
    code: Optional[str] = None
    total = _reported_total(payload)
    if total is not None and total > len(issues):
        api_failures.append({
            "query": "all_issues", "type": "IncompleteResponse",
            "message": f"GET /issues returned {len(issues)} of the {total} issues it reports for this "
                       f"program; the endpoint is read in one unpaged call, so these counts are short",
        })
        code = "partial_failure"
    return [i for i in issues if i.get("status") in vc.OPEN_ISSUE_STATUSES], code


def _is_closure(observation: Dict[str, Any]) -> bool:
    """An observation recording the issue's closure, which is not when it was detected."""
    return "CLOS" in str(observation.get("type") or "").upper()


def detection(issue: Dict[str, Any]) -> Tuple[Optional[datetime], str]:
    observations = issue.get("observations")
    times = []
    if isinstance(observations, list):
        for obs in observations:
            if not isinstance(obs, dict) or _is_closure(obs):
                continue
            parsed = vc._parse_iso(obs.get("createdAt"))
            if parsed is not None:
                times.append(parsed)
    if times:
        return min(times), "observation"
    created = vc._parse_iso(issue.get("createdAt"))
    if created is not None:
        return created, "issue_created_at"
    return None, "unavailable"


def _iso(value: Optional[datetime]) -> Optional[str]:
    return value.astimezone(timezone.utc).strftime(vc.TIMESTAMP_FORMAT) if value else None


def assess(issue: Dict[str, Any], env: Dict[str, Any]) -> Dict[str, Any]:
    level = issue.get("level")
    bucket = env["level_map"].get(str(level).strip().upper()) if level else None
    sla_days = env["sla_days"][bucket] if bucket else None
    detected_at, detected_source = detection(issue)
    sla_due = (detected_at + timedelta(days=sla_days)) if (detected_at and sla_days is not None) else None
    deviation = vc.accepted_deviation(issue)
    stored_due = vc._parse_iso(issue.get("dueDate"))
    due_source = issue.get("dueDateSource")

    past_sla: Optional[bool] = None
    days_past: Optional[int] = None
    mismatch: Optional[bool] = None
    if sla_due is not None:
        past_sla = deviation is None and env["as_of"] > sla_due
        if past_sla:
            days_past = (env["as_of"] - sla_due).days
        mismatch = (
            stored_due is not None
            and stored_due > sla_due
            and str(due_source or "").strip().upper() not in env["due_date_sla_sources"]
        )

    reported_type = issue.get("type") if isinstance(issue.get("type"), str) else None
    normalized_type = (reported_type or "").strip().lower()
    return {
        "poam_id": issue.get("poamId") or issue.get("id") or "",
        "level": level,
        "sla_bucket": bucket,
        "type": normalized_type if normalized_type in TYPE_BUCKETS else "other",
        "reported_type": reported_type,
        "detected_at": _iso(detected_at),
        "detected_at_source": detected_source,
        "sla_days": sla_days,
        "sla_due": _iso(sla_due),
        "stored_due_date": vc.to_utc_z(issue.get("dueDate")),
        "due_date_source": due_source,
        "accepted_deviation": deviation is not None,
        "past_sla": past_sla,
        "days_past_sla": days_past,
        "due_date_mismatch": mismatch,
    }


def _by_bucket(records: List[Dict[str, Any]]) -> Dict[str, int]:
    counts = Counter(r["sla_bucket"] or "unmapped" for r in records)
    return {key: counts.get(key, 0) for key in BUCKET_KEYS}


def build_summary(
    records: List[Dict[str, Any]], env: Dict[str, Any], api_failures: List[Dict[str, Any]]
) -> Dict[str, Any]:
    past = [r for r in records if r["past_sla"]]
    mismatched = [r for r in records if r["due_date_mismatch"]]
    sources = Counter(r["detected_at_source"] for r in records)
    return {
        "total_open_issues": len(records),
        "past_sla": len(past),
        "past_sla_critical_high": sum(1 for r in past if r["sla_bucket"] in ("critical", "high")),
        "past_sla_by_bucket": _by_bucket(past),
        "open_by_bucket": _by_bucket(records),
        "due_date_mismatch": len(mismatched),
        "due_date_mismatch_by_bucket": _by_bucket(mismatched),
        "sla_not_determined": sum(1 for r in records if r["sla_due"] is None),
        "unmapped_levels": sorted(
            {str(r["level"]) if r["level"] else "(unset)" for r in records if r["sla_bucket"] is None}
        ),
        "accepted_deviation": sum(1 for r in records if r["accepted_deviation"]),
        "detected_at_sources": {key: sources.get(key, 0) for key in DETECTION_SOURCES},
        "as_of": _iso(env["as_of"]),
        "sla_days": dict(env["sla_days"]),
        "collection": vc.build_collection_status(api_failures),
    }


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()

    try:
        env = resolve_env()
    except RuntimeError as e:
        report_failure(str(e), "bad_config")
        return 1

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    output_dir.mkdir(parents=True, exist_ok=True)

    api_failures: List[Dict[str, Any]] = []
    issues, code = fetch_open_issues(env, api_failures)
    records = sorted(
        (assess(i, env) for i in issues),
        key=lambda r: (r["sla_due"] or "9999", str(r["poam_id"])),
    )
    summary = build_summary(records, env, api_failures)

    evidence: Dict[str, Any] = {
        "project_id": env["project_id"],
        "sla_policy": {
            "level_map": env["level_map"],
            "due_date_sla_sources": sorted(env["due_date_sla_sources"]),
        },
        "issues": records,
        "summary": summary,
    }
    if api_failures:
        evidence["metadata"] = {"partial_failure": True, "api_failures": [
            {"operation": f["query"], "type": f["type"], "message": f["message"]} for f in api_failures
        ]}

    output_path = output_dir / f"paramify_issues_past_sla_{vc.target_slug(env)}.json"
    with open(output_path, "w") as f:
        json.dump(evidence, f, indent=2)

    logger.info(
        "Evidence saved to %s (%d open; %d past SLA, %d of them critical/high; "
        "%d due-date mismatch; %d not determined)",
        output_path, summary["total_open_issues"], summary["past_sla"],
        summary["past_sla_critical_high"], summary["due_date_mismatch"],
        summary["sla_not_determined"],
    )

    # /issues is the only call, so a failed read leaves an empty issue list -- not
    # a program with nothing open. summary.collection records that in the payload.
    if api_failures:
        detail = "; ".join(f"{f['type']}: {f['message']}" for f in api_failures[:3])
        report_failure(
            f"could not read the issues of project {env['project_id']} in full; the counts in this "
            f"evidence are not a clean result: {detail}",
            code,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
