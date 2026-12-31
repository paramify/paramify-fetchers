#!/usr/bin/env python3
"""Cross-references active Rippling employees against KnowBe4 training enrollments."""

import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "_lib"))
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "fetchers" / "_lib"))

from comparator_inputs import ConfigError, Inputs, run  # noqa: E402
from fetcher_status import report_failure  # noqa: E402

RIPPLING = "rippling_current_employees"
KNOWBE4 = "knowbe4_security_awareness_training"
OUTPUT = "rippling_vs_knowbe4_training.json"

PASSED_STATUSES = frozenset({"passed", "completed", "complete"})
_DURATION_RE = re.compile(r"^\s*(\d+)\s*(day|week|month|year)s?\s*$", re.IGNORECASE)
_DURATION_DAYS = {"day": 1, "week": 7, "month": 30, "year": 365}

VERDICT_ORDER = {
    "not_in_knowbe4": 0,
    "in_knowbe4_not_enrolled": 1,
    "enrolled_overdue": 2,
    "enrolled_within_grace": 3,
    "stale_knowbe4_account": 4,
    "passed": 5,
}

SUMMARY_KEYS = (
    "rippling_active_employees",
    "knowbe4_active_users",
    "training_enrollments_checked",
    "passed_training",
    "not_in_knowbe4_at_all",
    "in_knowbe4_not_enrolled",
    "enrolled_but_not_passed",
    "enrolled_not_passed_overdue",
    "enrolled_not_passed_within_grace",
    "stale_kb4_accounts_not_in_rippling",
    "percent_completed",
)


def parse_grace_days() -> int:
    raw = os.environ.get("KNOWBE4_DEFAULT_GRACE_DAYS", "").strip() or "30"
    if not raw.isdigit():
        raise ValueError(f"KNOWBE4_DEFAULT_GRACE_DAYS must be a whole number >= 0, got {raw!r}")
    return int(raw)


def parse_datetime(value: Any) -> Optional[datetime]:
    if not value or not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def relative_duration_days(value: Any) -> Optional[int]:
    if not value or not isinstance(value, str):
        return None
    match = _DURATION_RE.match(value)
    if not match:
        return None
    return int(match.group(1)) * _DURATION_DAYS[match.group(2).lower()]


def rippling_email(emp: Dict[str, Any]) -> Optional[str]:
    email = emp.get("work_email") or emp.get("workEmail") or emp.get("email") or ""
    return str(email).strip().lower() or None


def knowbe4_email(user: Dict[str, Any]) -> Optional[str]:
    nested = user.get("user") if isinstance(user.get("user"), dict) else {}
    email = user.get("email") or nested.get("email") or ""
    return str(email).strip().lower() or None


def enrollment_due_date(
    enr: Dict[str, Any],
    campaigns: Dict[str, Dict[str, Any]],
    default_grace_days: int,
) -> Dict[str, Any]:
    enrolled = parse_datetime(enr.get("enrollment_date") or enr.get("start_date"))
    campaign = (
        campaigns.get(str(enr.get("campaign_id") or ""))
        or campaigns.get(str(enr.get("campaign_name") or "").strip().lower())
        or {}
    )
    duration = relative_duration_days(campaign.get("relative_duration"))
    end_date = parse_datetime(campaign.get("end_date"))

    if enrolled and duration:
        due, source = enrolled + timedelta(days=duration), "campaign_relative_duration"
    elif end_date:
        due, source = end_date, "campaign_end_date"
    elif enrolled:
        due, source = enrolled + timedelta(days=default_grace_days), f"default_{default_grace_days}_days"
    else:
        due, source = None, "unknown"

    return {
        "enrollment_date": enrolled.strftime("%Y-%m-%dT%H:%M:%SZ") if enrolled else None,
        "due_date": due.strftime("%Y-%m-%dT%H:%M:%SZ") if due else None,
        "due_date_source": source,
        "_due": due,
    }


def _collect_inputs(inputs: Inputs) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    rippling_employees: List[Dict[str, Any]] = []
    for payload in inputs[RIPPLING].payloads:
        records = payload.get("results") or []
        if isinstance(records, list):
            rippling_employees.extend(r for r in records if isinstance(r, dict))

    kb4_users: List[Dict[str, Any]] = []
    kb4_enrollments: List[Dict[str, Any]] = []
    kb4_campaigns: List[Dict[str, Any]] = []
    for payload in inputs[KNOWBE4].payloads:
        res = payload.get("results") if isinstance(payload.get("results"), dict) else payload
        for u in res.get("users") or []:
            if isinstance(u, dict):
                kb4_users.append(u)
        for e in res.get("enrollments") or []:
            if isinstance(e, dict):
                kb4_enrollments.append(e)
        for c in res.get("campaigns") or []:
            if isinstance(c, dict):
                kb4_campaigns.append(c)

    return rippling_employees, kb4_users, kb4_enrollments, kb4_campaigns


def check_with(default_grace_days: int, campaign_id: Optional[str], now: Optional[datetime] = None):
    def check(inputs: Inputs) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        eval_time = now or datetime.now(timezone.utc)
        rippling_employees, kb4_users, kb4_enrollments, kb4_campaigns = _collect_inputs(inputs)

        unresolved = False
        for payload in inputs[KNOWBE4].payloads:
            res = payload.get("results") if isinstance(payload.get("results"), dict) else payload
            resolution = res.get("config_resolution") if isinstance(res, dict) else None
            if isinstance(resolution, dict) and str(resolution.get("status") or "").lower() == "unresolved":
                unresolved = True
        if unresolved:
            raise ConfigError(
                "KnowBe4 training was not measured: config_resolution.status is unresolved",
                [],
                dict.fromkeys(SUMMARY_KEYS),
            )

        if campaign_id:
            matched = [
                e for e in kb4_enrollments if str(e.get("campaign_id") or "") == campaign_id
            ]
            if not matched:
                raise ConfigError(
                    f"KnowBe4 campaign_id {campaign_id!r} matches no enrollment",
                    [],
                    dict.fromkeys(SUMMARY_KEYS),
                )
            kb4_enrollments = matched

        rippling_by_email: Dict[str, Dict[str, Any]] = {}
        for emp in rippling_employees:
            email = rippling_email(emp)
            if email:
                rippling_by_email[email] = emp

        kb4_by_email: Dict[str, Dict[str, Any]] = {}
        for user in kb4_users:
            email = knowbe4_email(user)
            if email:
                kb4_by_email[email] = user

        campaigns_by_key: Dict[str, Dict[str, Any]] = {}
        for c in kb4_campaigns:
            if c.get("campaign_id") is not None:
                campaigns_by_key[str(c["campaign_id"])] = c
            if c.get("name"):
                campaigns_by_key[str(c["name"]).strip().lower()] = c

        enrolled_emails: Dict[str, str] = {}
        open_enrollments: Dict[str, List[Dict[str, Any]]] = {}
        for enr in kb4_enrollments:
            email = knowbe4_email(enr)
            if not email:
                continue
            status = str(enr.get("completion_status") or enr.get("status") or "unknown")
            if status.lower() not in PASSED_STATUSES:
                open_enrollments.setdefault(email, []).append(enr)
            # A person passed only when every evaluated enrollment passed.
            if email not in enrolled_emails or status.lower() not in PASSED_STATUSES:
                enrolled_emails[email] = status

        rippling_emails: Set[str] = set(rippling_by_email)
        kb4_emails: Set[str] = set(kb4_by_email)
        enrolled_set: Set[str] = set(enrolled_emails)

        def due_info(email: str) -> Dict[str, Any]:
            infos = []
            for enr in open_enrollments.get(email, []):
                info = enrollment_due_date(enr, campaigns_by_key, default_grace_days)
                info["kb4_past_due"] = str(enr.get("status") or "").strip().lower() == "past due"
                info["campaign_name"] = enr.get("campaign_name")
                infos.append(info)
            if not infos:
                return {
                    "enrollment_date": None,
                    "due_date": None,
                    "due_date_source": "unknown",
                    "campaign_name": None,
                    "days_enrolled": None,
                    "overdue": True,
                }
            # Sort unknown due dates first so they are never hidden behind a later known one.
            infos.sort(key=lambda i: (i["_due"] is not None, i["_due"] or eval_time))
            first = infos[0]
            enrolled_dt = parse_datetime(first["enrollment_date"])
            overdue = any(i["kb4_past_due"] or i["_due"] is None or i["_due"] < eval_time for i in infos)
            return {
                "enrollment_date": first["enrollment_date"],
                "due_date": first["due_date"],
                "due_date_source": first["due_date_source"],
                "campaign_name": first["campaign_name"],
                "days_enrolled": (eval_time - enrolled_dt).days if enrolled_dt else None,
                "overdue": overdue,
            }

        def emp_fields(email: str) -> Dict[str, Any]:
            emp = rippling_by_email[email]
            return {
                "email": email,
                "first_name": emp.get("firstName") or emp.get("first_name"),
                "last_name": emp.get("lastName") or emp.get("last_name"),
                "department": emp.get("department"),
                "start_date": emp.get("startDate") or emp.get("start_date"),
            }

        results: List[Dict[str, Any]] = []
        not_in_kb4 = sorted(rippling_emails - kb4_emails)
        in_kb4_not_enrolled = sorted((rippling_emails & kb4_emails) - enrolled_set)
        enrolled_rippling = sorted(rippling_emails & enrolled_set)
        stale_kb4 = sorted(kb4_emails - rippling_emails)

        passed_count = 0
        overdue_count = 0
        within_grace_count = 0

        for email in not_in_kb4:
            results.append({**emp_fields(email), "verdict": "not_in_knowbe4"})

        for email in in_kb4_not_enrolled:
            results.append({**emp_fields(email), "verdict": "in_knowbe4_not_enrolled"})

        for email in enrolled_rippling:
            status = enrolled_emails[email]
            if status.lower() in PASSED_STATUSES and email not in open_enrollments:
                passed_count += 1
                results.append({**emp_fields(email), "verdict": "passed", "enrollment_status": status})
            else:
                detail = due_info(email)
                if detail["overdue"]:
                    overdue_count += 1
                    verdict = "enrolled_overdue"
                else:
                    within_grace_count += 1
                    verdict = "enrolled_within_grace"
                results.append({
                    **emp_fields(email),
                    "verdict": verdict,
                    "enrollment_status": status,
                    **detail,
                })

        for email in stale_kb4:
            u = kb4_by_email[email]
            results.append({
                "email": email,
                "verdict": "stale_knowbe4_account",
                "kb4_id": u.get("id"),
                "first_name": u.get("first_name"),
                "last_name": u.get("last_name"),
                "status": u.get("status"),
            })

        results.sort(key=lambda r: (VERDICT_ORDER.get(r["verdict"], 99), r["email"]))

        rippling_total = len(rippling_emails)
        not_passed_count = overdue_count + within_grace_count
        summary = {
            "rippling_active_employees": rippling_total,
            "knowbe4_active_users": len(kb4_emails),
            "training_enrollments_checked": len(kb4_enrollments),
            "passed_training": passed_count,
            "not_in_knowbe4_at_all": len(not_in_kb4),
            "in_knowbe4_not_enrolled": len(in_kb4_not_enrolled),
            "enrolled_but_not_passed": not_passed_count,
            "enrolled_not_passed_overdue": overdue_count,
            "enrolled_not_passed_within_grace": within_grace_count,
            "stale_kb4_accounts_not_in_rippling": len(stale_kb4),
            "percent_completed": round(100.0 * passed_count / rippling_total, 1) if rippling_total else 0.0,
        }
        return results, summary

    return check


def main() -> int:
    try:
        grace_days = parse_grace_days()
    except ValueError as exc:
        report_failure(str(exc), "bad_config")
        return 1
    campaign_id = os.environ.get("KNOWBE4_CAMPAIGN_ID", "").strip() or None
    return run(check_with(grace_days, campaign_id), output=OUTPUT, summary_keys=SUMMARY_KEYS)


if __name__ == "__main__":
    raise SystemExit(main())
