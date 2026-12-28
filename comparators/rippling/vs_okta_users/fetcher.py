#!/usr/bin/env python3
"""Cross-references active Rippling employees against Okta users and group memberships."""

import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "_lib"))

from comparator_inputs import Inputs, run  # noqa: E402

RIPPLING = "rippling_current_employees"
OKTA = "okta_least_privilege"
OUTPUT = "rippling_vs_okta_users.json"

VERDICT_ORDER = {
    "in_okta_not_in_rippling": 0,
    "in_rippling_not_in_okta": 1,
    "service_account": 2,
    "matched_human": 3,
}

SUMMARY_KEYS = (
    "rippling_active_employees",
    "okta_active_users",
    "matched_both_systems",
    "in_okta_not_in_rippling",
    "orphaned_okta_humans",
    "in_rippling_not_in_okta",
    "service_accounts_detected",
    "okta_human_employees",
    "okta_admin_employees",
    "okta_super_admin_employees",
    "okta_access_pct_display",
    "okta_admin_pct_display",
    "okta_super_admin_pct_display",
    "okta_groups_analyzed",
    "okta_group_breakdown",
)


def parse_explicit_service_accounts() -> Set[str]:
    raw = os.environ.get("OKTA_SERVICE_ACCOUNT_EMAILS", "").strip()
    return {e.strip().lower() for e in raw.split(",") if e.strip()}


def rippling_email(emp: Dict[str, Any]) -> Optional[str]:
    email = emp.get("work_email") or emp.get("workEmail") or emp.get("email") or ""
    return str(email).strip().lower() or None


def okta_email(user: Dict[str, Any]) -> Optional[str]:
    if user.get("email"):
        return str(user["email"]).strip().lower() or None
    if user.get("login"):
        return str(user["login"]).strip().lower() or None
    profile = user.get("profile") if isinstance(user.get("profile"), dict) else {}
    email = profile.get("login") or profile.get("email") or ""
    return str(email).strip().lower() or None


def pct(numerator: int, denominator: int) -> Optional[float]:
    if denominator <= 0:
        return None
    return round(100 * numerator / denominator, 1)


def pct_display(value: Optional[float]) -> str:
    return "n/a" if value is None else f"{value}%"


def _active_account(user: Dict[str, Any]) -> bool:
    status = user.get("status")
    return status is None or str(status).upper() == "ACTIVE"


def _admin_role_or_group(user: Dict[str, Any]) -> bool:
    methods = [part.strip() for part in str(user.get("detection_method") or "").split("|")]
    return any(
        method in ("assigned_role", "known_super_admin_email") or method.startswith("admin_group=")
        for method in methods
    )


def is_admin_user(user: Dict[str, Any]) -> bool:
    return _active_account(user) and _admin_role_or_group(user)


def is_super_admin_user(user: Dict[str, Any]) -> bool:
    return is_admin_user(user) and bool(
        user.get("is_super_admin") or str(user.get("admin_type") or "").upper() == "SUPER_ADMIN"
    )


def build_group_breakdown(group_memberships: List[Dict[str, Any]], rippling_total: int) -> List[str]:
    rows: List[Tuple[int, str, str]] = []
    for g in group_memberships:
        if not isinstance(g, dict):
            continue
        raw_count = g.get("member_count")
        try:
            member_count = int(raw_count) if raw_count is not None else 0
        except (TypeError, ValueError):
            member_count = 0
        name = str(g.get("name") or "(unnamed)")
        gtype = str(g.get("type") or "GROUP")
        rows.append((member_count, name, f"{name} ({gtype}): {pct_display(pct(member_count, rippling_total))}"))
    rows.sort(key=lambda r: (-r[0], r[1]))
    return [r[2] for r in rows]


def _collect_inputs(inputs: Inputs) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    rippling_employees: List[Dict[str, Any]] = []
    for payload in inputs[RIPPLING].payloads:
        records = payload.get("results") or []
        if isinstance(records, list):
            rippling_employees.extend(r for r in records if isinstance(r, dict))

    okta_users: List[Dict[str, Any]] = []
    group_memberships: List[Dict[str, Any]] = []
    for payload in inputs[OKTA].payloads:
        data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
        for u in data.get("regular_users") or []:
            if isinstance(u, dict) and _active_account(u):
                okta_users.append({**u, "_source_role": "regular"})
        for u in data.get("admin_users") or []:
            if isinstance(u, dict) and _active_account(u):
                okta_users.append({**u, "_source_role": "admin"})
        for g in data.get("group_memberships") or []:
            if isinstance(g, dict):
                group_memberships.append(g)

    return rippling_employees, okta_users, group_memberships


def check_with(explicit_service_accounts: Set[str]):
    def check(inputs: Inputs) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        rippling_employees, okta_users, group_memberships = _collect_inputs(inputs)

        rippling_by_email: Dict[str, Dict[str, Any]] = {}
        for emp in rippling_employees:
            email = rippling_email(emp)
            if email:
                rippling_by_email[email] = emp

        # Regular users are appended before admin users, so admin records win on duplicate emails.
        okta_by_email: Dict[str, Dict[str, Any]] = {}
        for user in okta_users:
            email = okta_email(user)
            if email:
                okta_by_email[email] = user

        rippling_emails: Set[str] = set(rippling_by_email)
        okta_emails: Set[str] = set(okta_by_email)
        in_okta_not_rippling = sorted(okta_emails - rippling_emails)
        in_rippling_not_okta = sorted(rippling_emails - okta_emails)
        matched = sorted(rippling_emails & okta_emails)

        # Only the manifest names service accounts. Inferring one from an admin role or an
        # API token would hide a departed employee who still holds either.
        service_account_emails: Set[str] = okta_emails & explicit_service_accounts

        def okta_fields(email: str) -> Dict[str, Any]:
            u = okta_by_email[email]
            p = u.get("profile") if isinstance(u.get("profile"), dict) else {}
            first_name = p.get("firstName")
            last_name = p.get("lastName")
            if not first_name and not last_name:
                full_name = str(u.get("name") or "")
                parts = full_name.split(" ", 1)
                first_name = parts[0] if parts and parts[0] else None
                last_name = parts[1] if len(parts) > 1 else None
            return {
                "email": email,
                "okta_id": u.get("id"),
                "first_name": first_name,
                "last_name": last_name,
                "status": u.get("status"),
                "admin_type": u.get("admin_type"),
                "is_admin": is_admin_user(u),
                "is_super_admin": is_super_admin_user(u),
                "api_token_name": "[REDACTED]" if u.get("api_token_name") else None,
                "is_service_account": email in service_account_emails,
            }

        def rippling_fields(email: str) -> Dict[str, Any]:
            e = rippling_by_email[email]
            full_name = str(e.get("full_name") or "")
            first_name = e.get("firstName") or e.get("first_name")
            last_name = e.get("lastName") or e.get("last_name")
            if not (first_name or last_name) and full_name:
                parts = full_name.split(" ", 1)
                first_name = parts[0] if parts and parts[0] else None
                last_name = parts[1] if len(parts) > 1 else None
            return {
                "email": email,
                "rippling_id": e.get("id") or e.get("worker_id"),
                "first_name": first_name,
                "last_name": last_name,
                "role": e.get("roleState") or e.get("title") or e.get("jobTitle"),
                "department": e.get("department"),
                "start_date": e.get("startDate") or e.get("start_date"),
            }

        results: List[Dict[str, Any]] = []
        orphaned_humans = 0
        for email in sorted(okta_emails):
            fields = okta_fields(email)
            if email in service_account_emails:
                verdict = "service_account"
            elif email in rippling_by_email:
                verdict = "matched_human"
            else:
                verdict = "in_okta_not_in_rippling"
                orphaned_humans += 1
            results.append({**fields, "verdict": verdict, "in_rippling": email in rippling_by_email})

        for email in in_rippling_not_okta:
            results.append({**rippling_fields(email), "verdict": "in_rippling_not_in_okta", "in_okta": False})

        results.sort(key=lambda r: (VERDICT_ORDER.get(r["verdict"], 99), r["email"]))

        okta_humans = [u for e, u in okta_by_email.items() if e not in service_account_emails]
        okta_human_employees = [u for u in okta_humans if okta_email(u) in rippling_by_email]
        okta_admin_employees = [u for u in okta_human_employees if is_admin_user(u)]
        okta_super_admin_employees = [u for u in okta_human_employees if is_super_admin_user(u)]

        rippling_total = len(rippling_emails)
        group_breakdown = build_group_breakdown(group_memberships, rippling_total)

        summary = {
            "rippling_active_employees": rippling_total,
            "okta_active_users": len(okta_emails),
            "matched_both_systems": len(matched),
            "in_okta_not_in_rippling": len(in_okta_not_rippling),
            "orphaned_okta_humans": orphaned_humans,
            "in_rippling_not_in_okta": len(in_rippling_not_okta),
            "service_accounts_detected": len(service_account_emails),
            "okta_human_employees": len(okta_human_employees),
            "okta_admin_employees": len(okta_admin_employees),
            "okta_super_admin_employees": len(okta_super_admin_employees),
            "okta_access_pct_display": pct_display(pct(len(okta_human_employees), rippling_total)),
            "okta_admin_pct_display": pct_display(pct(len(okta_admin_employees), rippling_total)),
            "okta_super_admin_pct_display": pct_display(pct(len(okta_super_admin_employees), rippling_total)),
            "okta_groups_analyzed": len(group_breakdown),
            "okta_group_breakdown": group_breakdown,
        }
        return results, summary

    return check


def main() -> int:
    return run(check_with(parse_explicit_service_accounts()), output=OUTPUT, summary_keys=SUMMARY_KEYS)


if __name__ == "__main__":
    raise SystemExit(main())
