#!/usr/bin/env python3
"""Datadog organization security settings, beside each recommendation of Datadog's secure configuration guide."""

import ipaddress
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))

from datadog_access import (  # noqa: E402
    ADMIN_ROLE,
    AUDIT_SEARCH_PATH,
    MANAGED_ROLES,
    Reads,
    SettingError,
    attributes,
    bool_setting,
    complete,
    count_true,
    days_since,
    int_setting,
    latest_audit_event,
)
from datadog_client import current_timestamp, get_base_url, get_dd_headers  # noqa: E402
from datadog_paging import error_result  # noqa: E402
from fetcher_run import run_fetcher  # noqa: E402

logger = logging.getLogger("datadog_org_security_settings")

GUIDE = {
    "name": "Datadog Recommended Secure Configuration",
    "url": "https://docs.datadoghq.com/account_management/guide/secure-configuration/",
    "read_on": "2026-12-28",
}
RESULTS = ("meets", "differs", "not_judged", "not_readable")

ORG_CONFIGS_PATH = "/api/v2/org_configs"
ORGS_PATH = "/api/v1/org"
IP_ALLOWLIST_PATH = "/api/v2/ip_allowlist"
DOMAIN_ALLOWLIST_PATH = "/api/v2/domain_allowlist"
ROLES_PATH = "/api/v2/roles"

LIST_CONFIGS = "Datadog list org configs"
LIST_ORGS = "Datadog list organizations"
GET_IP_ALLOWLIST = "Datadog get IP allowlist"
GET_DOMAIN_ALLOWLIST = "Datadog get domain allowlist"
LIST_ROLES = "Datadog list roles"
SEARCH_AUDIT = "Datadog search audit events"

# What each read gives, and the Datadog permission it needs.
SETTINGS = {
    LIST_CONFIGS: ("org_configs", "none"),
    LIST_ORGS: ("organizations", "org_management"),
    GET_IP_ALLOWLIST: ("ip_allowlist", "org_management"),
    GET_DOMAIN_ALLOWLIST: ("domain_allowlist", "org_management"),
    LIST_ROLES: ("roles", "user_access_read"),
    SEARCH_AUDIT: ("audit_trail", "audit_logs_read"),
}
ORG_MANAGEMENT_READS = (LIST_ORGS, GET_IP_ALLOWLIST, GET_DOMAIN_ALLOWLIST)
NOT_COLLECTED = "not collected: the read_org_management setting is false"

UI_ONLY = "Datadog's guide says this is managed in the Datadog UI or the identity provider, not through the API"


def org_config(item: Dict[str, Any]) -> Dict[str, Any]:
    attrs = attributes(item)
    return {k: attrs.get(k) for k in ("name", "description", "value_type", "value", "modified_at")}


def organization(org: Dict[str, Any]) -> Dict[str, Any]:
    settings = org.get("settings") or {}

    def flag(name: str) -> Optional[bool]:
        found = settings.get(name)
        return found.get("enabled") if isinstance(found, dict) else None

    return {
        "public_id": org.get("public_id"),
        "name": org.get("name"),
        "created": org.get("created"),
        "saml_enabled": flag("saml"),
        "saml_required_for_all_users": flag("saml_strict_mode"),
        "saml_idp_initiated_login": flag("saml_idp_initiated_login"),
        "saml_user_autocreation": flag("saml_autocreate_users_domains"),
        "saml_user_autocreation_domains": (settings.get("saml_autocreate_users_domains") or {}).get("domains"),
        "saml_user_autocreation_role": settings.get("saml_autocreate_access_role"),
        "saml_idp_metadata_uploaded": settings.get("saml_idp_metadata_uploaded"),
        "widget_sharing_outside_datadog": settings.get("private_widget_share"),
    }


def allows_any_address(cidr: Any) -> bool:
    try:
        return ipaddress.ip_network(str(cidr), strict=False).prefixlen == 0
    except ValueError:
        return False


def ip_allowlist(payload: Dict[str, Any]) -> Dict[str, Any]:
    attrs = attributes(payload["data"])
    entries = attrs.get("entries")
    return {
        "enabled": attrs.get("enabled"),
        "entries": None if not isinstance(entries, list) else [
            {k: attributes(e.get("data") or {}).get(k) for k in ("cidr_block", "note", "created_at", "modified_at")}
            for e in entries
        ],
    }


def domain_allowlist(payload: Dict[str, Any]) -> Dict[str, Any]:
    attrs = attributes(payload["data"])
    return {"enabled": attrs.get("enabled"), "domains": attrs.get("domains")}


def changed_within(record: Dict[str, Any], days: int, now: datetime) -> bool:
    ages = [days_since(record.get(k), now) for k in ("created_at", "modified_at")]
    return any(age is not None and age <= days for age in ages)


def recommend(rid: str, guide_says: str, setting: str, result: str, reason: str, value: Any = None) -> Dict[str, Any]:
    return {"id": rid, "guide_says": guide_says, "setting": setting, "value": value, "result": result,
            "reason": reason}


def admin_access(reads: Reads, roles: Optional[List[Dict[str, Any]]], limit: Optional[int]) -> Dict[str, Any]:
    text = ("limit_admin_role", "Limit Datadog Admin Role access to a small number of trusted users",
            f"Number of users with the {ADMIN_ROLE}")
    if roles is None:
        return recommend(*text, "not_readable", reads.reason(LIST_ROLES) or "the role list was not read")
    counts = [r["user_count"] for r in roles if r["name"] == ADMIN_ROLE]
    if len(counts) != 1 or type(counts[0]) is not int:
        return recommend(*text, "not_readable", f"{len(counts)} roles named {ADMIN_ROLE}, or no user count on it")
    if limit is None:
        return recommend(*text, "not_judged", "the guide gives no number; set max_admin_users to judge it", counts[0])
    return recommend(*text, "meets" if counts[0] <= limit else "differs", f"max_admin_users is {limit}", counts[0])


def custom_roles(reads: Reads, roles: Optional[List[Dict[str, Any]]]) -> Dict[str, Any]:
    text = ("use_custom_roles", "Use custom roles for day-to-day operational access",
            "Number of custom roles that have users")
    if roles is None:
        return recommend(*text, "not_readable", reads.reason(LIST_ROLES) or "the role list was not read")
    counts = [r["user_count"] for r in roles if r["name"] not in MANAGED_ROLES]
    if any(type(c) is not int for c in counts):
        return recommend(*text, "not_readable", "a custom role came back with no user count")
    in_use = sum(1 for c in counts if c)
    if not in_use:
        return recommend(*text, "differs", "no custom role has a user", in_use)
    return recommend(*text, "not_judged", "the API can't show which role each person uses day to day", in_use)


def audit_trail(reads: Reads, latest: Optional[str], answered: bool) -> Dict[str, Any]:
    text = ("enable_audit_trail", "Enable Audit Trail to monitor Datadog Admin Role activity",
            "Time of the newest audit event in the last 24 hours")
    if not answered:
        return recommend(*text, "not_readable", reads.reason(SEARCH_AUDIT) or "the audit search was not run")
    if latest is None:
        return recommend(*text, "not_judged", "no event in the last 24 hours, which doesn't show that it is off")
    return recommend(*text, "meets", "Audit Trail recorded an event in the last 24 hours", latest)


def recommendations(reads: Reads, roles: Optional[List[Dict[str, Any]]], limit: Optional[int],
                    latest: Optional[str], audit_answered: bool) -> List[Dict[str, Any]]:
    return [
        admin_access(reads, roles, limit),
        custom_roles(reads, roles),
        audit_trail(reads, latest, audit_answered),
        recommend("review_user_access", "Regularly review user access, including the Datadog Admin Role",
                  "Access reviews", "not_readable", "no API shows that a review took place"),
        recommend("separate_duties", "Separate duties wherever possible, assigning the least amount of privilege "
                  "possible for associated job functions", "Privilege by job function", "not_readable",
                  "no API holds job functions; the evidence set EVD-DD-USERS-ROLES lists who has which permissions"),
        recommend("sso_configuration", "Manage SSO in the UI or the identity provider", "SSO configuration",
                  "not_readable", UI_ONLY),
        recommend("mfa_enforcement", "Manage the MFA enforcement policy in the UI or the identity provider",
                  "MFA enforcement policy", "not_readable", UI_ONLY),
        recommend("password_complexity", "Manage the password complexity policy in the UI or the identity provider",
                  "Password complexity policy", "not_readable", UI_ONLY),
        recommend("saml_configuration", "Manage SAML in the UI or the identity provider", "SAML configuration",
                  "not_readable", f"{UI_ONLY}; the SAML flags the API does return are in data.organizations"),
    ]


def get_org_security_settings() -> Dict[str, Any]:
    try:
        base_url, headers = get_base_url(), get_dd_headers()
        read_org_management = bool_setting("DATADOG_READ_ORG_MANAGEMENT", True)
        max_admin_users = int_setting("DATADOG_MAX_ADMIN_USERS", None, 0, 100_000)
        changes_days = int_setting("DATADOG_CHANGES_DAYS", 30, 1, 3650) or 0
    except (RuntimeError, SettingError) as e:
        return error_result(str(e), current_timestamp(), "bad_config")

    now = datetime.now(timezone.utc)
    reads = Reads(base_url, headers)

    payload = reads.one(LIST_CONFIGS, ORG_CONFIGS_PATH, "data", list)
    configs = None if payload is None else [org_config(c) for c in payload["data"]]
    orgs, ip_list, domains = None, None, None
    if read_org_management:
        payload = reads.one(LIST_ORGS, ORGS_PATH, "orgs", list)
        orgs = None if payload is None else [organization(o) for o in payload["orgs"]]
        payload = reads.one(GET_IP_ALLOWLIST, IP_ALLOWLIST_PATH, "data", dict)
        ip_list = None if payload is None else ip_allowlist(payload)
        payload = reads.one(GET_DOMAIN_ALLOWLIST, DOMAIN_ALLOWLIST_PATH, "data", dict)
        domains = None if payload is None else domain_allowlist(payload)
    walked = reads.every(LIST_ROLES, ROLES_PATH)
    roles = None if walked is None or not complete(walked) else [
        {"name": attributes(r).get("name"), "user_count": attributes(r).get("user_count")} for r in walked]
    latest, audit_answered = latest_audit_event(reads, SEARCH_AUDIT, "now-24h")

    records = recommendations(reads, roles, max_admin_users, latest, audit_answered)
    by_id = {r["id"]: r for r in records}
    entries = ip_list["entries"] if ip_list else None
    not_read = [{"setting": name, "permission": permission, "reason": NOT_COLLECTED
                 if op in ORG_MANAGEMENT_READS and not read_org_management else reads.reason(op)}
                for op, (name, permission) in SETTINGS.items()
                if reads.failure(op) or (op in ORG_MANAGEMENT_READS and not read_org_management)]

    return reads.finish({
        "status": "success",
        "api_endpoint": f"{base_url}{ORG_CONFIGS_PATH}",
        "api_endpoints_additional": [f"{base_url}{p}" for p in (
            *((ORGS_PATH, IP_ALLOWLIST_PATH, DOMAIN_ALLOWLIST_PATH) if read_org_management else ()),
            ROLES_PATH, AUDIT_SEARCH_PATH)],
        "data": {
            "guide": GUIDE,
            "recommendations": records,
            "org_configs": configs,
            "organizations": orgs,
            "ip_allowlist": ip_list,
            "domain_allowlist": domains,
            "settings_not_read": not_read,
        },
        "summary": {
            "recommendations_total": len(records),
            "recommendations_by_result": {r: sum(1 for x in records if x["result"] == r) for r in RESULTS},
            "recommendations_that_differ": None if roles is None or not audit_answered else [
                r["id"] for r in records if r["result"] == "differs"],
            "admin_role_users": by_id["limit_admin_role"]["value"],
            "max_admin_users": max_admin_users,
            "custom_roles_with_users": by_id["use_custom_roles"]["value"],
            "latest_audit_event_at": latest,
            "ip_allowlist_enabled": ip_list["enabled"] if ip_list else None,
            "ip_allowlist_entries": None if entries is None else len(entries),
            "ip_allowlist_allows_any_address": None if entries is None else any(
                allows_any_address(e["cidr_block"]) for e in entries),
            "domain_allowlist_enabled": domains["enabled"] if domains else None,
            "domain_allowlist_domains": None if not domains or domains["domains"] is None else len(domains["domains"]),
            "organizations_total": None if orgs is None else len(orgs),
            "organizations_with_saml_enabled": None if orgs is None else count_true(o["saml_enabled"] for o in orgs),
            "organizations_requiring_saml": None if orgs is None else count_true(
                o["saml_required_for_all_users"] for o in orgs),
            "organizations_sharing_widgets": None if orgs is None else count_true(
                o["widget_sharing_outside_datadog"] for o in orgs),
            "org_configs_total": None if configs is None else len(configs),
            "changes_days": changes_days,
            "org_configs_changed_recently": None if configs is None else [
                c["name"] for c in configs if changed_within(c, changes_days, now)],
            "ip_allowlist_entries_changed_recently": None if entries is None else sum(
                1 for e in entries if changed_within(e, changes_days, now)),
            "settings_not_read": [s["setting"] for s in not_read],
        },
        "retrieved_at": current_timestamp(),
    })


def main() -> int:
    return run_fetcher("datadog_org_security_settings.json", get_org_security_settings, logger)


if __name__ == "__main__":
    sys.exit(main())
