#!/usr/bin/env python3
"""Datadog organization security settings, beside each recommendation of Datadog's secure configuration guide."""

import ipaddress
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))

from datadog_access import (  # noqa: E402
    ADMIN_ROLE,
    AUDIT_SEARCH_PATH,
    MANAGED_ROLES,
    ORG_CONFIGS_PATH,
    PERMISSIONS,
    Reads,
    SettingError,
    attributes,
    audit_event,
    bool_setting,
    changed_within,
    complete,
    count_true,
    event_older_than_7_days,
    int_setting,
    without_keys,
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
SEARCH_KEPT = "Datadog search audit events older than 7 days"

# The name of each read, and its path.
SETTINGS = {
    LIST_CONFIGS: ("org_configs", ORG_CONFIGS_PATH),
    LIST_ORGS: ("organizations", ORGS_PATH),
    GET_IP_ALLOWLIST: ("ip_allowlist", IP_ALLOWLIST_PATH),
    GET_DOMAIN_ALLOWLIST: ("domain_allowlist", DOMAIN_ALLOWLIST_PATH),
    LIST_ROLES: ("roles", ROLES_PATH),
    SEARCH_AUDIT: ("audit_trail", AUDIT_SEARCH_PATH),
    SEARCH_KEPT: ("audit_trail", AUDIT_SEARCH_PATH),
}
# What each read that needs org_management would show, and which changes the audit trail evidence counts instead.
ORG_MANAGEMENT_READS = {
    LIST_ORGS: ("the SAML flags and widget sharing of each organization (changes to widget sharing are not counted)",
                "saml_configuration"),
    GET_IP_ALLOWLIST: ("whether only listed networks can reach the Datadog UI and API, and which", "ip_allowlist"),
    GET_DOMAIN_ALLOWLIST: ("whether only listed email domains can get notifications, and which", "domain_allowlist"),
}
SKIPPED_MESSAGE = ("Not read, because the read_org_management setting is false: the organization record (SAML flags and "
                   "widget sharing){}. Every other read is complete.")
NO_IP_ALLOWLIST = "none_for_this_organization"
NO_IP_ALLOWLIST_MESSAGE = (
    "Datadog has no IP allowlist for this organization: it answered 404 (not found) for it, and gave the organization "
    "record, which needs the same permission. The IP allowlist figures are null for that reason. This is not a failed "
    "read, and not an allowlist that is turned off. Every other read is complete.")
NOT_COLLECTED = "not collected: the read_org_management setting is false"

# The settings in the org_configs list about sign-in, sessions, invitations, sharing, audit and tokens: the values that
# count as an answer (whole seconds for int), and what it shows. Datadog documents none of these names, so the evidence
# keeps its description beside each value.
SECURITY_SETTINGS: Dict[str, Tuple[Any, str]] = {
    "mfa_enforcement": (bool, "false: MFA is not required for sign-ins with an email and password. true: the policy may "
                              "only be available to set, so it doesn't show that MFA is required. Neither says anything "
                              "about people who sign in through SSO, whose MFA the identity provider holds"),
    "max_session_duration": (int, "the longest a web session lasts, in seconds"),
    "idle_session_timeout": (bool, "true: people are signed out after a time without activity, 30 minutes in Datadog's docs"),
    "admin_only_invites": (bool, "true: only admins can invite people"),
    "30d_invite_expiration": (bool, "true: an invitation is valid for 30 days; false: for 2 days"),
    "is_open_shared_dashboards_enabled": (bool, "true: open shared dashboards can be made; not whether any exist"),
    "is_invite_shared_dashboards_enabled": (bool, "true: invite-only shared dashboards can be made; not whether any exist"),
    "is_embed_shared_dashboards_enabled": (bool, "true: embeddable shared dashboards can be made; not whether any exist"),
    "embedded_graphs_enabled": (bool, "true: embeddable graphs can be made; not whether any exist"),
    "widget_copy_paste_public_urls": (("public", "private", "disabled"), "public: anyone with the link to a copied widget "
                                      "can view it; private: only people in the organization; disabled: no preview"),
    "restrict_export_to_csv": (bool, "true: logs and APM traces can't be exported to CSV"),
    "audit_trail_enabled": (bool, "whether Audit Trail's paid features are on"),
    "personal_access_token_max_ttl_seconds": (int, "the longest life of a newly created personal access token, in "
                                                   "seconds"),
    "otr_app_keys_enabled": (bool, "true: an application key's value can be seen only when the key is made"),
}

UI_ONLY = "Datadog's guide says this is managed in the Datadog UI or the identity provider, not through the API"


def org_config(item: Dict[str, Any]) -> Dict[str, Any]:
    attrs = attributes(item)
    return {k: attrs.get(k) for k in ("name", "description", "value_type", "value", "modified_at")}


def reading(value: Any, answers: Any) -> Any:
    """`value` when it is one of the `answers` a setting can give, else None."""
    if answers is bool:
        return value if isinstance(value, bool) else None
    if answers is int:
        whole = type(value) is int or (type(value) is float and value.is_integer())
        return int(value) if whole and value > 0 else None
    return value if value in answers else None


def security_setting(name: str, configs: Dict[str, Dict[str, Any]], failed: Optional[str]) -> Dict[str, Any]:
    answers, shows = SECURITY_SETTINGS[name]
    attrs = configs.get(name)
    value = reading(attrs["value"], answers) if attrs else None
    why = None if value is not None else failed or (
        "Datadog sent a value of another kind; data.org_configs has it" if attrs else "Datadog didn't list this setting")
    return {"name": name, "value": value, "description": (attrs or {}).get("description"),
            "modified_at": (attrs or {}).get("modified_at"), "shows": shows, "unknown_because": why}


def configured_domains(configs: Dict[str, Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """The domain allowlist as the org_configs list gives it; None when that holds neither its state nor its domains."""
    enabled = reading((configs.get("enable_domain_allowlist") or {}).get("value"), bool)
    listed = (configs.get("domain_allowlist") or {}).get("value")
    domains = listed if isinstance(listed, list) and all(isinstance(d, str) for d in listed) else None
    return None if enabled is None and domains is None else {"enabled": enabled, "domains": domains}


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


def allows_any_address(entries: List[Dict[str, Any]]) -> Optional[bool]:
    """Whether an entry covers every address; None when none does but one can't be read as a network."""
    unreadable = False
    for entry in entries:
        try:
            if ipaddress.ip_network(str(entry["cidr_block"]), strict=False).prefixlen == 0:
                return True
        except ValueError:
            unreadable = True
    return None if unreadable else False


def allowlist(reads: Reads, operation: str, path: str, items: str,
              may_be_absent: bool = False) -> Optional[Dict[str, Any]]:
    """An allowlist's `enabled` and its list at `items`; None, as a failed read, when either is missing."""
    payload = reads.one(operation, path, "data", dict, may_be_absent=may_be_absent)
    if payload is None:
        return None
    attrs = attributes(payload["data"])
    if not isinstance(attrs.get("enabled"), bool) or not isinstance(attrs.get(items), list):
        reads.add_failure(operation, f"the answer has no enabled flag or no {items} list")
        return None
    return attrs


def network(entry: Any, days: int, now: datetime) -> Dict[str, Any]:
    attrs = attributes((entry.get("data") if isinstance(entry, dict) else None) or {})
    return {"cidr_block": attrs.get("cidr_block"), "note": without_keys(attrs.get("note")),
            "created_at": attrs.get("created_at"), "modified_at": attrs.get("modified_at"),
            "changed_recently": changed_within(attrs, ("created_at", "modified_at"), days, now)}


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
    if any(type(c) is not int for c in counts) or not all(r["name"] for r in roles):
        return recommend(*text, "not_readable", "a role came back with no name or no user count")
    in_use = sum(1 for c in counts if c)
    if not in_use:
        return recommend(*text, "differs", "no custom role has a user", in_use)
    return recommend(*text, "not_judged", "the API can't show which role each person uses day to day", in_use)


def audit_trail(reads: Reads, enabled: Optional[bool], latest: Optional[str], kept: Optional[str]) -> Dict[str, Any]:
    text = ("enable_audit_trail", "Enable Audit Trail to monitor Datadog Admin Role activity",
            "audit_trail_enabled, the newest audit event in the last 24 hours, and the oldest from 8 to 90 days ago")
    value = {"audit_trail_enabled": enabled, "latest_event_at": latest, "event_older_than_7_days_at": kept}
    failed = reads.reason(SEARCH_AUDIT) or reads.reason(SEARCH_KEPT)
    if enabled is False:
        events = (f"the events were not read: {failed}" if failed else
                  "an event older than 7 days shows that it was enabled before" if kept else
                  "Datadog holds no event older than 7 days, which fits")
        return recommend(*text, "differs", f"audit_trail_enabled is false; {events}", value)
    if failed:
        return recommend(*text, "not_readable", failed)
    if enabled and latest:
        return recommend(*text, "meets", "audit_trail_enabled is true, and Audit Trail recorded an event in the last 24 "
                         "hours", value)
    if enabled:
        return recommend(*text, "not_judged", "audit_trail_enabled is true, but there is no event from the last 24 hours to "
                         "show that it records", value)
    if kept:
        return recommend(*text, "not_judged", "an event older than 7 days shows that it was enabled, but Datadog keeps newer "
                         "ones with Audit Trail disabled too, so this doesn't show that it still is", value)
    return recommend(*text, "not_judged", "no event older than 7 days, and Datadog keeps newer ones with Audit Trail "
                     "disabled too, so this shows neither on nor off", value)


def mfa_enforcement(setting: Dict[str, Any], orgs: Optional[List[Dict[str, Any]]]) -> Dict[str, Any]:
    text = ("mfa_enforcement", "Manage the MFA enforcement policy in the UI or the identity provider",
            "mfa_enforcement, Datadog's own MFA for sign-ins with an email and password")
    required = setting["value"]
    if required is None:
        return recommend(*text, "not_readable", setting["unknown_because"])
    if required:
        return recommend(*text, "not_judged", "Datadog's description can also mean that an admin may set the policy, so true "
                         "doesn't show that MFA is required", required)
    if orgs and all(o["saml_required_for_all_users"] is True for o in orgs):
        return recommend(*text, "not_judged", "MFA is not required for sign-ins with a password, but everyone has to sign in "
                         "with SAML, so MFA is up to the identity provider", required)
    return recommend(*text, "differs", "MFA is not required for sign-ins with an email and password. This says nothing about "
                     "people who sign in through SSO, whose MFA the identity provider holds", required)


def recommendations(reads: Reads, roles: Optional[List[Dict[str, Any]]], limit: Optional[int],
                    settings: Dict[str, Dict[str, Any]], latest: Optional[str], kept: Optional[str],
                    orgs: Optional[List[Dict[str, Any]]], read_org_management: bool) -> List[Dict[str, Any]]:
    flags = "are in data.organizations" if read_org_management else f"were {NOT_COLLECTED}"
    return [
        admin_access(reads, roles, limit),
        custom_roles(reads, roles),
        audit_trail(reads, settings["audit_trail_enabled"]["value"], latest, kept),
        recommend("review_user_access", "Regularly review user access, including the Datadog Admin Role",
                  "Access reviews", "not_readable", "no API shows that a review took place"),
        recommend("separate_duties", "Separate duties wherever possible, assigning the least amount of privilege "
                  "possible for associated job functions", "Privilege by job function", "not_readable",
                  "no API holds job functions; the evidence set EVD-DD-USERS-ROLES lists who has which permissions"),
        recommend("sso_configuration", "Manage SSO in the UI or the identity provider", "SSO configuration",
                  "not_readable", UI_ONLY),
        mfa_enforcement(settings["mfa_enforcement"], orgs),
        recommend("password_complexity", "Manage the password complexity policy in the UI or the identity provider",
                  "Password complexity policy", "not_readable", UI_ONLY),
        recommend("saml_configuration", "Manage SAML in the UI or the identity provider", "SAML configuration",
                  "not_readable", f"{UI_ONLY}; the SAML flags the API does return {flags}"),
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
    reads = Reads(base_url, headers, {"org_management": "To run without org_management, set read_org_management to false."})

    payload = reads.one(LIST_CONFIGS, ORG_CONFIGS_PATH, "data", list)
    if payload and not all(attributes(c).get("name") and "value" in attributes(c) for c in payload["data"]):
        reads.add_failure(LIST_CONFIGS, "a setting came back without its name or value")
        payload = None
    configs = None if payload is None else payload["data"]
    by_name = {attributes(c)["name"]: attributes(c) for c in configs or []}
    changed = {name: changed_within(attrs, ("modified_at",), changes_days, now) for name, attrs in by_name.items()}
    settings = {name: security_setting(name, by_name, reads.reason(LIST_CONFIGS)) for name in SECURITY_SETTINGS}
    contacts = (by_name.get("security_contacts") or {}).get("value")
    orgs, ip_list, domains = None, None, None
    if read_org_management:
        payload = reads.one(LIST_ORGS, ORGS_PATH, "orgs", list, never_empty=True)
        orgs = None if payload is None else [organization(o) for o in payload["orgs"]]
        # The organization record needs the same permission: once it was read, a 404 here isn't about access.
        ip_list = allowlist(reads, GET_IP_ALLOWLIST, IP_ALLOWLIST_PATH, "entries", may_be_absent=orgs is not None)
        domains = allowlist(reads, GET_DOMAIN_ALLOWLIST, DOMAIN_ALLOWLIST_PATH, "domains")
    ip_read = ("skipped" if not read_org_management else NO_IP_ALLOWLIST if GET_IP_ALLOWLIST in reads.absent else
               "failed" if ip_list is None else "read")
    domains_from = DOMAIN_ALLOWLIST_PATH if domains else None
    if domains is None:
        domains = configured_domains(by_name)
        domains_from = ORG_CONFIGS_PATH if domains else None
    walked = reads.every(LIST_ROLES, ROLES_PATH, never_empty=True)
    roles = None if walked is None or not complete(walked) else [
        {"name": attributes(r).get("name"), "user_count": attributes(r).get("user_count")} for r in walked]
    latest, answered = audit_event(reads, SEARCH_AUDIT, "now-24h")
    kept = event_older_than_7_days(reads, SEARCH_KEPT, now)[0] if answered else None

    records = recommendations(reads, roles, max_admin_users, settings, latest, kept, orgs, read_org_management)
    by_id = {r["id"]: r for r in records}
    judged = [by_id[i]["result"] for i in (
        "limit_admin_role", "use_custom_roles", "enable_audit_trail", "mfa_enforcement")]
    entries = None if ip_list is None else [network(e, changes_days, now) for e in ip_list["entries"]]
    # A skipped domain allowlist is still known when the org_configs list holds both its state and its domains.
    replaced = domains is not None and None not in domains.values()
    skipped = () if read_org_management else tuple(
        op for op in ORG_MANAGEMENT_READS if op != GET_DOMAIN_ALLOWLIST or not replaced)
    not_read = []
    for op, (name, path) in SETTINGS.items():
        if op in skipped or reads.failure(op):
            row = {"setting": name, "permission": PERMISSIONS[path],
                   "reason": NOT_COLLECTED if op in skipped else reads.reason(op)}
            if op in ORG_MANAGEMENT_READS:
                shows, changes = ORG_MANAGEMENT_READS[op]
                row.update(would_show=shows, changes_are_counted_in=f"EVD-DD-AUDIT-TRAIL, setting_changes.{changes}")
            not_read.append(row)
    message = SKIPPED_MESSAGE.format(
        " and the IP allowlist" if replaced else ", the IP allowlist and the domain allowlist") if skipped else (
        NO_IP_ALLOWLIST_MESSAGE if ip_read == NO_IP_ALLOWLIST else None)

    return reads.finish({
        "status": "success",
        **({"message": message} if message else {}),
        "api_endpoint": f"{base_url}{ORG_CONFIGS_PATH}",
        "api_endpoints_additional": [f"{base_url}{p}" for p in (
            *((ORGS_PATH, IP_ALLOWLIST_PATH, DOMAIN_ALLOWLIST_PATH) if read_org_management else ()),
            ROLES_PATH, AUDIT_SEARCH_PATH)],
        "data": {
            "guide": GUIDE,
            "recommendations": records,
            "security_settings": list(settings.values()),
            "org_configs": None if configs is None else [org_config(c) for c in configs],
            "organizations": orgs,
            "ip_allowlist": None if ip_list is None else {"enabled": ip_list["enabled"], "entries": entries},
            "domain_allowlist": None if domains is None else {
                **{k: domains[k] for k in ("enabled", "domains")}, "read_from": domains_from},
            "settings_not_read": not_read,
        },
        "summary": {
            "recommendations_total": len(records),
            "recommendations_by_result": {r: sum(1 for x in records if x["result"] == r) for r in RESULTS},
            "recommendations_that_differ": None if "not_readable" in judged else [
                r["id"] for r in records if r["result"] == "differs"],
            "admin_role_users": by_id["limit_admin_role"]["value"],
            "max_admin_users": max_admin_users,
            "custom_roles_with_users": by_id["use_custom_roles"]["value"],
            "latest_audit_event_at": latest,
            "audit_event_older_than_7_days_at": kept,
            "ip_allowlist_read": ip_read,
            "ip_allowlist_enabled": ip_list["enabled"] if ip_list else None,
            "ip_allowlist_entries": None if entries is None else len(entries),
            "ip_allowlist_allows_any_address": None if entries is None else allows_any_address(entries),
            "domain_allowlist_enabled": domains["enabled"] if domains else None,
            "domain_allowlist_domains": len(domains["domains"]) if domains and domains["domains"] is not None else None,
            "domain_allowlist_read_from": domains_from,
            "security_settings": {name: setting["value"] for name, setting in settings.items()},
            "security_contacts_total": len(contacts) if isinstance(contacts, list) else None,
            "organizations_total": None if orgs is None else len(orgs),
            "organizations_with_saml_enabled": None if orgs is None else count_true(o["saml_enabled"] for o in orgs),
            "organizations_requiring_saml": None if orgs is None else count_true(
                o["saml_required_for_all_users"] for o in orgs),
            "organizations_sharing_widgets": None if orgs is None else count_true(
                o["widget_sharing_outside_datadog"] for o in orgs),
            "org_configs_total": None if configs is None else len(configs),
            "changes_days": changes_days,
            "org_configs_changed_recently": None if configs is None or None in changed.values() else [
                name for name, recent in changed.items() if recent],
            "ip_allowlist_entries_changed_recently": None if entries is None else count_true(
                e["changed_recently"] for e in entries),
            "read_org_management": read_org_management,
            "settings_not_read": [s["setting"] for s in not_read],
        },
        "retrieved_at": current_timestamp(),
    })


def main() -> int:
    return run_fetcher("datadog_org_security_settings.json", get_org_security_settings, logger)


if __name__ == "__main__":
    sys.exit(main())
