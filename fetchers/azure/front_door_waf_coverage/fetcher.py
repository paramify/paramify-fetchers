#!/usr/bin/env python3
"""Which Azure Front Door hosts and routes are protected by a blocking WAF, for one subscription."""

import logging
import os
import sys
from pathlib import Path

from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from azure_common import (  # noqa: E402
    NOT_REGISTERED,
    REGISTRATION_UNKNOWN,
    Collector,
    arm_client_kwargs,
    bad_read_scope_exit,
    build_payload,
    classify_failure_code,
    coverage_percentage,
    credential,
    failure_reason,
    model_attr,
    provider_registration_status,
    read_scope_ok,
    report_failure,
    resolve_subscription,
    resource_group_from_id,
    sanitize_for_filename,
    write_evidence,
)
from frontdoor import (  # noqa: E402
    ROUTE_SCOPE_LISTS,
    SECURITY_POLICY_API_VERSION,
    arm_key,
    cdn_api_version,
    cdn_client,
    collect_waf_policies,
    custom_domains,
    endpoints_with_routes,
    front_door_profiles,
    has_scope_fields,
    in_scope_totals,
    null_unread,
    profile_scope,
    project_reference,
    read_lists,
    route_hosts,
    route_serving,
    total,
    unread_kinds,
    waf_policy_record,
    wire,
)
from resource_exclusions import ResourceExclusions  # noqa: E402
from scope_exclusions import ScopeExclusions, excluded_item  # noqa: E402

logger = logging.getLogger("azure_front_door_waf_coverage")

SCOPE_EXCLUSIONS_ENV = "AZURE_FRONT_DOOR_SCOPE_EXCLUSIONS"
EXCLUDED_KINDS = ("custom_domain", "endpoint", "route", "host_route")
SCOPES = ("route", "domain", "profile")
# The per-profile lists this fetcher reads, and the subscription's WAF policy and rule-set definition lists.
PROFILE_LISTS = ("endpoints", "routes", "custom_domains", "security_policies", "log_categories", "log_settings")
WAF_LISTS = ("waf_policies", "rule_set_definitions")
ROUTES = tuple(sorted(ROUTE_SCOPE_LISTS))
LOG_LISTS = ("log_categories", "log_settings")
# The log-export fields a profile can't state while either log list is unread.
LOG_EXPORT_FIELDS = ("captured_log_categories", "waf_log_exported", "waf_log_destinations", "access_log_exported")
# Summary fields by the lists they are built from (the profile list too, always); each reads null when one is unread.
FIELDS_BY_LISTS = (
    (("profiles",), ("total_front_door_profiles", "premium_profiles", "standard_profiles", "skipped_profiles_by_sku")),
    (ROUTES, ("total_endpoints", "total_routes", "unrouted_custom_domains", "total_host_routes", "serving_host_routes",
              "unknown_host_routes", "host_routes_unknown_scope")),
    (("endpoints", "routes"), ("endpoints_without_routes",)),
    (("custom_domains",), ("total_custom_domains",)),
    (("security_policies",), ("total_security_policies",)),
    ((*ROUTES, "security_policies"), (*(f"host_routes_{s}_scope" for s in (*SCOPES, "none")), "profiles_with_waf_in_use")),
    ((*ROUTES, "security_policies", *WAF_LISTS), (
        "protected_host_routes", "unprotected_host_routes", "protected_host_route_percentage", "host_routes_without_waf",
        "host_routes_waf_not_blocking", "host_routes_waf_unresolved", "host_routes_partial_path_coverage",
        "host_routes_reference_inactive")),
    (LOG_LISTS, ("profiles_waf_log_exported",)),
    ((*ROUTES, "security_policies", *LOG_LISTS), ("profiles_with_waf_in_use_without_waf_log_export",)),
    ((), ("security_policies_api_version",)),
)
WAF_LOG_CATEGORY = "FrontDoorWebApplicationFirewallLog"
ACCESS_LOG_CATEGORY = "FrontDoorAccessLog"


# --- projection: the only code here that touches an azure-mgmt model ---

def project_security_policy(policy, scope_fields: bool = True) -> dict:
    """With scope_fields False (an api-version older than 2026-04-01-preview), isProfileLevel and
    associations[].routes are not returned, so both read None (unknown), never False or []."""
    props = model_attr(policy, "properties")
    params = model_attr(props, "parameters")
    return {
        "id": model_attr(policy, "id"),
        "name": model_attr(policy, "name"),
        "type": model_attr(params, "type"),
        "waf_policy_id": model_attr(model_attr(params, "waf_policy"), "id"),
        # Recorded responses return isProfileLevel false when it was never set, and routes null.
        "is_profile_level": (wire(params, "isProfileLevel") is True) if scope_fields else None,
        "associations": [
            {
                "domains": [project_reference(d) for d in (model_attr(a, "domains") or [])],
                "routes": [r.get("id") for r in (wire(a, "routes") or []) if hasattr(r, "get")] if scope_fields else None,
                "patterns_to_match": list(model_attr(a, "patterns_to_match") or []),
            }
            for a in (model_attr(params, "associations") or [])
        ],
        "deployment_status": model_attr(props, "deployment_status"),
        "provisioning_state": model_attr(props, "provisioning_state"),
    }


def project_log_category(category) -> dict:
    return {
        "name": model_attr(category, "name"),
        "category_type": model_attr(category, "category_type"),
        "category_groups": list(model_attr(category, "category_groups") or []),
    }


def project_log_setting(setting) -> dict:
    return {
        "id": model_attr(setting, "id"),
        "name": model_attr(setting, "name"),
        "workspace_id": model_attr(setting, "workspace_id"),
        "storage_account_id": model_attr(setting, "storage_account_id"),
        "event_hub_name": model_attr(setting, "event_hub_name"),
        "event_hub_authorization_rule_id": model_attr(setting, "event_hub_authorization_rule_id"),
        "marketplace_partner_id": model_attr(setting, "marketplace_partner_id"),
        "logs": [
            {
                "category": model_attr(log, "category"),
                "category_group": model_attr(log, "category_group"),
                # ARM omits `enabled` on a category never selected; absent means off.
                "enabled": bool(model_attr(log, "enabled") or False),
            }
            for log in (model_attr(setting, "logs") or [])
        ],
    }


# --- pure transforms (flat snake_case dicts in, evidence records out) ---

def setting_destinations(setting: dict) -> list[str]:
    # ARM returns "" as well as null for an unused destination.
    found = []
    if setting["workspace_id"]:
        found.append("log_analytics_workspace")
    if setting["storage_account_id"]:
        found.append("storage_account")
    if setting["event_hub_authorization_rule_id"] or setting["event_hub_name"]:
        found.append("event_hub")
    if setting["marketplace_partner_id"]:
        found.append("partner_solution")
    return found


def profile_log_export(categories: list[dict], settings: list[dict]) -> dict:
    """Which Front Door log categories some diagnostic setting exports, and where."""
    groups_of = {c["name"]: {g.lower() for g in c["category_groups"]} for c in categories if c["category_type"] == "Logs"}
    records, captured = [], {}
    for setting in settings:
        sinks = setting_destinations(setting)
        names = {log["category"] for log in setting["logs"] if log["enabled"] and log["category"]}
        groups = {log["category_group"].lower() for log in setting["logs"] if log["enabled"] and log["category_group"]}
        exports = bool(sinks) and bool(names or groups)
        records.append({**setting, "destinations": sinks, "exports_logs": exports,
                        "enabled_log_categories": sorted(names), "enabled_log_category_groups": sorted(groups)})
        if not exports:
            continue
        for name, member_of in groups_of.items():
            if name in names or "alllogs" in groups or member_of & groups:
                captured.setdefault(name, set()).update(sinks)
    return {
        "log_categories": sorted(groups_of),
        "log_settings": records,
        "captured_log_categories": sorted(captured),
        "waf_log_exported": WAF_LOG_CATEGORY in captured,
        "waf_log_destinations": sorted(captured.get(WAF_LOG_CATEGORY, ())),
        "access_log_exported": ACCESS_LOG_CATEGORY in captured,
    }


def resolve_scope(host_key: str, route_key: str, security_policies: list[dict], policies_read: bool = True):
    """Most specific WAF association for one host on one route: (scope, policy, association, other matches).

    "unknown" when nothing matches but a WAF policy's route or profile-level attachment was not returned
    (is_profile_level or routes None), or the profile's security policy list wasn't read: the host may be covered, so
    it is not reported as "none"."""
    found = {scope: [] for scope in SCOPES}
    unread = not policies_read
    for sp in security_policies:
        if sp["type"] != "WebApplicationFirewall":
            continue
        for assoc in sp["associations"]:
            domains = {arm_key(d["id"]) for d in assoc["domains"]}
            unread = unread or assoc["routes"] is None
            routes = {arm_key(r) for r in assoc["routes"] or []}
            if route_key in routes and (not domains or host_key in domains):
                found["route"].append((sp, assoc))
            elif not routes and host_key in domains:
                found["domain"].append((sp, assoc))
        unread = unread or sp["is_profile_level"] is None
        if sp["is_profile_level"]:
            found["profile"].append((sp, None))
    for scope in SCOPES:
        if found[scope]:
            sp, assoc = found[scope][0]
            return scope, sp, assoc, len(found[scope]) - 1
    return ("unknown" if unread else "none"), None, None, 0


def host_route_record(profile, endpoint, route, host, security_policies, waf_by_key, policies_read: bool = True,
                      waf_read: bool = True) -> dict:
    """With `waf_read` False the subscription's WAF policy list wasn't read, so a policy it can't find is unknown, not
    unresolved; a policy whose blocking is unknown (rule-set definitions unread) leaves protection unknown too."""
    scope, sp, assoc, competing = resolve_scope(arm_key(host["id"]), arm_key(route["id"]), security_policies, policies_read)
    waf = waf_by_key.get(arm_key(sp["waf_policy_id"])) if sp else None
    waf_unknown = sp is not None and (waf["blocking"] is None if waf else not waf_read)
    patterns = assoc["patterns_to_match"] if assoc else None
    assoc_ref = next(
        (d for d in (assoc["domains"] if assoc else []) if arm_key(d["id"]) == arm_key(host["id"])), None
    )
    assoc_active = assoc_ref["is_active"] if assoc_ref else None
    serving = route_serving(endpoint, route)

    reasons = []
    if scope == "unknown":
        pass  # not read, so neither protected nor unprotected
    elif scope == "none":
        reasons.append("no_waf")
    else:
        if waf is None and not waf_unknown:
            reasons.append("waf_unresolved")
        elif waf is not None and waf["blocking"] is False:
            reasons.append("waf_not_blocking")
        if patterns is not None and "/*" not in patterns:
            reasons.append("partial_path_coverage")
        if host["is_active"] is False or assoc_active is False:
            reasons.append("host_reference_inactive")
    return {
        "profile": profile["name"],
        "profile_sku": profile["sku"],
        "endpoint": endpoint["name"],
        "endpoint_host_name": endpoint["host_name"],
        "route": route["name"],
        "route_id": route["id"],
        "host_name": host["host_name"],
        "host_kind": host["kind"],
        "host_id": host["id"],
        "serving": serving,
        "supported_protocols": route["supported_protocols"],
        "https_redirect": route["https_redirect"],
        "effective_scope": scope,
        "security_policy": sp["name"] if sp else None,
        "security_policy_id": sp["id"] if sp else None,
        "other_matches_at_scope": competing,
        "patterns_to_match": patterns,
        "route_domain_is_active": host["is_active"],
        "association_domain_is_active": assoc_active,
        "waf_policy_id": sp["waf_policy_id"] if sp else None,
        "waf_policy": waf["name"] if waf else None,
        "waf_mode": waf["mode"] if waf else None,
        "waf_enabled_state": waf["enabled_state"] if waf else None,
        "waf_blocking": waf["blocking"] if waf else (None if scope == "unknown" or waf_unknown else False),
        "waf_not_blocking_reasons": waf["not_blocking_reasons"] if waf else [],
        "waf_disabled_managed_rules": waf["disabled_managed_rules"] if waf else None,
        "waf_default_rule_set_enabled_rules": waf["default_rule_set_enabled_rules"] if waf else None,
        "waf_default_rule_set_total_rules": waf["default_rule_set_total_rules"] if waf else None,
        "waf_default_rule_set_fully_disabled_groups": waf["default_rule_set_fully_disabled_groups"] if waf else None,
        "waf_default_rule_set_groups_without_blocking_rules": (
            waf["default_rule_set_groups_without_blocking_rules"] if waf else None
        ),
        "protected": None if serving and (scope == "unknown" or (waf_unknown and not reasons)) else serving and not reasons,
        "unprotected_reasons": reasons,
    }


def coverage_for_profile(collected: dict, waf_by_key: dict, exclusions: ScopeExclusions | None = None,
                         waf_read: bool = True) -> dict:
    profile, sps = collected["profile"], collected["security_policies"]
    unread = collected.get("unread", frozenset())
    scope = profile_scope(profile, collected["endpoints"], collected["custom_domains"], exclusions or ScopeExclusions(), unread)
    excluded_hosts, excluded_routes = scope["hosts"], scope["routes"]
    domains_by_key = {arm_key(d["id"]): d for d in collected["custom_domains"]}
    host_routes, endpoints_without_routes, routed, excluded = [], [], set(), list(scope["excluded"])
    # An endpoint whose routes weren't read can't be called routeless.
    routes_read = not unread & {"endpoints", "routes"}
    for endpoint in collected["endpoints"]:
        if routes_read and not endpoint["routes"] and arm_key(endpoint["id"]) not in excluded_hosts:
            endpoints_without_routes.append(
                {"profile": profile["name"], "endpoint": endpoint["name"], "host_name": endpoint["host_name"]}
            )
        for route in endpoint["routes"]:
            routed |= {arm_key(d["id"]) for d in route["custom_domains"]}
            for host in route_hosts(endpoint, route, domains_by_key):
                context = {"profile": profile["name"], "endpoint": endpoint["name"], "route": route["name"],
                           "host_kind": host["kind"]}
                pattern = excluded_hosts.get(arm_key(host["id"]))
                if pattern:
                    excluded.append(excluded_item("host_route", host["host_name"], pattern, **context))
                elif arm_key(route["id"]) in excluded_routes:
                    excluded.append(excluded_item("host_route", host["host_name"], None, reason="route_excluded", **context))
                else:
                    host_routes.append(host_route_record(profile, endpoint, route, host, sps, waf_by_key,
                                                         "security_policies" not in unread, waf_read))
    domains = [d for d in collected["custom_domains"] if arm_key(d["id"]) not in excluded_hosts]
    unrouted = [
        {"profile": profile["name"], "custom_domain": d["name"], "host_name": d["host_name"]}
        for d in domains
        if routes_read and arm_key(d["id"]) not in routed
    ]
    return {
        "host_routes": host_routes,
        "endpoints_without_routes": endpoints_without_routes,
        "unrouted_custom_domains": unrouted,
        "excluded": excluded,
        # An endpoint whose own host name is out of scope still counts while it carries an in-scope route.
        "endpoint_count": None if unread & ROUTE_SCOPE_LISTS
        else sum(1 for e in collected["endpoints"] if arm_key(e["id"]) not in excluded_hosts
                 or any(arm_key(r["id"]) not in excluded_routes for r in e["routes"])),
        "route_count": None if unread & ROUTE_SCOPE_LISTS
        else sum(1 for e in collected["endpoints"] for r in e["routes"] if arm_key(r["id"]) not in excluded_routes),
        "custom_domain_count": None if "custom_domains" in unread else len(domains),
        "in_scope": {**scope["in_scope"], "host_routes": None if unread & ROUTE_SCOPE_LISTS else len(host_routes)},
    }


def profile_waf_in_use(host_routes: list[dict]):
    """True when a serving host-route has a WAF applied; None when none does but one's coverage was not read
    (unknown scope), since that host-route may have one; else False."""
    serving = [h for h in host_routes if h["serving"]]
    if any(h["effective_scope"] not in ("none", "unknown") for h in serving):
        return True
    return None if any(h["effective_scope"] == "unknown" for h in serving) else False


def summarize(profiles, skipped_by_sku, host_routes, endpoints_without_routes, unrouted, security_policies,
              unread=frozenset()) -> dict:
    """`unread` names the lists unread in any in-scope profile, and the WAF lists if unread (see FIELDS_BY_LISTS)."""
    serving = [h for h in host_routes if h["serving"]]
    waf_profiles = [p for p in profiles if p["waf_in_use"]]
    unprotected = [h for h in serving if h["protected"] is False]
    unknown = [h for h in serving if h["protected"] is None]

    # While any serving host-route's coverage was not read (Azure Government), every count of protected or
    # unprotected host-routes, and of the reasons, is only a lower bound, so each reads null rather than a number
    # a check could pass on.
    def known(count: int):
        return None if unknown else count

    def reason(name: str):
        return known(sum(1 for h in serving if name in h["unprotected_reasons"]))

    protected = len(serving) - len(unprotected) - len(unknown)
    # A profile whose WAF use is unknown counts as a log-export gap unless it exports its WAF log anyway.
    unknown_waf_profiles = [p for p in profiles if p["waf_in_use"] is None]
    unknown_log_gap = any(not p["waf_log_exported"] for p in unknown_waf_profiles)
    summary = {
        "total_front_door_profiles": len(profiles),
        "premium_profiles": sum(1 for p in profiles if p["sku"] == "Premium_AzureFrontDoor"),
        "standard_profiles": sum(1 for p in profiles if p["sku"] == "Standard_AzureFrontDoor"),
        "skipped_profiles_by_sku": skipped_by_sku,
        "total_endpoints": total(p["endpoint_count"] for p in profiles),
        "endpoints_without_routes": len(endpoints_without_routes),
        "total_routes": total(p["route_count"] for p in profiles),
        "total_custom_domains": total(p["custom_domain_count"] for p in profiles),
        "unrouted_custom_domains": len(unrouted),
        "total_security_policies": len(security_policies),
        "total_host_routes": len(host_routes),
        "serving_host_routes": len(serving),
        "protected_host_routes": known(protected),
        "unprotected_host_routes": known(len(unprotected)),
        "unknown_host_routes": len(unknown),
        # A share of hosts can't be stated while some hosts' coverage was not read.
        "protected_host_route_percentage": known(coverage_percentage(protected, len(serving))),
        "host_routes_without_waf": reason("no_waf"),
        "host_routes_waf_not_blocking": reason("waf_not_blocking"),
        "host_routes_waf_unresolved": reason("waf_unresolved"),
        "host_routes_partial_path_coverage": reason("partial_path_coverage"),
        "host_routes_reference_inactive": reason("host_reference_inactive"),
        **{f"host_routes_{s}_scope": sum(1 for h in serving if h["effective_scope"] == s) for s in (*SCOPES, "none", "unknown")},
        "profiles_with_waf_in_use": None if unknown_waf_profiles else len(waf_profiles),
        "profiles_waf_log_exported": sum(1 for p in profiles if p["waf_log_exported"]),
        "profiles_with_waf_in_use_without_waf_log_export": (
            None if unknown_log_gap else sum(1 for p in waf_profiles if not p["waf_log_exported"])
        ),
        "security_policies_api_version": cdn_api_version(SECURITY_POLICY_API_VERSION),
    }
    return null_unread(summary, FIELDS_BY_LISTS, unread)


# --- collection (lazy azure imports) ---

def collect_profiles(subscription_id, cred, collector: Collector, exclusions: ResourceExclusions | None = None,
                     excluded: list | None = None) -> tuple[list[dict] | None, dict]:
    """Profiles the exclusions take out are appended to `excluded` and get no further reads; None when the profile
    list wasn't read."""
    from azure.mgmt.monitor import MonitorManagementClient

    cdn = cdn_client(subscription_id, cred, collector)
    cdn_sp = cdn_client(subscription_id, cred, collector, api_version=SECURITY_POLICY_API_VERSION)
    scope_fields = has_scope_fields(cdn_api_version(SECURITY_POLICY_API_VERSION))
    monitor = collector.guard(
        "monitor.MonitorManagementClient (init)",
        lambda: MonitorManagementClient(credential=cred, subscription_id=subscription_id, **arm_client_kwargs()),
    )
    if cdn is None or cdn_sp is None or monitor is None:
        return None, {}

    profiles, skipped = front_door_profiles(cdn, collector)
    if profiles is None:
        return None, skipped
    if exclusions:
        # A Front Door profile is global, so location: reaches it only as location:global.
        profiles, out = exclusions.split(profiles, "profile", location=lambda p: "global")
        if excluded is not None:
            excluded += out
    collected = []
    for profile in profiles:
        rg, name = resource_group_from_id(profile["id"]), profile["name"]
        # The SDK substitutes resource_uri after a "/", so a leading slash would double it.
        uri = (profile["id"] or "").lstrip("/")
        collected.append(read_lists({
            "profile": profile,
            "endpoints": endpoints_with_routes(cdn, collector, profile),
            "custom_domains": custom_domains(cdn, collector, profile),
            "security_policies": collector.guard(
                f"cdn.security_policies.list_by_profile({name})",
                lambda: [project_security_policy(s, scope_fields) for s in cdn_sp.security_policies.list_by_profile(rg, name)],
            ),
            "log_categories": collector.guard(
                f"monitor.diagnostic_settings_category.list({name})",
                lambda: [project_log_category(c) for c in monitor.diagnostic_settings_category.list(resource_uri=uri)],
            ),
            "log_settings": collector.guard(
                f"monitor.diagnostic_settings.list({name})",
                lambda: [project_log_setting(s) for s in monitor.diagnostic_settings.list(resource_uri=uri)],
            ),
        }))
    return collected, skipped


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    # The azure SDKs log every HTTP request at INFO, which would bury the runner's stderr tail.
    logging.getLogger("azure").setLevel(logging.WARNING)
    load_dotenv()

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    collector = Collector(logger)

    if not read_scope_ok(collector):
        return bad_read_scope_exit(collector, output_dir, "azure_front_door_waf_coverage")
    sub = resolve_subscription(collector)
    subscription_id = sub["subscription_id"]
    cred = collector.guard("azure.identity.DefaultAzureCredential", credential)

    collected: list[dict] | None = None
    skipped_by_sku: dict = {}
    waf_by_key: dict = {}
    waf_unread: set = set(WAF_LISTS)
    resources = ResourceExclusions.from_env()
    resources.record_invalid(collector)
    excluded: list[dict] = []
    registration = REGISTRATION_UNKNOWN
    if subscription_id and cred is not None:
        registration = provider_registration_status(collector, subscription_id, cred, "Microsoft.Cdn")
        if registration == NOT_REGISTERED:
            logger.warning("Microsoft.Cdn is not registered on subscription %s", subscription_id)
        collected, skipped_by_sku = collect_profiles(subscription_id, cred, collector, resources, excluded)
        # Every WAF policy, excluded ones too, so an in-scope host's verdict holds when its policy is excluded.
        waf_policies, definitions = collect_waf_policies(subscription_id, cred, collector)
        waf_by_key = {arm_key(p["id"]): waf_policy_record(p, definitions) for p in waf_policies or []}
        waf_unread = {name for name, read in (("waf_policies", waf_policies is not None),
                                              ("rule_set_definitions", definitions.get("read", True))) if not read}
    elif not subscription_id:
        collector.record(
            "resolve_subscription",
            RuntimeError(
                "no subscription id (set AZURE_SUBSCRIPTION_ID or configure an "
                "ambient Azure credential that can list subscriptions)"
            ),
        )

    if collected is None:
        resources.mark_unread()
    resources.warn_unmatched(logger)
    listed = collected is not None
    collected = collected or []
    # Scope exclusions apply to the profiles left in scope.
    exclusions = ScopeExclusions.from_env(SCOPE_EXCLUSIONS_ENV, kinds=("route",))
    exclusions.record_invalid(collector, SCOPE_EXCLUSIONS_ENV)
    profiles, host_routes, no_routes, unrouted, security_policies, scopes = [], [], [], [], [], []
    for c in collected:
        cov = coverage_for_profile(c, waf_by_key, exclusions, "waf_policies" not in waf_unread)
        unread = c.get("unread", frozenset())
        logs = profile_log_export(c["log_categories"], c["log_settings"])
        if unread & set(LOG_LISTS):
            logs.update(dict.fromkeys(LOG_EXPORT_FIELDS))
        waf_in_use = profile_waf_in_use(cov["host_routes"])
        # A host-route that wasn't read may have a WAF applied.
        if waf_in_use is False and unread & ROUTE_SCOPE_LISTS:
            waf_in_use = None
        scopes.append(cov["in_scope"])
        host_routes += cov["host_routes"]
        no_routes += cov["endpoints_without_routes"]
        unrouted += cov["unrouted_custom_domains"]
        excluded += cov["excluded"]
        security_policies += [{**sp, "profile": c["profile"]["name"]} for sp in c["security_policies"]]
        profiles.append({
            **c["profile"],
            **logs,
            "waf_in_use": waf_in_use,
            "endpoint_count": cov["endpoint_count"],
            "route_count": cov["route_count"],
            "custom_domain_count": cov["custom_domain_count"],
            "security_policy_count": len(c["security_policies"]),
        })

    evidence = build_payload(
        subscription_id=subscription_id,
        subscription_source=sub["subscription_source"],
        collector=collector,
        results={
            "host_routes": host_routes,
            "endpoints_without_routes": no_routes,
            "unrouted_custom_domains": unrouted,
            "security_policies": security_policies,
            "profiles": profiles,
            "provider_registration_status": registration,
            "excluded": excluded,
        },
        summary={
            **summarize(profiles, skipped_by_sku, host_routes, no_routes, unrouted, security_policies,
                        unread_kinds(collected, listed, PROFILE_LISTS) | waf_unread),
            "provider_registration_status": registration,
            **exclusions.summary(excluded, EXCLUDED_KINDS, {
                name: n if listed else None
                for name, n in {**in_scope_totals(scopes), "host_routes": total(s["host_routes"] for s in scopes)}.items()}),
            **resources.summary(excluded, ("profile",), {"profiles": len(profiles) if listed else None}),
        },
    )
    exclusions.warn_unmatched(logger)
    filename = f"azure_front_door_waf_coverage_{sanitize_for_filename(subscription_id or 'unknown')}.json"
    path = write_evidence(output_dir, filename, evidence)

    if not collector.ok:
        report_failure(failure_reason(collector.failures), classify_failure_code(collector.failures))
        return 1
    logger.info("Evidence saved to %s", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
