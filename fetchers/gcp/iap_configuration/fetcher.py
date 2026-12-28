#!/usr/bin/env python3
"""Identity-Aware Proxy in one project: which applications it fronts, who may pass, its settings, and tunnel access."""

import logging
import os
import re
import sys
from pathlib import Path

from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
import gcp_common  # noqa: E402
from gcp_common import (  # noqa: E402
    CLOUD_PLATFORM_SCOPE,
    Collector,
    basename,
    build_payload,
    credentials,
    dig,
    first,
    list_all,
    location_ids,
    not_found,
    resolve_project,
    rest_service,
    sanitize_for_filename,
    service_disabled,
    write_evidence,
    report_failure,
)

logger = logging.getLogger("gcp_iap_configuration")

# The IAP API accepts no scope but cloud-platform, and every other method called here accepts it too.
SCOPES = [CLOUD_PLATFORM_SCOPE]

WEB_ACCESSOR_ROLE = "roles/iap.httpsResourceAccessor"
TUNNEL_ACCESSOR_ROLE = "roles/iap.tunnelResourceAccessor"
# Owner holds the tunnel permissions (iap.tunnelInstances.accessViaIAP) but not the web one.
OWNER_ROLE = "roles/owner"
PROJECT_ROLES = (WEB_ACCESSOR_ROLE, TUNNEL_ACCESSOR_ROLE, OWNER_ROLE)
PUBLIC_MEMBERS = ("allAuthenticatedUsers", "allUsers")

# IAP fronts Application Load Balancers only: these schemes, with an HTTP family protocol.
IAP_SCHEMES = ("EXTERNAL", "EXTERNAL_MANAGED", "INTERNAL_MANAGED")
EXTERNAL_SCHEMES = ("EXTERNAL", "EXTERNAL_MANAGED")
HTTP_PROTOCOLS = ("HTTP", "HTTPS", "HTTP2", "H2C")
OPEN_INGRESS = "INGRESS_TRAFFIC_ALL"

# One policy read per VM instance, so the instance level is capped; the summary says when the cap was reached.
MAX_TUNNEL_INSTANCE_POLICIES = 200

WEB_LEVELS = ("project_iam", "web", "web_type", "web_service")
TUNNEL_LEVELS = ("project_iam", "tunnel", "tunnel_zone", "tunnel_instance", "tunnel_location", "tunnel_dest_group")

_ACCESS_LEVEL = re.compile(r"accessPolicies/[^/\s\"']+/accessLevels/[A-Za-z0-9_]+")
_LEVEL_TEST = re.compile(
    r"""^["'](accessPolicies/[^/\s"']+/accessLevels/[A-Za-z0-9_]+)["']\s+in\s+request\.auth\.access_levels$""")
_URL = re.compile(r"https?://\S+")
_PROJECT_NAMED = re.compile(r"\bprojects?[\s/:=]+['\"]?([a-z0-9][a-z0-9.:-]*)", re.IGNORECASE)


# --- pure transforms ---

def access_levels_named(expression) -> list[str]:
    """Access level resource names written in a condition expression, each once. The expression is not evaluated."""
    return sorted(set(_ACCESS_LEVEL.findall(expression or "")))


def _top_level(text: str) -> tuple[list[str], bool]:
    """(the && terms outside any bracket or quoted text, whether an || or a ?: stands outside them)."""
    terms, alternation, depth, quote, start, i = [], False, 0, None, 0, 0
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 1
            elif ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif depth == 0 and text.startswith("&&", i):
            terms.append(text[start:i])
            i += 1
            start = i + 1
        elif depth == 0 and (ch == "?" or text.startswith("||", i)):
            alternation = True
        i += 1
    terms.append(text[start:])
    return [term.strip() for term in terms], alternation


def _wrapped(term: str) -> bool:
    """True when one pair of parentheses encloses the whole term."""
    if not (term.startswith("(") and term.endswith(")")):
        return False
    depth, quote, i = 0, None, 0
    while i < len(term):
        ch = term[i]
        if quote:
            if ch == "\\":
                i += 1
            elif ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0 and i < len(term) - 1:
                return False
        i += 1
    return depth == 0


def access_levels_required(expression) -> list[str]:
    """Access levels a request must hold for the condition to be true, by a narrow reading that evaluates nothing.

    Only a condition that is a plain AND of terms counts, and of those only the terms written exactly as
    "<level>" in request.auth.access_levels. An OR or a ?: beside the test, a negated or compared test, or a test
    inside a function call gives no level: a level that is named but optional must not read as required.
    """
    terms, alternation = _top_level(expression or "")
    if alternation:
        return []
    found: set = set()
    for term in terms:
        if _wrapped(term):
            found.update(access_levels_required(term[1:-1]))
        else:
            match = _LEVEL_TEST.match(term)
            if match:
                found.add(match.group(1))
    return sorted(found)


def binding_records(policy: dict, resource: str, level: str, roles: tuple = ()) -> list[dict]:
    """One record per binding of an IAM policy read at `resource`. `roles` keeps only those roles and custom roles."""
    records = []
    for binding in first(policy, "bindings") or []:
        role = first(binding, "role")
        # A custom role's permissions are not read, so it may hold the permission to pass IAP: kept, and flagged.
        custom = bool(role) and not str(role).startswith("roles/")
        if roles and role not in roles and not custom:
            continue
        members = sorted(first(binding, "members") or [])
        condition = first(binding, "condition") or {}
        expression = first(condition, "expression")
        levels = access_levels_named(expression)
        records.append({
            "resource": resource,
            "level": level,
            "role": role,
            "custom_role": custom,
            "grants_web_access": role == WEB_ACCESSOR_ROLE and level in WEB_LEVELS,
            "grants_tunnel_access": level in TUNNEL_LEVELS and (
                role == TUNNEL_ACCESSOR_ROLE or (role == OWNER_ROLE and level == "project_iam")),
            "members": members,
            "member_count": len(members),
            "public_members": [m for m in members if m in PUBLIC_MEMBERS],
            "domain_members": [m for m in members if m.startswith("domain:")],
            "has_condition": bool(expression),
            "condition_title": first(condition, "title"),
            "condition_expression": expression,
            "access_levels": levels,
            "names_access_level": bool(levels),
            "requires_access_level": bool(access_levels_required(expression)),
        })
    return records


def web_root(project_number) -> str | None:
    return f"projects/{project_number}/iap_web" if project_number else None


def _no_access(iap_resource) -> dict:
    return {
        "iap_resource": iap_resource,
        "policies_read": False,
        "accessor_bindings": 0,
        "accessor_members": [],
        "public_access": False,
        "domain_wide_access": False,
        "accessor_bindings_naming_access_level": 0,
        "every_accessor_binding_names_access_level": None,
        "every_accessor_binding_requires_access_level": None,
    }


def backend_service_record(service: dict, project_number=None) -> dict:
    """Normalize one Compute BackendService. IAP is on only when iap.enabled is true; the block is absent otherwise."""
    region = basename(first(service, "region"))
    scheme = first(service, "loadBalancingScheme")
    protocol = first(service, "protocol")
    iap = first(service, "iap") or {}
    name = first(service, "name")
    root = web_root(project_number)
    resource = f"{root}/compute{'-' + region if region else ''}/services/{name}" if root else None
    return {
        "name": name,
        "scope": region or "global",
        "region": region,
        "load_balancing_scheme": scheme,
        "protocol": protocol,
        # A scheme or protocol the answer left out is not a reason to drop the service from the verdict.
        "iap_supported": (scheme is None or scheme in IAP_SCHEMES) and (protocol is None or protocol in HTTP_PROTOCOLS),
        "external": scheme in EXTERNAL_SCHEMES,
        "iap_enabled": bool(first(iap, "enabled")),
        "custom_oauth_client": bool(first(iap, "oauth2ClientId")),
        "backend_count": len(first(service, "backends") or []),
        "used_by": sorted(
            "/".join(str(first(ref, "reference") or "").rstrip("/").split("/")[-2:])
            for ref in first(service, "usedBy") or [] if first(ref, "reference")
        ),
        **_no_access(resource),
    }


def cloud_run_service_record(service: dict, project_number=None) -> dict:
    """Normalize one Cloud Run Service. `iap_enabled` is IAP turned on directly on the service, not on a load balancer."""
    resource_name = first(service, "name") or ""
    parts = resource_name.split("/")
    region = parts[3] if len(parts) == 6 and parts[2] == "locations" else None
    name = parts[-1] or None
    iap_enabled = bool(first(service, "iapEnabled"))
    ingress = first(service, "ingress")
    root = web_root(project_number)
    resource = f"{root}/cloud_run-{region}/services/{name}" if root and region and name else None
    return {
        "name": name,
        "region": region,
        "resource_name": resource_name or None,
        "uri": first(service, "uri"),
        "ingress": ingress,
        "default_uri_disabled": bool(first(service, "defaultUriDisabled")),
        "iap_enabled": iap_enabled,
        "open_ingress_without_iap": ingress == OPEN_INGRESS and not iap_enabled,
        **_no_access(resource),
    }


def app_engine_application_record(app: dict) -> dict:
    iap = first(app, "iap") or {}
    return {
        "id": first(app, "id"),
        "serving_status": first(app, "servingStatus"),
        "default_hostname": first(app, "defaultHostname"),
        "iap_enabled": bool(first(iap, "enabled")),
        "custom_oauth_client": bool(first(iap, "oauth2ClientId")),
    }


def app_engine_service_record(service: dict, application: dict, project_number=None) -> dict:
    """Normalize one App Engine service. IAP is a setting of the application, so every service carries its value."""
    name = first(service, "id")
    app_id = application.get("id")
    root = web_root(project_number)
    resource = f"{root}/appengine-{app_id}/services/{name}" if root and app_id and name else None
    return {
        "name": name,
        "app_id": app_id,
        "ingress": dig(service, "networkSettings", "ingressTrafficAllowed"),
        "iap_enabled": bool(application.get("iap_enabled")),
        **_no_access(resource),
    }


def settings_record(settings: dict, resource: str, level: str) -> dict:
    """Normalize one IapSettings. Client secrets and their hashes are never copied."""
    access = first(settings, "accessSettings") or {}
    reauth = first(access, "reauthSettings") or {}
    domains = first(access, "allowedDomainsSettings") or {}
    oauth = first(access, "oauthSettings") or {}
    method = first(reauth, "method")
    sources = sorted(first(access, "identitySources") or [])
    tenants = sorted(dig(access, "gcipSettings", "tenantIds") or [])
    pools = sorted(dig(access, "workforceIdentitySettings", "workforcePools") or [])
    return {
        "resource": resource,
        "level": level,
        "has_settings": bool(access or first(settings, "applicationSettings")),
        "reauth_method": method,
        "reauth_max_age": first(reauth, "maxAge"),
        "reauth_policy_type": first(reauth, "policyType"),
        "reauthentication_required": method not in (None, "METHOD_UNSPECIFIED"),
        "allowed_domains_enabled": bool(first(domains, "enable")),
        "allowed_domains": sorted(first(domains, "domains") or []),
        "allows_unauthenticated_options": bool(dig(access, "corsSettings", "allowHttpOptions")),
        "identity_sources": sources,
        "identity_platform_tenant_ids": tenants,
        "workforce_pools": pools,
        "uses_external_identities": bool(tenants or pools or "WORKFORCE_IDENTITY_FEDERATION" in sources),
        "custom_oauth_client": bool(first(oauth, "clientId")),
        "oauth_login_hint": first(oauth, "loginHint"),
        "programmatic_clients": sorted(first(oauth, "programmaticClients") or []),
    }


def dest_group_record(group: dict) -> dict:
    """Normalize one TunnelDestGroup. The region is read from a full resource name; a bare id carries none."""
    resource_name = first(group, "name") or ""
    parts = resource_name.split("/")
    full = len(parts) == 7 and parts[2:4] == ["iap_tunnel", "locations"] and parts[5] == "destGroups"
    return {
        "name": parts[-1] or None,
        "region": parts[4] if full else None,
        "resource_name": resource_name if full else None,
        "cidrs": sorted(first(group, "cidrs") or []),
        "fqdns": sorted(first(group, "fqdns") or []),
    }


def policy_chain(iap_resource: str) -> list[str]:
    """The resources whose policies reach a web service: the project, all web services, its type, and itself."""
    type_resource = iap_resource.rsplit("/services/", 1)[0]
    root = type_resource.rsplit("/", 1)[0]
    return [root.rsplit("/", 1)[0], root, type_resource, iap_resource]


def with_access(application: dict, bindings: list[dict], read_resources: set) -> dict:
    """An application record with who may pass IAP to it, from the web accessor bindings on its policy chain."""
    resource = application.get("iap_resource")
    if not application.get("iap_enabled") or not resource:
        return application
    chain = policy_chain(resource)
    rows = [b for b in bindings if b["grants_web_access"] and b["resource"] in chain]
    members = sorted({m for b in rows for m in b["members"]})
    naming = sum(1 for b in rows if b["names_access_level"])
    return {
        **application,
        "policies_read": all(r in read_resources for r in chain),
        "accessor_bindings": len(rows),
        "accessor_members": members,
        "public_access": any(b["public_members"] for b in rows),
        "domain_wide_access": any(b["domain_members"] for b in rows),
        "accessor_bindings_naming_access_level": naming,
        "every_accessor_binding_names_access_level": naming == len(rows) if rows else None,
        "every_accessor_binding_requires_access_level": all(b["requires_access_level"] for b in rows) if rows else None,
    }


def web_resources(applications: list[dict]) -> dict[str, str]:
    """The type and service resources to read for the applications that have IAP on, each with its level."""
    resources: dict[str, str] = {}
    for application in applications:
        if application.get("iap_enabled") and application.get("iap_resource"):
            _project, _root, type_resource, service = policy_chain(application["iap_resource"])
            resources[type_resource] = "web_type"
            resources[service] = "web_service"
    return dict(sorted(resources.items()))


def summarize(
    *,
    backend_services: list[dict],
    cloud_run_services: list[dict],
    app_engine_application: dict | None,
    app_engine_services: list[dict],
    policies: list[dict],
    bindings: list[dict],
    settings: list[dict],
    dest_groups: list[dict],
    total_instances: int = 0,
    settings_not_read: int = 0,
    compute_api_readable: bool = True,
    cloud_run_api_readable: bool = True,
    app_engine_api_readable: bool = True,
    iap_api_readable: bool = True,
    project_iam_policy_readable: bool = True,
) -> dict:
    supported = [s for s in backend_services if s["iap_supported"]]
    without = [s for s in supported if not s["iap_enabled"]]
    applications = backend_services + cloud_run_services + app_engine_services
    behind_iap = [a for a in applications if a["iap_enabled"]]
    web = [b for b in bindings if b["grants_web_access"]]
    tunnel = [b for b in bindings if b["grants_tunnel_access"] and b["role"] == TUNNEL_ACCESSOR_ROLE]
    instance_policies = [p for p in policies if p["level"] == "tunnel_instance"]
    return {
        "compute_api_readable": compute_api_readable,
        "cloud_run_api_readable": cloud_run_api_readable,
        "app_engine_api_readable": app_engine_api_readable,
        "iap_api_readable": iap_api_readable,
        "project_iam_policy_readable": project_iam_policy_readable,
        "iap_policies_read": sum(1 for p in policies if p["policy_read"]),
        "iap_policies_not_read": sum(1 for p in policies if not p["policy_read"]),
        "iap_settings_not_read": settings_not_read,
        "custom_role_bindings": sum(1 for b in bindings if b["custom_role"]),
        "total_backend_services": len(backend_services),
        "iap_supported_backend_services": len(supported),
        "backend_services_with_iap": sum(1 for s in backend_services if s["iap_enabled"]),
        "iap_supported_backend_services_without_iap": len(without),
        "external_backend_services_without_iap": sum(1 for s in without if s["external"]),
        "backend_services_without_iap": sorted(f"{s['scope']}/{s['name']}" for s in without),
        "total_cloud_run_services": len(cloud_run_services),
        "cloud_run_services_with_iap": sum(1 for s in cloud_run_services if s["iap_enabled"]),
        "cloud_run_services_open_ingress_without_iap": sum(
            1 for s in cloud_run_services if s["open_ingress_without_iap"]),
        "app_engine_application_exists": app_engine_application is not None,
        "app_engine_iap_enabled": app_engine_application["iap_enabled"] if app_engine_application else None,
        "total_app_engine_services": len(app_engine_services),
        "applications_with_iap": len(behind_iap),
        "applications_with_iap_and_public_access": sum(1 for a in behind_iap if a["public_access"]),
        "applications_with_iap_and_no_accessor": sum(
            1 for a in behind_iap if a["policies_read"] and not a["accessor_bindings"]),
        "applications_where_every_accessor_binding_names_access_level": sum(
            1 for a in behind_iap if a["every_accessor_binding_names_access_level"]),
        "applications_where_every_accessor_binding_requires_access_level": sum(
            1 for a in behind_iap if a["every_accessor_binding_requires_access_level"]),
        "web_accessor_bindings": len(web),
        "web_accessor_bindings_naming_access_level": sum(1 for b in web if b["names_access_level"]),
        "web_accessor_bindings_requiring_access_level": sum(1 for b in web if b["requires_access_level"]),
        "web_accessor_bindings_without_condition": sum(1 for b in web if not b["has_condition"]),
        "public_web_accessor_bindings": sum(1 for b in web if b["public_members"]),
        "domain_wide_web_accessor_bindings": sum(1 for b in web if b["domain_members"]),
        "web_accessor_members": len({m for b in web for m in b["members"]}),
        "tunnel_accessor_bindings": len(tunnel),
        "tunnel_accessor_bindings_naming_access_level": sum(1 for b in tunnel if b["names_access_level"]),
        "tunnel_accessor_bindings_requiring_access_level": sum(1 for b in tunnel if b["requires_access_level"]),
        "public_tunnel_accessor_bindings": sum(1 for b in tunnel if b["public_members"]),
        "tunnel_accessor_members": len({m for b in tunnel for m in b["members"]}),
        "project_owner_members": len({
            m for b in bindings if b["level"] == "project_iam" and b["role"] == OWNER_ROLE for m in b["members"]}),
        "total_tunnel_dest_groups": len(dest_groups),
        "total_compute_instances": total_instances,
        "tunnel_instance_policies_read": sum(1 for p in instance_policies if p["policy_read"]),
        "tunnel_instance_policy_cap_reached": total_instances > MAX_TUNNEL_INSTANCE_POLICIES,
        "iap_settings_read": len(settings),
        "resources_requiring_reauthentication": sum(1 for s in settings if s["reauthentication_required"]),
        "resources_with_allowed_domains": sum(1 for s in settings if s["allowed_domains_enabled"]),
        "resources_allowing_unauthenticated_options": sum(1 for s in settings if s["allows_unauthenticated_options"]),
        "resources_using_external_identities": sum(1 for s in settings if s["uses_external_identities"]),
    }


# --- collection ---

def missing(exc: BaseException) -> bool:
    """A 404, by the response's status where there is one: a 403 whose text holds the digits 404 is not one."""
    status = getattr(exc, "status_code", None) or getattr(getattr(exc, "resp", None), "status", None)
    return int(status) == 404 if status else not_found(exc)


def disabled_here(project, number):
    """`guard(tolerate=...)` for an API that was never enabled, true only when the answer is about this project.

    Google names the project whose API is off. For some APIs that is the project the credentials belong to. The
    answer then says nothing about the project being read, so it is a failure and not "not enabled here".
    """
    ours = {str(p).lower() for p in (project, number) if p}

    def tolerate(exc: BaseException) -> bool:
        if not service_disabled(exc):
            return False
        named = {n.rstrip(".:-").lower() for n in _PROJECT_NAMED.findall(_URL.sub(" ", str(exc)))}
        named = {n for n in named if n.isdigit() or len(n) >= 6}
        return not named or bool(named & ours)

    return tolerate


def execute(request) -> dict:
    return gcp_common.execute(request) or {}


def aggregated_items(request_for_page, items_key: str) -> list[dict]:
    """Every item of a Compute aggregatedList, whose pages hold a map of scope to items in place of a list."""
    items: list[dict] = []
    token = None
    while True:
        response = execute(request_for_page(token))
        for _scope, scoped in sorted((response.get("items") or {}).items()):
            items.extend(scoped.get(items_key) or [])
        token = response.get("nextPageToken")
        if not token:
            return items


class Clients:
    """The discovery clients of one run, each built on first use."""

    def __init__(self, creds):
        self.creds = creds
        self._built: dict = {}

    def get(self, api: str, version: str):
        if (api, version) not in self._built:
            self._built[(api, version)] = rest_service(api, version, self.creds)
        return self._built[(api, version)]


def collect_project_number(project, clients: Clients, collector: Collector) -> str | None:
    """The project number, which IAP resource names are written with."""

    def _get():
        name = execute(clients.get("cloudresourcemanager", "v3").projects().get(name=f"projects/{project}")).get("name")
        number = basename(name) or ""
        if not number.isdigit():
            raise RuntimeError(f"project name {name!r} carries no project number")
        return number

    return collector.guard("cloudresourcemanager.projects.get", _get)


def collect_backend_services(project, number, clients: Clients, collector: Collector) -> list[dict] | None:
    """Every global and regional backend service, or None when Compute Engine could not be listed."""

    def _list():
        services = clients.get("compute", "v1").backendServices()
        found = aggregated_items(lambda token: services.aggregatedList(project=project, pageToken=token), "backendServices")
        return [backend_service_record(s, number) for s in found]

    records = collector.guard(
        "compute.backendServices.aggregatedList", _list, tolerate=disabled_here(project, number))
    if records is None:
        return None
    return sorted(records, key=lambda r: (r["scope"], r["name"] or ""))


def collect_instances(project, number, clients: Clients, collector: Collector) -> list[tuple[str, str]] | None:
    """(zone, name) of every VM instance, sorted, or None when they could not be listed."""

    def _list():
        instances = clients.get("compute", "v1").instances()
        found = aggregated_items(lambda token: instances.aggregatedList(project=project, pageToken=token), "instances")
        return sorted({(basename(first(i, "zone")), first(i, "name")) for i in found if first(i, "zone") and first(i, "name")})

    return collector.guard("compute.instances.aggregatedList", _list, tolerate=disabled_here(project, number))


def collect_cloud_run_services(project, number, clients: Clients, collector: Collector) -> list[dict] | None:
    """Every Cloud Run service in every location, or None when Cloud Run could not be listed."""
    locations = collector.guard(
        "run.projects.locations.list",
        lambda: location_ids(clients.get("run", "v1").projects().locations(), project),
        tolerate=disabled_here(project, number),
    )
    if locations is None:
        return None

    def _list():
        # services.list takes one real location: its description rules out the "-" wildcard.
        services = clients.get("run", "v2").projects().locations().services()
        found: list[dict] = []
        for location in locations:
            parent = f"projects/{project}/locations/{location}"
            found += list_all(lambda token, parent=parent: services.list(parent=parent, pageToken=token), "services")
        return [cloud_run_service_record(s, number) for s in found]

    records = collector.guard("run.projects.locations.services.list", _list, tolerate=disabled_here(project, number))
    if records is None:
        return None
    return sorted(records, key=lambda r: (r["region"] or "", r["name"] or ""))


def collect_app_engine(project, number, clients: Clients, collector: Collector) -> tuple[dict | None, list[dict], bool]:
    """(application, its services, readable). A project with no App Engine application answers 404, which is readable."""
    state = {"no_application": False}
    disabled = disabled_here(project, number)

    def _absent(exc: BaseException) -> bool:
        if disabled(exc):
            return True
        if service_disabled(exc):
            return False
        state["no_application"] = missing(exc)
        return state["no_application"]

    apps = lambda: clients.get("appengine", "v1").apps()  # noqa: E731
    app = collector.guard("appengine.apps.get", lambda: execute(apps().get(appsId=project)), tolerate=_absent)
    if app is None:
        return None, [], state["no_application"]
    application = app_engine_application_record(app)

    def _services():
        found = list_all(lambda token: apps().services().list(appsId=project, pageToken=token), "services")
        return [app_engine_service_record(s, application, number) for s in found]

    services = collector.guard("appengine.apps.services.list", _services)
    if services is None:
        return application, [], False
    return application, sorted(services, key=lambda r: r["name"] or ""), True


def collect_project_bindings(project, number, clients: Clients, collector: Collector) -> list[dict] | None:
    """The project IAM policy's bindings of the IAP accessor roles, Owner and custom roles, which every IAP resource inherits."""

    def _get():
        policy = execute(clients.get("cloudresourcemanager", "v3").projects().getIamPolicy(
            resource=f"projects/{project}", body={"options": {"requestedPolicyVersion": 3}}))
        return binding_records(policy, f"projects/{number or project}", "project_iam", PROJECT_ROLES)

    return collector.guard("cloudresourcemanager.projects.getIamPolicy", _get)


def collect_iap(project, number, resources: dict[str, str], instances, clients: Clients, collector: Collector) -> dict:
    """IAM policies and settings of the IAP resources, tunnel destination groups, and whether IAP answered at all."""
    root = web_root(number)
    settings_targets = [(f"projects/{number}", "project"), (root, "web"), *resources.items()]
    out: dict = {"readable": False, "policies": [], "bindings": [], "settings": [], "dest_groups": [],
                 "settings_not_read": len(settings_targets)}
    iap = lambda: clients.get("iap", "v1")  # noqa: E731

    def policy(resource: str, level: str, tolerate=None) -> bool:
        got = collector.guard(
            f"iap.getIamPolicy ({resource})",
            lambda: execute(iap().v1().getIamPolicy(resource=resource, body={"options": {"requestedPolicyVersion": 3}})),
            tolerate=tolerate,
        )
        rows = binding_records(got, resource, level) if got is not None else []
        out["policies"].append(
            {"resource": resource, "level": level, "policy_read": got is not None, "binding_count": len(rows)})
        out["bindings"] += rows
        return got is not None

    # With IAP on for an application, "the IAP API is not enabled" is not an answer: who may pass would go unread.
    if not policy(root, "web", tolerate=None if resources else disabled_here(project, number)):
        return out
    out["readable"] = True
    for resource, level in resources.items():
        policy(resource, level)

    # A resource whose settings were never set may answer 404; a denied read stops the settings reads at one failure.
    for resource, level in settings_targets:
        before = len(collector.failures)
        got = collector.guard(
            f"iap.getIapSettings ({resource})",
            lambda resource=resource: execute(iap().v1().getIapSettings(name=resource)),
            tolerate=missing,
        )
        if got is not None:
            out["settings"].append(settings_record(got, resource, level))
        elif len(collector.failures) > before:
            break
    out["settings_not_read"] = len(settings_targets) - len(out["settings"])

    tunnel = f"projects/{number}/iap_tunnel"
    if policy(tunnel, "tunnel"):
        zones = sorted({zone for zone, _name in instances or []})
        for zone in zones:
            policy(f"{tunnel}/zones/{zone}", "tunnel_zone")
        for zone, name in (instances or [])[:MAX_TUNNEL_INSTANCE_POLICIES]:
            # An instance deleted since it was listed answers 404.
            policy(f"{tunnel}/zones/{zone}/instances/{name}", "tunnel_instance", tolerate=missing)

    def _groups():
        groups = iap().projects().iap_tunnel().locations().destGroups()
        # The method's description documents "-" as every location.
        found = list_all(lambda token: groups.list(parent=f"{tunnel}/locations/-", pageToken=token), "tunnelDestGroups")
        return [dest_group_record(g) for g in found]

    groups = collector.guard("iap.projects.iap_tunnel.locations.destGroups.list", _groups)
    out["dest_groups"] = sorted(groups or [], key=lambda g: (g["region"] or "", g["name"] or ""))
    # A grant on a region reaches every destination group in it.
    for region in sorted({g["region"] for g in out["dest_groups"] if g["region"]}):
        policy(f"{tunnel}/locations/{region}", "tunnel_location")
    for group in out["dest_groups"]:
        if group["region"]:
            policy(f"{tunnel}/locations/{group['region']}/destGroups/{group['name']}", "tunnel_dest_group")
        else:
            # Listed without its region, so its policy has no name to be read by: counted as not read.
            out["policies"].append({
                "resource": f"{tunnel}/locations/-/destGroups/{group['name']}", "level": "tunnel_dest_group",
                "policy_read": False, "binding_count": 0})
    return out


def collect(project, creds, collector: Collector) -> tuple[dict, dict]:
    """(results, summary) for one project."""
    clients = Clients(creds)
    number = collect_project_number(project, clients, collector)
    backend_services = collect_backend_services(project, number, clients, collector)
    instances = collect_instances(project, number, clients, collector) if backend_services is not None else None
    cloud_run = collect_cloud_run_services(project, number, clients, collector)
    application, app_services, app_engine_readable = collect_app_engine(project, number, clients, collector)
    project_bindings = collect_project_bindings(project, number, clients, collector)

    applications = (backend_services or []) + (cloud_run or []) + app_services
    iap = {"readable": False, "policies": [], "bindings": [], "settings": [], "dest_groups": [], "settings_not_read": 0}
    if number:
        iap = collect_iap(project, number, web_resources(applications), instances, clients, collector)

    bindings = sorted(
        (project_bindings or []) + iap["bindings"],
        key=lambda b: (b["resource"], b["role"] or "", b["condition_title"] or "", b["condition_expression"] or ""),
    )
    read = {p["resource"] for p in iap["policies"] if p["policy_read"]}
    if project_bindings is not None:
        read.add(f"projects/{number or project}")
    results = {
        "backend_services": [with_access(a, bindings, read) for a in backend_services or []],
        "cloud_run_services": [with_access(a, bindings, read) for a in cloud_run or []],
        "app_engine_application": application,
        "app_engine_services": [with_access(a, bindings, read) for a in app_services],
        "iap_policies": sorted(iap["policies"], key=lambda p: p["resource"]),
        "access_bindings": bindings,
        "iap_settings": sorted(iap["settings"], key=lambda s: s["resource"]),
        "tunnel_dest_groups": iap["dest_groups"],
    }
    summary = summarize(
        backend_services=results["backend_services"],
        cloud_run_services=results["cloud_run_services"],
        app_engine_application=application,
        app_engine_services=results["app_engine_services"],
        policies=results["iap_policies"],
        bindings=bindings,
        settings=results["iap_settings"],
        dest_groups=results["tunnel_dest_groups"],
        total_instances=len(instances or []),
        settings_not_read=iap["settings_not_read"],
        compute_api_readable=backend_services is not None and instances is not None,
        cloud_run_api_readable=cloud_run is not None,
        app_engine_api_readable=app_engine_readable,
        iap_api_readable=iap["readable"],
        project_iam_policy_readable=project_bindings is not None,
    )
    return results, summary


EMPTY_RESULTS = {
    "backend_services": [], "cloud_run_services": [], "app_engine_application": None, "app_engine_services": [],
    "iap_policies": [], "access_bindings": [], "iap_settings": [], "tunnel_dest_groups": [],
}


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    collector = Collector(logger)

    proj = resolve_project(collector)
    project = proj["project"]
    creds = collector.guard("google.auth.default (credentials)", lambda: credentials(SCOPES))

    if project and creds is not None:
        results, summary = collect(project, creds, collector)
    else:
        if not project:
            collector.record(
                "resolve_project",
                RuntimeError("no project id (set GOOGLE_CLOUD_PROJECT or configure ADC)"),
            )
        results = dict(EMPTY_RESULTS)
        summary = summarize(
            backend_services=[], cloud_run_services=[], app_engine_application=None, app_engine_services=[],
            policies=[], bindings=[], settings=[], dest_groups=[],
            compute_api_readable=False, cloud_run_api_readable=False, app_engine_api_readable=False,
            iap_api_readable=False, project_iam_policy_readable=False,
        )

    evidence = build_payload(
        project=project,
        project_source=proj["project_source"],
        collector=collector,
        results=results,
        summary=summary,
    )

    filename = f"gcp_iap_configuration_{sanitize_for_filename(project or 'unknown')}.json"
    path = write_evidence(output_dir, filename, evidence)

    if not collector.ok:
        reason, code = collector.failure_report()
        report_failure(reason, code)
        return 1
    logger.info("Evidence saved to %s", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
