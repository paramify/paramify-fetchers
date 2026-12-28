#!/usr/bin/env python3
"""
GCP Load Balancer TLS Configuration

Transport-encryption posture of every internet-facing HTTPS/SSL load balancer
front end in one project: each target HTTPS proxy and target SSL proxy, the SSL
policy attached to it, and each policy's minimum TLS version, profile and resolved
cipher list. A proxy with no SSL policy silently runs GCP's permissive default of
TLS 1.0 / COMPATIBLE, so every proxy carries an effective minimum version and
profile that names that default rather than leaving a null — the finding this
evidence exists to surface.

Since 0.2.0 the same file also holds the rest of each front end, so one validator
can follow a request from the address it arrives on to the backend it is sent to:
forwarding rules (external or internal, and what each targets), target HTTP proxies
and whether their URL map only redirects to HTTPS, the certificates each HTTPS / SSL
proxy presents (managed or self-managed, status, domains, expiry), the client HTTP
keep-alive timeout of each proxy, and backend services (protocol, timeout,
connection draining, Cloud Armor policy, IAP) with the kind of backend behind them.

NOT ported from Prowler: its GCP provider reads no SSL policies or target proxies,
so the field list comes from the Compute Engine v1 resources directly.
"""

import ipaddress
import logging
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from gcp_common import (  # noqa: E402
    Collector,
    IncompleteList,
    basename,
    build_payload,
    coverage_percentage,
    credentials,
    first,
    resolve_project,
    sanitize_for_filename,
    service_disabled,
    write_evidence,
    report_failure,
)

logger = logging.getLogger("gcp_load_balancer_tls_configuration")

# Compute lists no method under cloud-platform.read-only; compute.readonly is its read scope.
SCOPES = ["https://www.googleapis.com/auth/compute.readonly"]

# What GCP applies when a target proxy has no SSL policy attached.
DEFAULT_MIN_TLS_VERSION = "TLS_1_0"
DEFAULT_PROFILE = "COMPATIBLE"

# Weakest first, so "at least TLS 1.2" is an index comparison, not string parsing.
TLS_VERSION_ORDER = ("TLS_1_0", "TLS_1_1", "TLS_1_2", "TLS_1_3")

# The floor this evidence measures against. TLS 1.0/1.1 are deprecated
# (RFC 8996); FedRAMP and CIS both want 1.2 or better.
MINIMUM_ACCEPTABLE_TLS_VERSION = "TLS_1_2"

# Re-admits out-of-date cipher suites whatever the version floor says — weak in itself.
PERMISSIVE_PROFILE = "COMPATIBLE"

# A certificate this close to its expiry is reported as expiring. Google renews a
# managed certificate when about a third of its life is left (about 30 days for a
# 90-day certificate, about 15 for a 45-day one), so a healthy 45-day managed
# certificate sits inside this window for most of its life: read `days_until_expiry`
# and the managed status beside the flag before calling it a finding.
CERTIFICATE_EXPIRY_WINDOW_DAYS = 30

# loadBalancingScheme values (ForwardingRule and BackendService share the list).
_EXTERNAL_SCHEMES = frozenset({"EXTERNAL", "EXTERNAL_MANAGED", "EXTERNAL_PASSTHROUGH"})
_INTERNAL_SCHEMES = frozenset({"INTERNAL", "INTERNAL_MANAGED", "INTERNAL_SELF_MANAGED"})

# BackendService.protocol values that carry HTTP to the backend with no TLS.
# TCP and UDP say nothing about the payload, so they are neither here nor "encrypted".
CLEARTEXT_HTTP_BACKEND_PROTOCOLS = frozenset({"HTTP", "H2C"})

# The collection segment of a forwarding rule's target URL -> the kind reported.
_TARGET_KINDS = {
    "targetHttpProxies": "target_http_proxy",
    "targetHttpsProxies": "target_https_proxy",
    "targetSslProxies": "target_ssl_proxy",
    "targetTcpProxies": "target_tcp_proxy",
    "targetGrpcProxies": "target_grpc_proxy",
    "targetPools": "target_pool",
    "targetInstances": "target_instance",
    "targetVpnGateways": "target_vpn_gateway",
    "serviceAttachments": "service_attachment",
    "backendServices": "backend_service",
}
# Private Service Connect endpoints for Google APIs name a bundle, not a resource URL.
_GOOGLE_API_BUNDLES = frozenset({"all-apis", "vpc-sc"})

_BACKEND_GROUP_KINDS = {
    "instanceGroups": "instance_group",
    "networkEndpointGroups": "network_endpoint_group",
}
# Reported for a backend that is an instance group, beside the NEG endpoint types.
INSTANCE_GROUP_ENDPOINT_TYPE = "INSTANCE_GROUP"
SERVERLESS_ENDPOINT_TYPE = "SERVERLESS"

_RESOURCE_URL = re.compile(r"(?:^|/)(global|regions/[^/]+|zones/[^/]+)/([^/]+)/([^/]+)/?$")


# --- pure transforms ---

def tls_at_least(version, floor: str = MINIMUM_ACCEPTABLE_TLS_VERSION) -> bool:
    """True when `version` is at or above `floor`; unknown or absent reads as below.

    This drives a compliance-relevant count, so an unrecognized value must not pass.
    """
    try:
        return TLS_VERSION_ORDER.index(str(version)) >= TLS_VERSION_ORDER.index(floor)
    except ValueError:
        return False


def is_weak_tls(min_tls_version, profile) -> bool:
    """The one derived verdict: below the TLS floor, or the permissive profile."""
    return not tls_at_least(min_tls_version) or str(profile) == PERMISSIVE_PROFILE


def scope_of(resource: dict) -> str:
    """"global" or the region name, from the resource's own `region` field.

    Not the aggregatedList key: it spells the global scope "global" in one API and ""
    in another. Global resources have no `region`; regional ones carry a region URL.
    """
    region = first(resource, "region")
    return basename(region) if region else "global"


# --- pure transforms added in 0.2.0: the rest of the front end ---

CERTIFICATE_MANAGER_SOURCE = "certificate_manager"
COMPUTE_CERTIFICATE_SOURCE = "compute_ssl_certificate"


def ref_id(scope, name) -> str:
    """"<scope>/<name>", the identifier used wherever one record names another."""
    return f"{scope or 'unknown'}/{name}"


def parse_resource_url(url) -> dict:
    """Split a Compute resource URL into its scope, collection and name.

    Full, partial and bare forms all occur ("https://…/global/urlMaps/m",
    "regions/r/urlMaps/m"). The scope is "global" or the bare region / zone name. A
    string with no scope segment keeps only its last part as the name.
    """
    text = str(url or "")
    match = _RESOURCE_URL.search(text)
    if not match:
        return {"scope": None, "collection": None, "name": basename(text) or None}
    scope = match.group(1)
    return {
        "scope": scope if scope == "global" else scope.split("/", 1)[1],
        "collection": match.group(2),
        "name": match.group(3),
    }


def location_of(resource: dict) -> str:
    """The zone name, else the region name, else "global", from the resource's own fields."""
    for key in ("zone", "region"):
        value = first(resource, key)
        if value:
            return basename(value)
    return "global"


def parse_time(value) -> datetime | None:
    """An RFC 3339 timestamp as an aware datetime; None when absent or unreadable."""
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def exposure_of(scheme) -> str:
    """"external", "internal" or "unspecified" for a loadBalancingScheme value.

    A Private Service Connect endpoint has no scheme at all, and a value this code
    does not know must not read as internal, so both are "unspecified".
    """
    text = str(scheme or "").upper()
    if text in _EXTERNAL_SCHEMES:
        return "external"
    if text in _INTERNAL_SCHEMES:
        return "internal"
    return "unspecified"


def address_is_public(address) -> bool | None:
    """True for an internet-routable address, false for a private or reserved one, None when not an address.

    A forwarding rule's address is a literal ("34.1.2.3") or, for IPv6, a range
    ("2600:1901:0:1234::/96"); the range is judged by its first address.
    """
    text = str(address or "").strip()
    if not text:
        return None
    try:
        return ipaddress.ip_interface(text).ip.is_global
    except ValueError:
        return None


def forwarding_rule_record(rule: dict) -> dict:
    """Normalize one forwarding rule (global or regional) into an evidence record.

    GAPIC `to_dict()` spells the address and protocol `I_p_address` / `I_p_protocol`
    (checked against google-cloud-compute in the tests); REST spells them
    `IPAddress` / `IPProtocol`.

    `exposure` comes from the scheme. Only when the scheme says nothing (absent, or a
    value this code does not know) does the address decide: a public address is then an
    external entry point, so a rule of an unexpected kind cannot drop out of the list.
    """
    scheme = first(rule, "loadBalancingScheme", "load_balancing_scheme")
    address = first(rule, "IPAddress", "I_p_address", "ip_address")
    public = address_is_public(address)
    exposure = exposure_of(scheme)
    if exposure == "unspecified" and public:
        exposure = "external"
    target_url = first(rule, "target")
    if target_url and str(target_url) in _GOOGLE_API_BUNDLES:
        target = {"scope": None, "collection": None, "name": str(target_url)}
        target_kind = "google_apis_bundle"
    else:
        target = parse_resource_url(target_url) if target_url else {"scope": None, "name": None}
        # A collection this code does not know is reported by its own name.
        target_kind = _TARGET_KINDS.get(target.get("collection"), target.get("collection"))
    return {
        "name": first(rule, "name"),
        "id": first(rule, "id"),
        "scope": scope_of(rule),
        "description": first(rule, "description"),
        "ip_address": address,
        "address_is_public": public,
        "ip_protocol": first(rule, "IPProtocol", "I_p_protocol", "ip_protocol"),
        "ip_version": first(rule, "ipVersion", "ip_version"),
        "port_range": first(rule, "portRange", "port_range"),
        "ports": sorted(str(p) for p in (first(rule, "ports") or [])),
        "all_ports": bool(first(rule, "allPorts", "all_ports")),
        "load_balancing_scheme": scheme,
        "exposure": exposure,
        "external": exposure == "external",
        "network_tier": first(rule, "networkTier", "network_tier"),
        "network": basename(first(rule, "network")),
        "subnetwork": basename(first(rule, "subnetwork")),
        "target": target.get("name"),
        "target_kind": target_kind,
        "target_scope": target.get("scope"),
        # Passthrough load balancers name a backend service instead of a target.
        "backend_service": basename(first(rule, "backendService", "backend_service")),
        "allow_global_access": bool(first(rule, "allowGlobalAccess", "allow_global_access")),
        "psc_connection_status": first(rule, "pscConnectionStatus", "psc_connection_status"),
        "source_ip_ranges": sorted(first(rule, "sourceIpRanges", "source_ip_ranges") or []),
        "creation_timestamp": first(rule, "creationTimestamp", "creation_timestamp"),
    }


def frontend_links(proxy_type: str, scope, name, forwarding_rules: list[dict] | None) -> dict:
    """Which forwarding rules send traffic to this proxy; nulls when they were not read."""
    if forwarding_rules is None:
        return {"forwarding_rules": None, "external_forwarding_rules": None, "externally_exposed": None}
    mine = [
        r for r in forwarding_rules
        if r["target_kind"] == proxy_type and r["target"] == name and r["target_scope"] == scope
    ]
    external = sorted(ref_id(r["scope"], r["name"]) for r in mine if r["external"])
    return {
        "forwarding_rules": sorted(ref_id(r["scope"], r["name"]) for r in mine),
        "external_forwarding_rules": external,
        "externally_exposed": bool(external),
    }


def redirect_record(redirect: dict | None) -> dict | None:
    """Normalize an HttpRedirectAction; None when the route does not redirect."""
    if not redirect:
        return None
    return {
        "https_redirect": bool(first(redirect, "httpsRedirect", "https_redirect")),
        "host_redirect": first(redirect, "hostRedirect", "host_redirect"),
        "path_redirect": first(redirect, "pathRedirect", "path_redirect"),
        "prefix_redirect": first(redirect, "prefixRedirect", "prefix_redirect"),
        "redirect_response_code": first(redirect, "redirectResponseCode", "redirect_response_code"),
        "strip_query": bool(first(redirect, "stripQuery", "strip_query")),
    }


def _route(label: str, service, redirect: dict | None, route_action: dict | None) -> dict:
    """One routing decision of a URL map: where it sends a request, or how it redirects."""
    weighted = first(route_action or {}, "weightedBackendServices", "weighted_backend_services") or []
    targets = [service] if service else []
    targets += [
        first(w, "backendService", "backend_service")
        for w in weighted
        if first(w, "backendService", "backend_service")
    ]
    # A route's target is a backend service or, for static content, a backend bucket.
    buckets = {basename(t) for t in targets if parse_resource_url(t)["collection"] == "backendBuckets"}
    services = {basename(t) for t in targets} - buckets
    normalized = redirect_record(redirect)
    return {
        "route": label,
        "services": sorted(services),
        "buckets": sorted(buckets),
        "redirect": normalized,
        # Only a redirect that sets the scheme to HTTPS counts; a host or path
        # redirect that keeps the request's scheme still answers over plain HTTP.
        "redirects_to_https": bool(normalized and normalized["https_redirect"]) and not targets,
    }


def url_map_routes(url_map: dict) -> list[dict]:
    """Every routing decision in a URL map: its default, and each path matcher's
    default, path rules and route rules. A matcher no host rule names is included too,
    so the verdict built on this can only err towards "does not redirect".
    """
    routes = [
        _route(
            "default",
            first(url_map, "defaultService", "default_service"),
            first(url_map, "defaultUrlRedirect", "default_url_redirect"),
            first(url_map, "defaultRouteAction", "default_route_action"),
        )
    ]
    for matcher in first(url_map, "pathMatchers", "path_matchers") or []:
        prefix = f"path_matcher:{first(matcher, 'name')}"
        routes.append(
            _route(
                f"{prefix}:default",
                first(matcher, "defaultService", "default_service"),
                first(matcher, "defaultUrlRedirect", "default_url_redirect"),
                first(matcher, "defaultRouteAction", "default_route_action"),
            )
        )
        for rule in first(matcher, "pathRules", "path_rules") or []:
            paths = ",".join(sorted(first(rule, "paths") or []))
            routes.append(
                _route(
                    f"{prefix}:path_rule:{paths}",
                    first(rule, "service"),
                    first(rule, "urlRedirect", "url_redirect"),
                    first(rule, "routeAction", "route_action"),
                )
            )
        for rule in first(matcher, "routeRules", "route_rules") or []:
            routes.append(
                _route(
                    f"{prefix}:route_rule:{first(rule, 'priority')}",
                    first(rule, "service"),
                    first(rule, "urlRedirect", "url_redirect"),
                    first(rule, "routeAction", "route_action"),
                )
            )
    return routes


def url_map_record(url_map: dict) -> dict:
    """Normalize one URL map: what it serves and whether it only redirects to HTTPS.

    `redirects_all_to_https` is true only when every routing decision in the map is a
    URL redirect with httpsRedirect true and names no backend. One route that serves a
    backend, or redirects without changing the scheme, makes it false.
    """
    routes = url_map_routes(url_map)
    host_rules = first(url_map, "hostRules", "host_rules") or []
    matchers = first(url_map, "pathMatchers", "path_matchers") or []
    not_redirecting = sorted(r["route"] for r in routes if not r["redirects_to_https"])
    return {
        "name": first(url_map, "name"),
        "id": first(url_map, "id"),
        "scope": scope_of(url_map),
        "description": first(url_map, "description"),
        "default_service": basename(first(url_map, "defaultService", "default_service")),
        "default_url_redirect": redirect_record(
            first(url_map, "defaultUrlRedirect", "default_url_redirect")
        ),
        "default_redirects_to_https": routes[0]["redirects_to_https"],
        "host_rule_count": len(host_rules),
        "hosts": sorted({str(h) for rule in host_rules for h in (first(rule, "hosts") or [])}),
        "path_matcher_count": len(matchers),
        "route_count": len(routes),
        "backend_services": sorted({s for r in routes for s in r["services"]}),
        "backend_buckets": sorted({b for r in routes for b in r["buckets"]}),
        "routes_not_redirecting_to_https": not_redirecting,
        "redirects_all_to_https": not not_redirecting,
        "creation_timestamp": first(url_map, "creationTimestamp", "creation_timestamp"),
    }


def _lookup(index: dict | None, url, default_scope) -> dict | None:
    """The record a URL points at in an index keyed by (scope, name)."""
    if index is None or not url:
        return None
    parsed = parse_resource_url(url)
    return index.get((parsed["scope"] or default_scope, parsed["name"]))


def url_map_backends(url_map_url, proxy_scope, url_maps: dict | None) -> dict:
    """The backend services and buckets a proxy's URL map can route to; nulls when the map was not read."""
    url_map = _lookup(url_maps, url_map_url, proxy_scope)
    return {
        "url_map_backend_services": None if url_map is None else list(url_map["backend_services"]),
        "url_map_backend_buckets": None if url_map is None else list(url_map["backend_buckets"]),
    }


def http_proxy_record(
    proxy: dict, *, url_maps: dict | None = None, forwarding_rules: list[dict] | None = None
) -> dict:
    """Normalize one target HTTP proxy (a plain-HTTP front end) and resolve its URL map.

    `redirects_all_to_https` is null, not false, when the URL map could not be found
    among the maps read: unknown must not read as a finding or as a pass.
    """
    name = first(proxy, "name")
    scope = scope_of(proxy)
    url_map_url = first(proxy, "urlMap", "url_map")
    url_map = _lookup(url_maps, url_map_url, scope)
    keep_alive = first(proxy, "httpKeepAliveTimeoutSec", "http_keep_alive_timeout_sec")
    return {
        "name": name,
        "id": first(proxy, "id"),
        "type": "target_http_proxy",
        "scope": scope,
        "description": first(proxy, "description"),
        "url_map": basename(url_map_url),
        "url_map_resolved": url_map is not None,
        "redirects_all_to_https": url_map["redirects_all_to_https"] if url_map else None,
        "routes_not_redirecting_to_https": (
            list(url_map["routes_not_redirecting_to_https"]) if url_map else None
        ),
        "backend_services": list(url_map["backend_services"]) if url_map else None,
        "backend_buckets": list(url_map["backend_buckets"]) if url_map else None,
        "http_keep_alive_timeout_sec": keep_alive,
        "http_keep_alive_timeout_set": keep_alive is not None,
        "proxy_bind": bool(first(proxy, "proxyBind", "proxy_bind")),
        "creation_timestamp": first(proxy, "creationTimestamp", "creation_timestamp"),
        **frontend_links("target_http_proxy", scope, name, forwarding_rules),
    }


def certificate_record(cert: dict, *, now: datetime | None = None) -> dict:
    """Normalize one Compute SSL certificate. Never the certificate or key material.

    The resource carries `certificate`, `privateKey` and `selfManaged.{certificate,
    privateKey}`; none of them is copied. `type` is `type_` in a GAPIC `to_dict()`.
    A certificate with no type is self-managed (Compute's documented default).
    `now` is the collection time; without it the age fields are null.
    """
    cert_type = first(cert, "type", "type_")
    managed = first(cert, "managed") or {}
    is_managed = str(cert_type or "") == "MANAGED"
    domain_status = dict(first(managed, "domainStatus", "domain_status") or {})
    expire_time = first(cert, "expireTime", "expire_time")
    expires = parse_time(expire_time)
    days = expired = expiring = None
    if expires is not None and now is not None:
        remaining = (expires - now).total_seconds()
        days = int(remaining // 86400)  # whole days, rounded down; negative once expired
        expired = remaining <= 0
        expiring = not expired and remaining <= CERTIFICATE_EXPIRY_WINDOW_DAYS * 86400
    return {
        "name": first(cert, "name"),
        "id": first(cert, "id"),
        "scope": scope_of(cert),
        "description": first(cert, "description"),
        "type": cert_type,
        "managed": is_managed,
        "managed_status": first(managed, "status") if is_managed else None,
        "managed_domains": sorted(first(managed, "domains") or []),
        "managed_domain_status": domain_status,
        "managed_domains_not_active": sorted(
            d for d, status in domain_status.items() if str(status) != "ACTIVE"
        ),
        "subject_alternative_names": sorted(
            first(cert, "subjectAlternativeNames", "subject_alternative_names") or []
        ),
        "expire_time": expire_time,
        "days_until_expiry": days,
        "expired": expired,
        "expires_within_30_days": expiring,
        "creation_timestamp": first(cert, "creationTimestamp", "creation_timestamp"),
    }


def certificate_detail(url, certificates: dict | None, default_scope: str = "global") -> dict:
    """What one entry of a proxy's sslCertificates points at.

    A Certificate Manager certificate lives in another API, which this fetcher does
    not read, so it is named and marked unresolved rather than looked up.
    """
    text = str(url or "")
    detail = {
        "name": None, "scope": None, "source": COMPUTE_CERTIFICATE_SOURCE, "resolved": False,
        "type": None, "managed_status": None, "expire_time": None,
        "days_until_expiry": None, "expired": None,
    }
    if "certificatemanager" in text:
        parts = text.rstrip("/").split("/")
        location = parts[parts.index("locations") + 1] if "locations" in parts[:-1] else None
        detail.update(name=basename(text), scope=location, source=CERTIFICATE_MANAGER_SOURCE)
        return detail
    parsed = parse_resource_url(text)
    scope = parsed["scope"] or default_scope
    detail.update(name=parsed["name"], scope=scope)
    cert = (certificates or {}).get((scope, parsed["name"]))
    if cert:
        detail.update(
            resolved=True,
            type=cert["type"],
            managed_status=cert["managed_status"],
            expire_time=cert["expire_time"],
            days_until_expiry=cert["days_until_expiry"],
            expired=cert["expired"],
        )
    return detail


def certificates_managed_and_active(
    details: list[dict], uses_certificate_manager: bool, certificates_read: bool
) -> bool | None:
    """True when every certificate a proxy presents is Google-managed, ACTIVE and not expired.

    Null when that cannot be known from what was read: the proxy uses Certificate
    Manager (a certificate map or Certificate Manager certificates), or the
    certificate list was not read. False when it presents no certificate at all.
    """
    if uses_certificate_manager or not certificates_read:
        return None
    if not details:
        return False
    # An expired certificate is not a pass whatever its status still says.
    return all(
        d["resolved"] and d["type"] == "MANAGED" and d["managed_status"] == "ACTIVE" and d["expired"] is not True
        for d in details
    )


def with_certificate_usage(certificates: list[dict], proxies: list[dict] | None) -> list[dict]:
    """Each certificate record plus the proxies that present it (null when proxies were not read)."""
    used: dict[tuple, list[str]] = {}
    for proxy in proxies or []:
        for detail in proxy.get("certificate_details") or []:
            if detail["source"] == COMPUTE_CERTIFICATE_SOURCE:
                used.setdefault((detail["scope"], detail["name"]), []).append(
                    ref_id(proxy["scope"], proxy["name"])
                )
    out = []
    for cert in certificates:
        attached = None if proxies is None else sorted(used.get((cert["scope"], cert["name"]), []))
        out.append({**cert, "attached_to_proxies": attached, "attached": None if attached is None else bool(attached)})
    return out


def network_endpoint_group_record(neg: dict) -> dict:
    """Normalize one network endpoint group: what kind of backend it stands for."""
    cloud_run = first(neg, "cloudRun", "cloud_run") or {}
    cloud_function = first(neg, "cloudFunction", "cloud_function") or {}
    app_engine = first(neg, "appEngine", "app_engine") or {}
    return {
        "name": first(neg, "name"),
        "id": first(neg, "id"),
        "scope": location_of(neg),
        "network_endpoint_type": first(neg, "networkEndpointType", "network_endpoint_type"),
        "network": basename(first(neg, "network")),
        # A serverless NEG names its service directly, or a URL mask that picks one per request.
        "cloud_run_service": first(cloud_run, "service"),
        "cloud_run_url_mask": first(cloud_run, "urlMask", "url_mask"),
        "cloud_function": first(cloud_function, "function"),
        "cloud_function_url_mask": first(cloud_function, "urlMask", "url_mask"),
        "app_engine_service": first(app_engine, "service"),
        "app_engine_url_mask": first(app_engine, "urlMask", "url_mask"),
        "psc_target_service": first(neg, "pscTargetService", "psc_target_service"),
        "creation_timestamp": first(neg, "creationTimestamp", "creation_timestamp"),
    }


def backend_record(backend: dict, negs: dict | None) -> dict:
    """One backend of a backend service: the group it names and what kind of endpoints it holds.

    `endpoint_type` is INSTANCE_GROUP for an instance group, the NEG's own
    networkEndpointType for a NEG that was read, and null for a NEG that was not.
    """
    parsed = parse_resource_url(first(backend, "group"))
    kind = _BACKEND_GROUP_KINDS.get(parsed["collection"], parsed["collection"])
    neg = (negs or {}).get((parsed["scope"], parsed["name"])) if kind == "network_endpoint_group" else None
    endpoint_type = INSTANCE_GROUP_ENDPOINT_TYPE if kind == "instance_group" else None
    if neg:
        endpoint_type = neg["network_endpoint_type"]
    return {
        "group": parsed["name"],
        "group_kind": kind,
        "group_scope": parsed["scope"],
        "endpoint_type": endpoint_type,
        "cloud_run_service": neg["cloud_run_service"] if neg else None,
        "cloud_function": neg["cloud_function"] if neg else None,
        "app_engine_service": neg["app_engine_service"] if neg else None,
    }


def backend_service_record(service: dict, *, negs: dict | None = None) -> dict:
    """Normalize one backend service (global or regional).

    The IAP block carries `oauth2ClientSecret` and its SHA-256; neither is copied,
    nor is the OAuth client id. `negs` is keyed by (scope, name), None when the
    network endpoint groups were not read.
    """
    protocol = first(service, "protocol")
    iap = first(service, "iap") or {}
    draining = first(service, "connectionDraining", "connection_draining") or {}
    log_config = first(service, "logConfig", "log_config") or {}
    backends = [backend_record(b, negs) for b in (first(service, "backends") or [])]
    backends.sort(key=lambda b: (b["group_scope"] or "", b["group"] or ""))
    types = [b["endpoint_type"] for b in backends]
    if not backends:
        all_serverless = False
    elif any(t is None for t in types):
        all_serverless = None  # a NEG whose type was not read: unknown, not "no"
    else:
        all_serverless = all(t == SERVERLESS_ENDPOINT_TYPE for t in types)
    security_policy = basename(first(service, "securityPolicy", "security_policy")) or None
    return {
        "name": first(service, "name"),
        "id": first(service, "id"),
        "scope": scope_of(service),
        "description": first(service, "description"),
        "protocol": protocol,
        # HTTP or H2C: HTTP to the backend with no TLS at the application layer.
        "cleartext_http_protocol": str(protocol or "").upper() in CLEARTEXT_HTTP_BACKEND_PROTOCOLS,
        "port_name": first(service, "portName", "port_name"),
        "load_balancing_scheme": first(service, "loadBalancingScheme", "load_balancing_scheme"),
        "exposure": exposure_of(first(service, "loadBalancingScheme", "load_balancing_scheme")),
        "timeout_sec": first(service, "timeoutSec", "timeout_sec"),
        "connection_draining_timeout_sec": first(
            draining, "drainingTimeoutSec", "draining_timeout_sec"
        ),
        "session_affinity": first(service, "sessionAffinity", "session_affinity"),
        "cdn_enabled": bool(first(service, "enableCDN", "enable_c_d_n", "enable_cdn")),
        "security_policy": security_policy,
        "edge_security_policy": basename(
            first(service, "edgeSecurityPolicy", "edge_security_policy")
        ) or None,
        "iap_enabled": bool(first(iap, "enabled")),
        "logging_enabled": bool(first(log_config, "enable")),
        "log_sample_rate": first(log_config, "sampleRate", "sample_rate"),
        "health_checks": sorted(
            basename(h) for h in (first(service, "healthChecks", "health_checks") or [])
        ),
        "backend_count": len(backends),
        "backends": backends,
        "backend_endpoint_types": sorted({t or "UNRESOLVED" for t in types}),
        "all_backends_serverless": all_serverless,
        "creation_timestamp": first(service, "creationTimestamp", "creation_timestamp"),
    }


def ssl_policy_record(policy: dict) -> dict:
    """Normalize one SSL policy into an evidence record."""
    min_tls = first(policy, "minTlsVersion", "min_tls_version")
    profile = first(policy, "profile")
    # enabled_features is the API's resolved cipher list (output-only);
    # custom_features is the operator's input, and only set when profile=CUSTOM.
    enabled_features = sorted(first(policy, "enabledFeatures", "enabled_features") or [])
    custom_features = sorted(first(policy, "customFeatures", "custom_features") or [])
    return {
        "name": first(policy, "name"),
        "id": first(policy, "id"),
        "scope": scope_of(policy),
        "description": first(policy, "description"),
        "min_tls_version": min_tls,
        "profile": profile,
        "enabled_ciphers": enabled_features,
        "enabled_cipher_count": len(enabled_features),
        "custom_ciphers": custom_features,
        "post_quantum_key_exchange": first(
            policy, "postQuantumKeyExchange", "post_quantum_key_exchange"
        ),
        "meets_tls_floor": tls_at_least(min_tls),
        "permissive_profile": str(profile) == PERMISSIVE_PROFILE,
        "weak_tls": is_weak_tls(min_tls, profile),
        "creation_timestamp": first(policy, "creationTimestamp", "creation_timestamp"),
    }


def proxy_record(
    proxy: dict,
    proxy_type: str,
    policies_by_name: dict,
    *,
    certificates: dict | None = None,
    url_maps: dict | None = None,
    forwarding_rules: list[dict] | None = None,
) -> dict:
    """Normalize one target HTTPS / SSL proxy, resolving its SSL policy.

    The proxy stores its policy as a self-link, so `policies_by_name` is joined on the
    basename. A proxy whose policy could not be read keeps `ssl_policy_resolved:
    false` rather than silently reading as the GCP default.

    `certificates` and `url_maps` are keyed by (scope, name); `forwarding_rules` is the
    list of forwarding rule records. Each is None when that list was not read, and the
    fields that depend on it are then null (or `resolved: false`), never a guess.
    """
    policy_name = basename(first(proxy, "sslPolicy", "ssl_policy")) or None
    policy = policies_by_name.get(policy_name) if policy_name else None
    uses_default = policy_name is None

    if uses_default:
        effective_min_tls = DEFAULT_MIN_TLS_VERSION
        effective_profile = DEFAULT_PROFILE
    elif policy:
        effective_min_tls = policy["min_tls_version"]
        effective_profile = policy["profile"]
    else:
        effective_min_tls = None
        effective_profile = None

    name = first(proxy, "name")
    scope = scope_of(proxy)
    keep_alive = first(proxy, "httpKeepAliveTimeoutSec", "http_keep_alive_timeout_sec")
    # The proxy's own list of certificate URLs; `certificates` is the lookup of records read.
    certificate_urls = first(proxy, "sslCertificates", "ssl_certificates") or []
    details = [certificate_detail(url, certificates, scope) for url in certificate_urls]
    details.sort(key=lambda d: (d["source"], d["scope"] or "", d["name"] or ""))
    certificate_map = first(proxy, "certificateMap", "certificate_map")
    uses_certificate_manager = bool(certificate_map) or any(
        d["source"] == CERTIFICATE_MANAGER_SOURCE for d in details
    )
    return {
        "name": name,
        "id": first(proxy, "id"),
        "type": proxy_type,
        "scope": scope,
        # --- SSL policy attachment ---
        "ssl_policy": policy_name,
        "uses_default_ssl_policy": uses_default,
        "ssl_policy_resolved": uses_default or policy is not None,
        "effective_min_tls_version": effective_min_tls,
        "effective_profile": effective_profile,
        "meets_tls_floor": tls_at_least(effective_min_tls),
        "weak_tls": is_weak_tls(effective_min_tls, effective_profile),
        # --- certificates and back end ---
        "ssl_certificate_count": len(certificate_urls),
        "ssl_certificates": sorted(basename(c) for c in certificate_urls),
        # Google-managed certificate map, an alternative to sslCertificates.
        "certificate_map": basename(certificate_map),
        "url_map": basename(first(proxy, "urlMap", "url_map")),
        "backend_service": basename(first(proxy, "service")),
        "quic_override": first(proxy, "quicOverride", "quic_override"),
        "tls_early_data": first(proxy, "tlsEarlyData", "tls_early_data"),
        # mTLS / Traffic Director policy; presence only — it is a separate resource.
        "server_tls_policy": basename(first(proxy, "serverTlsPolicy", "server_tls_policy")),
        "proxy_header": first(proxy, "proxyHeader", "proxy_header"),
        "creation_timestamp": first(proxy, "creationTimestamp", "creation_timestamp"),
        # --- added in 0.2.0 ---
        # Client HTTP keep-alive timeout (HTTPS proxies only). Null means not set;
        # the API reference gives 610 seconds as the default that then applies.
        "http_keep_alive_timeout_sec": keep_alive,
        "http_keep_alive_timeout_set": keep_alive is not None,
        "certificate_details": details,
        "uses_certificate_manager": uses_certificate_manager,
        "all_certificates_managed_and_active": certificates_managed_and_active(
            details, uses_certificate_manager, certificates is not None
        ),
        **url_map_backends(first(proxy, "urlMap", "url_map"), scope, url_maps),
        **frontend_links(proxy_type, scope, name, forwarding_rules),
    }


def summarize(
    policies: list[dict],
    proxies: list[dict],
    *,
    api_readable: bool = True,
    forwarding_rules: list[dict] | None = None,
    http_proxies: list[dict] | None = None,
    url_maps: list[dict] | None = None,
    certificates: list[dict] | None = None,
    backend_services: list[dict] | None = None,
    network_endpoint_groups: list[dict] | None = None,
) -> dict:
    """Counts and verdicts. Each list added in 0.2.0 is None when it was not read, and
    its `*_readable` field is then false: an empty answer is never "none exist"."""
    compliant = sum(1 for p in proxies if p["meets_tls_floor"])
    summary = {
        # False when compute.googleapis.com is disabled (recorded in skipped_calls) or
        # a list call failed — "no load balancers" is not the same as "could not look".
        "compute_api_readable": api_readable,
        "tls_floor": MINIMUM_ACCEPTABLE_TLS_VERSION,
        "default_min_tls_version_when_no_policy": DEFAULT_MIN_TLS_VERSION,
        "total_ssl_policies": len(policies),
        "weak_ssl_policies": sum(1 for p in policies if p["weak_tls"]),
        "permissive_profile_ssl_policies": sum(1 for p in policies if p["permissive_profile"]),
        "ssl_policy_min_tls_versions": sorted(
            {str(p["min_tls_version"]) for p in policies if p["min_tls_version"]}
        ),
        "ssl_policy_profiles": sorted({str(p["profile"]) for p in policies if p["profile"]}),
        "total_proxies": len(proxies),
        "https_proxies": sum(1 for p in proxies if p["type"] == "target_https_proxy"),
        "ssl_proxies": sum(1 for p in proxies if p["type"] == "target_ssl_proxy"),
        "proxies_with_ssl_policy": sum(1 for p in proxies if not p["uses_default_ssl_policy"]),
        # The finding: a front end on Google's default policy — TLS 1.0, COMPATIBLE.
        "proxies_on_default_ssl_policy": sum(
            1 for p in proxies if p["uses_default_ssl_policy"]
        ),
        "proxies_meeting_tls_floor": compliant,
        "tls_floor_percentage": coverage_percentage(compliant, len(proxies)),
        "proxies_with_weak_tls": sum(1 for p in proxies if p["weak_tls"]),
        # Non-zero: a proxy names a policy this run could not read — unknown, not default.
        "proxies_with_unresolved_ssl_policy": sum(
            1 for p in proxies if not p["ssl_policy_resolved"]
        ),
        "proxies_with_certificate_map": sum(1 for p in proxies if p["certificate_map"]),
        "proxies_with_server_tls_policy": sum(1 for p in proxies if p["server_tls_policy"]),
    }
    summary.update(_summarize_frontends(forwarding_rules, http_proxies, url_maps))
    summary.update(_summarize_certificates(proxies, certificates))
    summary.update(_summarize_timeouts_and_backends(proxies, backend_services, network_endpoint_groups))
    return summary


def _ids(records) -> list[str]:
    return sorted(ref_id(r["scope"], r["name"]) for r in records)


def _summarize_frontends(forwarding_rules, http_proxies, url_maps) -> dict:
    rules = forwarding_rules or []
    http = http_proxies or []
    external = [r for r in rules if r["external"]]
    http_by_key = {(p["scope"], p["name"]): p for p in http}
    external_http = [r for r in external if r["target_kind"] == "target_http_proxy"]

    def redirects(rule) -> bool:
        proxy = http_by_key.get((rule["target_scope"], rule["target"]))
        return bool(proxy and proxy["redirects_all_to_https"] is True)

    return {
        # --- which addresses accept traffic, and from where ---
        "forwarding_rules_readable": forwarding_rules is not None,
        "total_forwarding_rules": len(rules),
        "external_forwarding_rule_count": len(external),
        "external_forwarding_rules": _ids(external),
        "external_forwarding_rule_addresses": sorted(
            {str(r["ip_address"]) for r in external if r["ip_address"]}
        ),
        # What the external rules hand traffic to. "Only the load balancer is exposed"
        # is this list holding nothing but target_https_proxy and target_http_proxy.
        "external_forwarding_rule_target_kinds": sorted(
            {str(r["target_kind"] or ("backend_service" if r["backend_service"] else "none")) for r in external}
        ),
        # External entry points that are not an Application Load Balancer front end: a
        # TCP or SSL proxy, a passthrough rule, protocol forwarding, a Classic VPN rule.
        # The redirect verdict below judges target HTTP proxies only, so plain HTTP
        # served through one of these shows here and nowhere else.
        "external_forwarding_rules_not_to_an_http_or_https_proxy": _ids(
            r for r in external if r["target_kind"] not in ("target_http_proxy", "target_https_proxy")
        ),
        "internal_forwarding_rule_count": sum(1 for r in rules if r["exposure"] == "internal"),
        # No scheme (a Private Service Connect endpoint) or one this code does not know.
        # Such a rule with a public address is also counted as external above.
        "forwarding_rules_with_unspecified_scheme": _ids(
            r for r in rules if exposure_of(r["load_balancing_scheme"]) == "unspecified"
        ),
        "external_https_forwarding_rules": _ids(
            r for r in external if r["target_kind"] == "target_https_proxy"
        ),
        "external_http_forwarding_rules": _ids(external_http),
        # --- does plain HTTP only redirect ---
        "http_proxies_readable": http_proxies is not None,
        "url_maps_readable": url_maps is not None,
        "total_http_proxies": len(http),
        "total_url_maps": len(url_maps or []),
        "http_proxies_redirecting_all_to_https": sum(
            1 for p in http if p["redirects_all_to_https"] is True
        ),
        # False (serves or redirects without HTTPS) and null (URL map not read) both land here.
        "http_proxies_not_redirecting_to_https": _ids(
            p for p in http if p["redirects_all_to_https"] is not True
        ),
        # The finding: an internet-facing address whose plain-HTTP front end is not
        # known to redirect everything to HTTPS (includes a target proxy that was not read).
        "external_http_forwarding_rules_not_redirecting_to_https": _ids(
            r for r in external_http if not redirects(r)
        ),
    }


def _summarize_certificates(proxies, certificates) -> dict:
    certs = certificates or []
    known_days = [c["days_until_expiry"] for c in certs if c["days_until_expiry"] is not None]
    return {
        "ssl_certificates_readable": certificates is not None,
        "total_ssl_certificates": len(certs),
        "managed_ssl_certificates": sum(1 for c in certs if c["managed"]),
        "self_managed_ssl_certificates": sum(1 for c in certs if not c["managed"]),
        "managed_ssl_certificates_not_active": _ids(
            c for c in certs if c["managed"] and c["managed_status"] != "ACTIVE"
        ),
        "certificate_expiry_window_days": CERTIFICATE_EXPIRY_WINDOW_DAYS,
        "ssl_certificates_expired": _ids(c for c in certs if c["expired"] is True),
        "ssl_certificates_expiring_within_30_days": _ids(
            c for c in certs if c["expires_within_30_days"] is True
        ),
        # The same list in two parts. Nobody renews a self-managed certificate
        # automatically, so that part is the finding. A healthy managed certificate is
        # often in the other part: Google issues them for 45 or 90 days and renews with
        # about a third of the life left; its status and the expired list judge it.
        "self_managed_ssl_certificates_expiring_within_30_days": _ids(
            c for c in certs if c["expires_within_30_days"] is True and not c["managed"]
        ),
        "managed_ssl_certificates_expiring_within_30_days": _ids(
            c for c in certs if c["expires_within_30_days"] is True and c["managed"]
        ),
        # No expireTime yet (a managed certificate still provisioning) or an unreadable one.
        "ssl_certificates_with_unknown_expiry": _ids(c for c in certs if c["expired"] is None),
        "min_days_until_ssl_certificate_expiry": min(known_days, default=None),
        "ssl_certificates_not_attached": _ids(c for c in certs if c.get("attached") is False),
        "proxies_with_all_certificates_managed_and_active": sum(
            1 for p in proxies if p.get("all_certificates_managed_and_active") is True
        ),
        "proxies_with_certificates_not_managed_or_not_active": _ids(
            p for p in proxies if p.get("all_certificates_managed_and_active") is False
        ),
        # Certificate Manager is another API that this fetcher does not read.
        "proxies_using_certificate_manager": _ids(
            p for p in proxies if p.get("uses_certificate_manager")
        ),
        # Proxies whose certificates this evidence cannot judge: they use Certificate
        # Manager, or the certificate list was not read. The expiry and status fields
        # above say nothing about these.
        "proxies_with_certificate_status_unknown": _ids(
            p for p in proxies if p.get("all_certificates_managed_and_active") is None
        ),
    }


def _summarize_timeouts_and_backends(proxies, backend_services, network_endpoint_groups) -> dict:
    services = backend_services or []
    negs = network_endpoint_groups or []
    https = [p for p in proxies if p["type"] == "target_https_proxy"]
    keep_alive = sorted(
        {p["http_keep_alive_timeout_sec"] for p in https if p.get("http_keep_alive_timeout_sec") is not None}
    )
    timeouts = sorted({s["timeout_sec"] for s in services if s["timeout_sec"] is not None})
    draining = [
        s["connection_draining_timeout_sec"]
        for s in services
        if s["connection_draining_timeout_sec"] is not None
    ]
    cleartext = [s for s in services if s["cleartext_http_protocol"]]
    return {
        # --- idle connections ---
        "https_proxies_with_keep_alive_timeout_set": sum(
            1 for p in https if p.get("http_keep_alive_timeout_set")
        ),
        # A proxy that sets none runs Google's default (610 seconds in the API
        # reference), which is longer than any value a proxy is likely to set: the two
        # fields below describe only the proxies that set one.
        "https_proxies_without_keep_alive_timeout_set": _ids(
            p for p in https if not p.get("http_keep_alive_timeout_set")
        ),
        "http_keep_alive_timeouts_sec": keep_alive,
        "max_http_keep_alive_timeout_sec": max(keep_alive, default=None),
        # --- backends ---
        "backend_services_readable": backend_services is not None,
        "network_endpoint_groups_readable": network_endpoint_groups is not None,
        "total_backend_services": len(services),
        "total_network_endpoint_groups": len(negs),
        "serverless_network_endpoint_groups": sum(
            1 for n in negs if n["network_endpoint_type"] == SERVERLESS_ENDPOINT_TYPE
        ),
        "backend_service_protocols": sorted({str(s["protocol"]) for s in services if s["protocol"]}),
        "backend_services_plain_http": _ids(cleartext),
        # The narrower finding: plain HTTP to something other than serverless NEGs
        # (instance groups, VM or internet endpoints, no backend, or a NEG not read).
        "backend_services_plain_http_not_all_serverless": _ids(
            s for s in cleartext if s["all_backends_serverless"] is not True
        ),
        "backend_service_timeouts_sec": timeouts,
        "max_backend_service_timeout_sec": max(timeouts, default=None),
        "max_connection_draining_timeout_sec": max(draining, default=None),
        "backend_services_with_security_policy": sum(1 for s in services if s["security_policy"]),
        "backend_services_with_iap": sum(1 for s in services if s["iap_enabled"]),
    }


# --- collection ---

def collect_ssl_policies(project, creds, collector: Collector) -> list[dict] | None:
    """Every SSL policy (global + regional), or None when Compute couldn't be listed."""
    from google.cloud import compute_v1

    def _list():
        client = compute_v1.SslPoliciesClient(credentials=creds)
        out = []
        # aggregatedList covers the global scope plus every region in one paged call.
        for _scope, scoped in client.aggregated_list(project=project):
            for policy in getattr(scoped, "ssl_policies", []) or []:
                out.append(ssl_policy_record(compute_v1.SslPolicy.to_dict(policy)))
        return out

    records = collector.guard(
        "compute.sslPolicies.aggregatedList", _list, tolerate=service_disabled
    )
    if records is None:
        return None
    return sorted(records, key=lambda r: (r.get("scope") or "", r.get("name") or ""))


def collect_proxies(
    project,
    creds,
    collector: Collector,
    policies_by_name: dict,
    *,
    certificates: dict | None = None,
    url_maps: dict | None = None,
    forwarding_rules: list[dict] | None = None,
) -> list[dict] | None:
    """Every target HTTPS + target SSL proxy, or None when neither could be listed."""
    from google.cloud import compute_v1

    related = {"certificates": certificates, "url_maps": url_maps, "forwarding_rules": forwarding_rules}

    def _https():
        client = compute_v1.TargetHttpsProxiesClient(credentials=creds)
        out = []
        for _scope, scoped in client.aggregated_list(project=project):
            for proxy in getattr(scoped, "target_https_proxies", []) or []:
                out.append(
                    proxy_record(
                        compute_v1.TargetHttpsProxy.to_dict(proxy),
                        "target_https_proxy",
                        policies_by_name,
                        **related,
                    )
                )
        return out

    def _ssl():
        client = compute_v1.TargetSslProxiesClient(credentials=creds)
        # Target SSL proxies are a global-only resource — no aggregatedList exists.
        return [
            proxy_record(
                compute_v1.TargetSslProxy.to_dict(proxy),
                "target_ssl_proxy",
                policies_by_name,
                **related,
            )
            for proxy in client.list(project=project)
        ]

    https = collector.guard(
        "compute.targetHttpsProxies.aggregatedList", _https, tolerate=service_disabled
    )
    ssl = collector.guard("compute.targetSslProxies.list", _ssl, tolerate=service_disabled)
    if https is None and ssl is None:
        return None
    records = (https or []) + (ssl or [])
    return sorted(
        records,
        key=lambda r: (r.get("type") or "", r.get("scope") or "", r.get("name") or ""),
    )


# Warning codes on one scope of an aggregatedList that mean its resources are missing
# from the answer. NO_RESULTS_ON_PAGE, the usual one, only says the scope holds none.
_PARTIAL_SCOPE_WARNINGS = frozenset(
    {"UNREACHABLE", "PARTIAL_SUCCESS", "NOT_CRITICAL_ERROR", "LIST_OVERHEAD_QUOTA_EXCEED"}
)


def refuse_partial_scope(scope, scoped) -> None:
    """Raise when Compute marks one scope of an aggregatedList as not fully read.

    The call is made without returnPartialSuccess, so Google documents a failure in
    that case; this is for the answer that comes back 200 with the scope marked anyway.
    A short list must never be taken for the whole one.
    """
    warning = getattr(scoped, "warning", None)
    code = str(getattr(warning, "code", "") or "")
    if code in _PARTIAL_SCOPE_WARNINGS:
        raise IncompleteList(
            f"the aggregated list is incomplete: scope {scope} answered {code}"
            f" ({getattr(warning, 'message', '') or 'no message'})"
        )


def _aggregated(client, project: str, attr: str, message) -> list[dict]:
    """Every resource of one kind from an aggregatedList, as `to_dict()` dicts.

    `attr` is the field of the per-scope entry that holds the resources. It is read
    with a plain getattr, so a wrong name raises instead of reading as "none".
    A scope Compute cannot reach fails the call (returnPartialSuccess is left off, and
    a scope that comes back marked unreachable is refused), so a short list is never
    mistaken for the whole one.
    """
    out = []
    for scope, scoped in client.aggregated_list(project=project):
        refuse_partial_scope(scope, scoped)
        for item in getattr(scoped, attr):
            out.append(message.to_dict(item))
    return out


def _by_key(records: list[dict] | None) -> dict | None:
    return None if records is None else {(r["scope"], r["name"]): r for r in records}


def _sorted(records: list[dict]) -> list[dict]:
    return sorted(records, key=lambda r: (r.get("scope") or "", r.get("name") or ""))


def collect_forwarding_rules(project, creds, collector: Collector) -> list[dict] | None:
    """Every forwarding rule, global and regional, or None when either list failed.

    Two calls on purpose. aggregatedList is expected to hold the global scope too, but
    Google's reference does not say so for this resource, and a missed global rule is
    the internet-facing HTTPS front end. The global list is read as well and the two
    are merged on (scope, name).
    """
    from google.cloud import compute_v1

    regional = collector.guard(
        "compute.forwardingRules.aggregatedList",
        lambda: _aggregated(
            compute_v1.ForwardingRulesClient(credentials=creds),
            project, "forwarding_rules", compute_v1.ForwardingRule,
        ),
        tolerate=service_disabled,
    )
    global_ = collector.guard(
        "compute.globalForwardingRules.list",
        lambda: [
            compute_v1.ForwardingRule.to_dict(rule)
            for rule in compute_v1.GlobalForwardingRulesClient(credentials=creds).list(project=project)
        ],
        tolerate=service_disabled,
    )
    if regional is None or global_ is None:
        return None
    merged = {}
    for raw in regional + global_:
        record = forwarding_rule_record(raw)
        merged[(record["scope"], record["name"])] = record
    return _sorted(list(merged.values()))


def collect_aggregated(
    project, creds, collector: Collector, operation: str, client_name: str, attr: str,
    message_name: str, to_record,
) -> list[dict] | None:
    """One aggregatedList (global + every region or zone) turned into sorted records.

    None when the call failed or Compute is not enabled; the exception is recorded
    by `collector`, so nothing partial is returned.
    """
    from google.cloud import compute_v1

    def _list():
        client = getattr(compute_v1, client_name)(credentials=creds)
        return [
            to_record(raw)
            for raw in _aggregated(client, project, attr, getattr(compute_v1, message_name))
        ]

    records = collector.guard(operation, _list, tolerate=service_disabled)
    return None if records is None else _sorted(records)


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

    policies: list[dict] | None = None
    proxies: list[dict] | None = None
    forwarding_rules = http_proxies = url_maps = certificates = None
    backend_services = negs = None
    if project and creds is not None:
        now = datetime.now(timezone.utc)

        def aggregated(operation, client_name, attr, message_name, to_record):
            return collect_aggregated(
                project, creds, collector, operation, client_name, attr, message_name, to_record
            )

        policies = collect_ssl_policies(project, creds, collector)
        policies_by_name = {p["name"]: p for p in (policies or []) if p["name"]}
        # Read before the proxies, which are joined to all three.
        certificates = aggregated(
            "compute.sslCertificates.aggregatedList", "SslCertificatesClient",
            "ssl_certificates", "SslCertificate", lambda raw: certificate_record(raw, now=now),
        )
        url_maps = aggregated(
            "compute.urlMaps.aggregatedList", "UrlMapsClient", "url_maps", "UrlMap", url_map_record,
        )
        forwarding_rules = collect_forwarding_rules(project, creds, collector)
        proxies = collect_proxies(
            project, creds, collector, policies_by_name,
            certificates=_by_key(certificates),
            url_maps=_by_key(url_maps),
            forwarding_rules=forwarding_rules,
        )
        http_proxies = aggregated(
            "compute.targetHttpProxies.aggregatedList", "TargetHttpProxiesClient",
            "target_http_proxies", "TargetHttpProxy",
            lambda raw: http_proxy_record(
                raw, url_maps=_by_key(url_maps), forwarding_rules=forwarding_rules
            ),
        )
        negs = aggregated(
            "compute.networkEndpointGroups.aggregatedList", "NetworkEndpointGroupsClient",
            "network_endpoint_groups", "NetworkEndpointGroup", network_endpoint_group_record,
        )
        backend_services = aggregated(
            "compute.backendServices.aggregatedList", "BackendServicesClient",
            "backend_services", "BackendService",
            lambda raw: backend_service_record(raw, negs=_by_key(negs)),
        )
        if certificates is not None:
            # "No proxy presents it" needs both kinds of proxy: collect_proxies keeps
            # the half it could read when the other failed or was skipped.
            proxy_calls = {"compute.targetHttpsProxies.aggregatedList", "compute.targetSslProxies.list"}
            proxies_complete = proxies is not None and not any(
                call["operation"] in proxy_calls for call in collector.failures + collector.skipped
            )
            certificates = with_certificate_usage(certificates, proxies if proxies_complete else None)
    elif not project:
        collector.record(
            "resolve_project",
            RuntimeError("no project id (set GOOGLE_CLOUD_PROJECT or configure ADC)"),
        )

    evidence = build_payload(
        project=project,
        project_source=proj["project_source"],
        collector=collector,
        results={
            "ssl_policies": policies or [],
            "proxies": proxies or [],
            # --- added in 0.2.0 ---
            "forwarding_rules": forwarding_rules or [],
            "http_proxies": http_proxies or [],
            "url_maps": url_maps or [],
            "ssl_certificates": certificates or [],
            "backend_services": backend_services or [],
            "network_endpoint_groups": negs or [],
        },
        summary=summarize(
            policies or [],
            proxies or [],
            api_readable=policies is not None and proxies is not None,
            forwarding_rules=forwarding_rules,
            http_proxies=http_proxies,
            url_maps=url_maps,
            certificates=certificates,
            backend_services=backend_services,
            network_endpoint_groups=negs,
        ),
    )

    filename = (
        f"gcp_load_balancer_tls_configuration_{sanitize_for_filename(project or 'unknown')}.json"
    )
    path = write_evidence(output_dir, filename, evidence)

    if not collector.ok:
        reason, code = collector.failure_report()
        report_failure(reason, code)
        return 1
    logger.info("Evidence saved to %s", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
