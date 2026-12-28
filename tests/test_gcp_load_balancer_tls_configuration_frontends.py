"""gcp_load_balancer_tls_configuration 0.2.0: forwarding rules, HTTP redirects, certificates, timeouts and backends.

The fixtures are REST-shaped (camelCase). Each is checked against Google's API description, then turned into the
GAPIC message and back through `to_dict()`, so the record functions are proven on both spellings.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from tests.gcp_compute_fake import (
    aggregated,
    compute_fake_fixture,  # noqa: F401
    listed,
)
from tests.gcp_fake import (
    load_fetcher,
    permission_denied,
    service_disabled,
    unknown_fields,
)

fetcher = load_fetcher("load_balancer_tls_configuration")

API = "https://www.googleapis.com/compute/v1/projects/proj-a"
NOW = datetime(2027, 1, 1, tzinfo=timezone.utc)

FR_HTTPS = {
    "name": "web-https", "id": "101", "IPAddress": "34.1.2.3", "IPProtocol": "TCP", "portRange": "443-443",
    "loadBalancingScheme": "EXTERNAL_MANAGED", "networkTier": "PREMIUM", "ipVersion": "IPV4",
    "target": f"{API}/global/targetHttpsProxies/web-proxy", "creationTimestamp": "2026-01-01T00:00:00.000-08:00",
}
FR_HTTP = {
    "name": "web-http", "id": "102", "IPAddress": "34.1.2.3", "IPProtocol": "TCP", "portRange": "80-80",
    "loadBalancingScheme": "EXTERNAL_MANAGED", "target": f"{API}/global/targetHttpProxies/redirect-proxy",
}
FR_HTTP_SERVING = {
    "name": "legacy-http", "id": "103", "IPAddress": "34.9.9.9", "IPProtocol": "TCP", "portRange": "80-80",
    "loadBalancingScheme": "EXTERNAL", "target": f"{API}/global/targetHttpProxies/serving-proxy",
}
FR_INTERNAL = {
    "name": "ilb", "id": "104", "region": f"{API}/regions/us-east4", "IPAddress": "10.0.0.5", "IPProtocol": "TCP",
    "ports": ["8443", "443"], "loadBalancingScheme": "INTERNAL", "allowGlobalAccess": True,
    "network": f"{API}/global/networks/vpc", "subnetwork": f"{API}/regions/us-east4/subnetworks/app",
    "backendService": f"{API}/regions/us-east4/backendServices/internal-svc",
}
FR_PSC = {
    "name": "psc-apis", "id": "105", "IPAddress": "10.0.9.9", "target": "all-apis",
    "network": f"{API}/global/networks/vpc",
}
FR_VPN = {
    "name": "vpn-esp", "id": "106", "region": f"{API}/regions/us-east4", "IPAddress": "35.5.5.5", "IPProtocol": "ESP",
    "loadBalancingScheme": "EXTERNAL", "target": f"{API}/regions/us-east4/targetVpnGateways/classic-gw",
}

REDIRECT_MAP = {
    "name": "redirect-map", "id": "201",
    "defaultUrlRedirect": {"httpsRedirect": True, "redirectResponseCode": "MOVED_PERMANENTLY_DEFAULT", "stripQuery": False},
}
SERVING_MAP = {
    "name": "web-map", "id": "202", "defaultService": f"{API}/global/backendServices/web-svc",
    "hostRules": [{"hosts": ["api.example.com"], "pathMatcher": "api"}],
    "pathMatchers": [{
        "name": "api",
        "defaultService": f"{API}/global/backendServices/api-svc",
        "pathRules": [
            {"paths": ["/old/*"], "urlRedirect": {"httpsRedirect": True, "pathRedirect": "/new"}},
            {"paths": ["/static/*"], "service": f"{API}/global/backendBuckets/assets"},
        ],
        "routeRules": [{
            "priority": 10,
            "routeAction": {"weightedBackendServices": [
                {"backendService": f"{API}/global/backendServices/canary-svc", "weight": 10},
                {"backendService": f"{API}/global/backendServices/api-svc", "weight": 90},
            ]},
        }],
    }],
}
# Redirects, but one path keeps the request's scheme: still answers over plain HTTP.
HALF_REDIRECT_MAP = {
    "name": "half-map", "id": "203", "defaultUrlRedirect": {"httpsRedirect": True},
    "hostRules": [{"hosts": ["old.example.com"], "pathMatcher": "old"}],
    "pathMatchers": [{"name": "old", "defaultUrlRedirect": {"hostRedirect": "www.example.com", "httpsRedirect": False}}],
}

HTTP_PROXY_REDIRECT = {"name": "redirect-proxy", "id": "301", "urlMap": f"{API}/global/urlMaps/redirect-map"}
HTTP_PROXY_SERVING = {"name": "serving-proxy", "id": "302", "urlMap": f"{API}/global/urlMaps/web-map",
                      "httpKeepAliveTimeoutSec": 120}

HTTPS_PROXY = {
    "name": "web-proxy", "id": "401", "urlMap": f"{API}/global/urlMaps/web-map",
    "sslPolicy": f"{API}/global/sslPolicies/fips", "httpKeepAliveTimeoutSec": 300,
    "sslCertificates": [f"{API}/global/sslCertificates/web-cert", f"{API}/global/sslCertificates/old-cert"],
    "quicOverride": "NONE",
}
HTTPS_PROXY_CERT_MAP = {
    "name": "map-proxy", "id": "402", "urlMap": f"{API}/global/urlMaps/web-map",
    "certificateMap": "//certificatemanager.googleapis.com/projects/proj-a/locations/global/certificateMaps/edge",
}
HTTPS_PROXY_REGIONAL_CM = {
    "name": "regional-proxy", "id": "403", "region": f"{API}/regions/us-east4",
    "urlMap": f"{API}/regions/us-east4/urlMaps/regional-map",
    "sslCertificates": ["//certificatemanager.googleapis.com/projects/proj-a/locations/us-east4/certificates/regional"],
}
SSL_PROXY = {"name": "tcp-tls", "id": "404", "service": f"{API}/global/backendServices/tls-svc",
             "sslCertificates": [f"{API}/global/sslCertificates/web-cert"]}

MANAGED_CERT = {
    "name": "web-cert", "id": "501", "type": "MANAGED",
    "managed": {"domains": ["www.example.com", "api.example.com"], "status": "ACTIVE",
                "domainStatus": {"www.example.com": "ACTIVE", "api.example.com": "ACTIVE"}},
    "subjectAlternativeNames": ["www.example.com", "api.example.com"],
    "expireTime": "2027-03-02T00:00:00.000-00:00",  # 60 days after NOW
    "certificate": "-----BEGIN CERTIFICATE-----\nPUBLIC\n-----END CERTIFICATE-----",
}
SELF_MANAGED_CERT = {
    "name": "old-cert", "id": "502", "type": "SELF_MANAGED",
    "selfManaged": {"certificate": "-----BEGIN CERTIFICATE-----\nPUBLIC\n-----END CERTIFICATE-----",
                    "privateKey": "-----BEGIN PRIVATE KEY-----\nSELFMANAGED-KEY\n-----END PRIVATE KEY-----"},
    "privateKey": "-----BEGIN PRIVATE KEY-----\nTOPLEVEL-KEY\n-----END PRIVATE KEY-----",
    "subjectAlternativeNames": ["old.example.com"],
    "expireTime": "2027-01-11T12:00:00.000-00:00",  # 10.5 days after NOW
}
PROVISIONING_CERT = {
    "name": "new-cert", "id": "503", "region": f"{API}/regions/us-east4", "type": "MANAGED",
    "managed": {"domains": ["new.example.com"], "status": "PROVISIONING",
                "domainStatus": {"new.example.com": "FAILED_NOT_VISIBLE"}},
}
EXPIRED_CERT = {"name": "dead-cert", "id": "504", "expireTime": "2026-12-25T00:00:00Z"}

SERVERLESS_NEG = {
    "name": "run-neg", "id": "601", "region": f"{API}/regions/us-east4", "networkEndpointType": "SERVERLESS",
    "cloudRun": {"service": "api"},
}
ZONAL_NEG = {
    "name": "vm-neg", "id": "602", "zone": f"{API}/zones/us-east4-a", "networkEndpointType": "GCE_VM_IP_PORT",
    "network": f"{API}/global/networks/vpc",
}
FUNCTION_NEG = {
    "name": "fn-neg", "id": "603", "region": f"{API}/regions/us-east4", "networkEndpointType": "SERVERLESS",
    "cloudFunction": {"urlMask": "/<function>"},
}

SERVERLESS_BACKEND = {
    "name": "api-svc", "id": "701", "protocol": "HTTP", "timeoutSec": 30, "loadBalancingScheme": "EXTERNAL_MANAGED",
    "connectionDraining": {"drainingTimeoutSec": 0},
    "securityPolicy": f"{API}/global/securityPolicies/waf",
    "backends": [{"group": f"{API}/regions/us-east4/networkEndpointGroups/run-neg"}],
    "iap": {"enabled": True, "oauth2ClientId": "123-abc.apps.googleusercontent.com",
            "oauth2ClientSecret": "GOCSPX-PLAINTEXT-SECRET", "oauth2ClientSecretSha256": "deadbeefcafe"},
    "logConfig": {"enable": True, "sampleRate": 1.0},
}
VM_BACKEND = {
    "name": "web-svc", "id": "702", "protocol": "HTTP", "timeoutSec": 600, "portName": "http",
    "loadBalancingScheme": "EXTERNAL_MANAGED", "connectionDraining": {"drainingTimeoutSec": 300},
    "healthChecks": [f"{API}/global/healthChecks/web-hc"], "enableCDN": True, "sessionAffinity": "NONE",
    "backends": [{"group": f"{API}/zones/us-east4-a/instanceGroups/web-ig"},
                 {"group": f"{API}/zones/us-east4-a/networkEndpointGroups/vm-neg"}],
}
TLS_BACKEND = {
    "name": "internal-svc", "id": "703", "region": f"{API}/regions/us-east4", "protocol": "HTTPS", "timeoutSec": 30,
    "loadBalancingScheme": "INTERNAL_MANAGED",
    "backends": [{"group": f"{API}/zones/us-east4-a/networkEndpointGroups/unlisted-neg"}],
}

POLICIES = {"fips": {"name": "fips", "min_tls_version": "TLS_1_2", "profile": "FIPS_202205"}}

# The keys a 0.1.0 proxy record had. 0.2.0 may add keys but must keep every one of these.
PROXY_KEYS_0_1_0 = {
    "name", "id", "type", "scope", "ssl_policy", "uses_default_ssl_policy", "ssl_policy_resolved",
    "effective_min_tls_version", "effective_profile", "meets_tls_floor", "weak_tls", "ssl_certificate_count",
    "ssl_certificates", "certificate_map", "url_map", "backend_service", "quic_override", "tls_early_data",
    "server_tls_policy", "proxy_header", "creation_timestamp",
}
SUMMARY_KEYS_0_1_0 = {
    "compute_api_readable", "tls_floor", "default_min_tls_version_when_no_policy", "total_ssl_policies",
    "weak_ssl_policies", "permissive_profile_ssl_policies", "ssl_policy_min_tls_versions", "ssl_policy_profiles",
    "total_proxies", "https_proxies", "ssl_proxies", "proxies_with_ssl_policy", "proxies_on_default_ssl_policy",
    "proxies_meeting_tls_floor", "tls_floor_percentage", "proxies_with_weak_tls",
    "proxies_with_unresolved_ssl_policy", "proxies_with_certificate_map", "proxies_with_server_tls_policy",
}


def by_key(records):
    return {(r["scope"], r["name"]): r for r in records}


def build(now=NOW):
    """Every record list, joined the way main() joins them."""
    certs = [fetcher.certificate_record(c, now=now) for c in (MANAGED_CERT, SELF_MANAGED_CERT, PROVISIONING_CERT, EXPIRED_CERT)]
    maps = [fetcher.url_map_record(m) for m in (REDIRECT_MAP, SERVING_MAP, HALF_REDIRECT_MAP)]
    rules = [fetcher.forwarding_rule_record(r) for r in (FR_HTTPS, FR_HTTP, FR_HTTP_SERVING, FR_INTERNAL, FR_PSC, FR_VPN)]
    related = {"certificates": by_key(certs), "url_maps": by_key(maps), "forwarding_rules": rules}
    proxies = [
        fetcher.proxy_record(HTTPS_PROXY, "target_https_proxy", POLICIES, **related),
        fetcher.proxy_record(HTTPS_PROXY_CERT_MAP, "target_https_proxy", POLICIES, **related),
        fetcher.proxy_record(HTTPS_PROXY_REGIONAL_CM, "target_https_proxy", POLICIES, **related),
        fetcher.proxy_record(SSL_PROXY, "target_ssl_proxy", POLICIES, **related),
    ]
    http = [fetcher.http_proxy_record(p, url_maps=by_key(maps), forwarding_rules=rules)
            for p in (HTTP_PROXY_REDIRECT, HTTP_PROXY_SERVING)]
    negs = [fetcher.network_endpoint_group_record(n) for n in (SERVERLESS_NEG, ZONAL_NEG, FUNCTION_NEG)]
    services = [fetcher.backend_service_record(s, negs=by_key(negs)) for s in (SERVERLESS_BACKEND, VM_BACKEND, TLS_BACKEND)]
    certs = fetcher.with_certificate_usage(certs, proxies)
    return {"certificates": certs, "url_maps": maps, "forwarding_rules": rules, "proxies": proxies,
            "http_proxies": http, "network_endpoint_groups": negs, "backend_services": services}


# --- forwarding rules ---

def test_an_external_https_rule_names_its_proxy_and_address():
    record = fetcher.forwarding_rule_record(FR_HTTPS)
    assert (record["name"], record["scope"]) == ("web-https", "global")
    assert (record["ip_address"], record["ip_protocol"], record["port_range"]) == ("34.1.2.3", "TCP", "443-443")
    assert (record["load_balancing_scheme"], record["exposure"], record["external"]) == ("EXTERNAL_MANAGED", "external", True)
    assert (record["target"], record["target_kind"], record["target_scope"]) == ("web-proxy", "target_https_proxy", "global")
    assert record["network_tier"] == "PREMIUM" and record["ip_version"] == "IPV4"


def test_an_internal_passthrough_rule_is_internal_and_names_its_backend_service():
    record = fetcher.forwarding_rule_record(FR_INTERNAL)
    assert (record["scope"], record["exposure"], record["external"]) == ("us-east4", "internal", False)
    assert record["ports"] == ["443", "8443"] and record["port_range"] is None
    assert (record["target"], record["target_kind"], record["backend_service"]) == (None, None, "internal-svc")
    assert (record["network"], record["subnetwork"], record["allow_global_access"]) == ("vpc", "app", True)


@pytest.mark.parametrize("scheme, expected", [
    ("EXTERNAL", "external"), ("EXTERNAL_MANAGED", "external"), ("EXTERNAL_PASSTHROUGH", "external"),
    ("INTERNAL", "internal"), ("INTERNAL_MANAGED", "internal"), ("INTERNAL_SELF_MANAGED", "internal"),
    # No scheme (Private Service Connect) or one never seen: never assumed internal.
    (None, "unspecified"), ("INVALID", "unspecified"), ("SOMETHING_NEW", "unspecified"),
])
def test_exposure_comes_from_the_scheme_and_an_unknown_one_is_not_internal(scheme, expected):
    assert fetcher.exposure_of(scheme) == expected


def test_the_scheme_table_holds_every_value_the_api_defines(gcp_enums):
    values = set(gcp_enums("ForwardingRule", "loadBalancingScheme")) | set(gcp_enums("BackendService", "loadBalancingScheme"))
    unknown = {v for v in values if fetcher.exposure_of(v) == "unspecified"}
    assert unknown == {"INVALID", "INVALID_LOAD_BALANCING_SCHEME"}


def test_a_private_service_connect_endpoint_and_a_classic_vpn_rule_are_named_for_what_they_are():
    psc = fetcher.forwarding_rule_record(FR_PSC)
    assert (psc["target"], psc["target_kind"], psc["exposure"]) == ("all-apis", "google_apis_bundle", "unspecified")
    vpn = fetcher.forwarding_rule_record(FR_VPN)
    assert (vpn["target"], vpn["target_kind"], vpn["target_scope"], vpn["external"]) == ("classic-gw", "target_vpn_gateway", "us-east4", True)


@pytest.mark.parametrize("url, expected", [
    (f"{API}/global/urlMaps/m", ("global", "urlMaps", "m")),
    ("projects/p/regions/us-east4/urlMaps/m", ("us-east4", "urlMaps", "m")),
    ("regions/us-east4/urlMaps/m", ("us-east4", "urlMaps", "m")),
    ("global/urlMaps/m", ("global", "urlMaps", "m")),
    (f"{API}/zones/us-east4-a/instanceGroups/ig", ("us-east4-a", "instanceGroups", "ig")),
    ("m", (None, None, "m")),
    (None, (None, None, None)),
])
def test_resource_urls_are_split_in_full_partial_and_bare_form(url, expected):
    parsed = fetcher.parse_resource_url(url)
    assert (parsed["scope"], parsed["collection"], parsed["name"]) == expected


# --- URL maps and plain-HTTP front ends ---

def test_a_map_whose_only_route_is_an_https_redirect_redirects_everything():
    record = fetcher.url_map_record(REDIRECT_MAP)
    assert record["redirects_all_to_https"] is True and record["default_redirects_to_https"] is True
    assert record["routes_not_redirecting_to_https"] == [] and record["backend_services"] == []
    assert record["default_url_redirect"] == {
        "https_redirect": True, "host_redirect": None, "path_redirect": None, "prefix_redirect": None,
        "redirect_response_code": "MOVED_PERMANENTLY_DEFAULT", "strip_query": False,
    }


def test_a_map_that_serves_backends_lists_each_route_that_does_not_redirect():
    record = fetcher.url_map_record(SERVING_MAP)
    assert record["redirects_all_to_https"] is False and record["default_redirects_to_https"] is False
    assert record["routes_not_redirecting_to_https"] == [
        "default", "path_matcher:api:default", "path_matcher:api:path_rule:/static/*", "path_matcher:api:route_rule:10",
    ]
    assert record["backend_services"] == ["api-svc", "canary-svc", "web-svc"] and record["backend_buckets"] == ["assets"]
    assert (record["hosts"], record["host_rule_count"], record["path_matcher_count"], record["route_count"]) == (
        ["api.example.com"], 1, 1, 5)


def test_a_redirect_that_keeps_the_scheme_is_not_an_https_redirect():
    record = fetcher.url_map_record(HALF_REDIRECT_MAP)
    assert record["default_redirects_to_https"] is True
    assert record["redirects_all_to_https"] is False
    assert record["routes_not_redirecting_to_https"] == ["path_matcher:old:default"]


def test_a_map_that_only_serves_a_bucket_does_not_redirect():
    record = fetcher.url_map_record({"name": "static", "defaultService": f"{API}/global/backendBuckets/site"})
    assert (record["backend_services"], record["backend_buckets"], record["redirects_all_to_https"]) == ([], ["site"], False)


def test_a_route_with_both_a_redirect_and_a_backend_does_not_count_as_redirect_only():
    record = fetcher.url_map_record({"name": "odd", "defaultService": "global/backendServices/x",
                                     "defaultUrlRedirect": {"httpsRedirect": True}})
    assert record["redirects_all_to_https"] is False


def test_an_http_proxy_takes_its_verdict_from_its_url_map():
    data = build()
    redirect, serving = data["http_proxies"]
    assert (redirect["name"], redirect["redirects_all_to_https"], redirect["url_map_resolved"]) == ("redirect-proxy", True, True)
    assert redirect["forwarding_rules"] == ["global/web-http"] and redirect["externally_exposed"] is True
    assert (serving["redirects_all_to_https"], serving["http_keep_alive_timeout_sec"]) == (False, 120)
    assert serving["backend_services"] == ["api-svc", "canary-svc", "web-svc"] and serving["backend_buckets"] == ["assets"]
    assert redirect["backend_services"] == [] and redirect["backend_buckets"] == []
    assert serving["external_forwarding_rules"] == ["global/legacy-http"]


def test_an_http_proxy_whose_url_map_was_not_read_is_unknown_not_a_pass_or_a_fail():
    unread = fetcher.http_proxy_record(HTTP_PROXY_REDIRECT, url_maps=None, forwarding_rules=None)
    assert unread["redirects_all_to_https"] is None and unread["url_map_resolved"] is False
    assert unread["forwarding_rules"] is None and unread["externally_exposed"] is None
    missing = fetcher.http_proxy_record(HTTP_PROXY_REDIRECT, url_maps={}, forwarding_rules=[])
    assert missing["redirects_all_to_https"] is None and missing["forwarding_rules"] == []
    assert missing["externally_exposed"] is False


def test_a_regional_proxy_resolves_the_regional_map_not_a_global_one_of_the_same_name():
    global_map = fetcher.url_map_record({"name": "m", "defaultUrlRedirect": {"httpsRedirect": True}})
    regional_map = fetcher.url_map_record({"name": "m", "region": f"{API}/regions/us-east4",
                                           "defaultService": f"{API}/regions/us-east4/backendServices/s"})
    proxy = {"name": "p", "region": f"{API}/regions/us-east4", "urlMap": f"{API}/regions/us-east4/urlMaps/m"}
    record = fetcher.http_proxy_record(proxy, url_maps=by_key([global_map, regional_map]), forwarding_rules=[])
    assert record["redirects_all_to_https"] is False


# --- certificates ---

def test_a_managed_certificate_reports_status_domains_and_whole_days_to_expiry():
    record = fetcher.certificate_record(MANAGED_CERT, now=NOW)
    assert (record["type"], record["managed"], record["managed_status"]) == ("MANAGED", True, "ACTIVE")
    assert record["managed_domains"] == ["api.example.com", "www.example.com"]
    assert record["managed_domains_not_active"] == []
    assert record["subject_alternative_names"] == ["api.example.com", "www.example.com"]
    assert record["expire_time"] == "2027-03-02T00:00:00.000-00:00"
    assert (record["days_until_expiry"], record["expired"], record["expires_within_30_days"]) == (60, False, False)


def test_expiry_flags_at_the_edges_of_the_window():
    def flags(expire_time):
        r = fetcher.certificate_record({"name": "c", "expireTime": expire_time}, now=NOW)
        return r["days_until_expiry"], r["expired"], r["expires_within_30_days"]

    assert fetcher.CERTIFICATE_EXPIRY_WINDOW_DAYS == 30
    assert flags("2027-01-31T00:00:00Z") == (30, False, True)        # exactly 30 days: inside
    assert flags("2027-01-31T00:00:01Z") == (30, False, False)       # one second past: outside
    assert flags("2027-01-11T12:00:00.000-00:00") == (10, False, True)  # 10.5 days rounds down
    assert flags("2027-01-01T00:00:00Z") == (0, True, False)         # expires now: expired
    assert flags("2026-12-31T23:59:59Z") == (-1, True, False)
    assert flags("2026-12-31T16:00:00.000-08:00") == (0, True, False)  # an offset is honoured
    assert flags(None) == (None, None, None)
    assert flags("not a time") == (None, None, None)


def test_a_certificate_with_no_type_is_self_managed_and_without_a_clock_has_no_age():
    record = fetcher.certificate_record(EXPIRED_CERT)
    assert (record["type"], record["managed"], record["managed_status"]) == (None, False, None)
    assert (record["days_until_expiry"], record["expired"], record["expires_within_30_days"]) == (None, None, None)


def test_a_provisioning_certificate_names_the_domains_that_are_not_active():
    record = fetcher.certificate_record(PROVISIONING_CERT, now=NOW)
    assert (record["scope"], record["managed_status"]) == ("us-east4", "PROVISIONING")
    assert record["managed_domains_not_active"] == ["new.example.com"]
    assert record["managed_domain_status"] == {"new.example.com": "FAILED_NOT_VISIBLE"}
    assert record["expired"] is None


def test_no_key_or_certificate_material_reaches_the_evidence():
    data = build()
    blob = json.dumps(data)
    for secret in ("PRIVATE KEY", "SELFMANAGED-KEY", "TOPLEVEL-KEY", "BEGIN CERTIFICATE", "PUBLIC",
                   "GOCSPX-PLAINTEXT-SECRET", "deadbeefcafe", "apps.googleusercontent.com"):
        assert secret not in blob
    for cert in data["certificates"]:
        assert not {"private_key", "certificate", "self_managed"} & set(cert)
    for service in data["backend_services"]:
        assert not [k for k in service if "oauth" in k or "secret" in k]


# --- HTTPS / SSL proxies ---

def test_the_proxy_record_keeps_every_0_1_0_field_with_its_old_value():
    old_style = fetcher.proxy_record(HTTPS_PROXY, "target_https_proxy", POLICIES)
    new_style = build()["proxies"][0]
    assert PROXY_KEYS_0_1_0 <= set(old_style) and PROXY_KEYS_0_1_0 <= set(new_style)
    assert {k: old_style[k] for k in PROXY_KEYS_0_1_0} == {k: new_style[k] for k in PROXY_KEYS_0_1_0}
    assert old_style["ssl_certificates"] == ["old-cert", "web-cert"] and old_style["ssl_certificate_count"] == 2
    assert (old_style["ssl_policy"], old_style["effective_min_tls_version"], old_style["url_map"]) == ("fips", "TLS_1_2", "web-map")


def test_an_https_proxy_carries_its_keep_alive_certificates_frontends_and_backends():
    proxy = build()["proxies"][0]
    assert (proxy["http_keep_alive_timeout_sec"], proxy["http_keep_alive_timeout_set"]) == (300, True)
    assert proxy["certificate_details"] == [
        {"name": "old-cert", "scope": "global", "source": "compute_ssl_certificate", "resolved": True,
         "type": "SELF_MANAGED", "managed_status": None, "expire_time": "2027-01-11T12:00:00.000-00:00",
         "days_until_expiry": 10, "expired": False},
        {"name": "web-cert", "scope": "global", "source": "compute_ssl_certificate", "resolved": True,
         "type": "MANAGED", "managed_status": "ACTIVE", "expire_time": "2027-03-02T00:00:00.000-00:00",
         "days_until_expiry": 60, "expired": False},
    ]
    assert proxy["uses_certificate_manager"] is False
    assert proxy["all_certificates_managed_and_active"] is False  # one of the two is self-managed
    assert proxy["url_map_backend_services"] == ["api-svc", "canary-svc", "web-svc"]
    assert proxy["url_map_backend_buckets"] == ["assets"]
    assert proxy["forwarding_rules"] == ["global/web-https"] and proxy["externally_exposed"] is True


def test_a_proxy_with_only_an_active_managed_certificate_passes_and_an_unset_keep_alive_is_null():
    ssl_proxy = build()["proxies"][3]
    assert ssl_proxy["type"] == "target_ssl_proxy" and ssl_proxy["all_certificates_managed_and_active"] is True
    assert (ssl_proxy["http_keep_alive_timeout_sec"], ssl_proxy["http_keep_alive_timeout_set"]) == (None, False)
    assert ssl_proxy["forwarding_rules"] == [] and ssl_proxy["externally_exposed"] is False


def test_certificate_manager_is_named_but_never_judged():
    with_map, regional = build()["proxies"][1:3]
    assert with_map["certificate_map"] == "edge" and with_map["uses_certificate_manager"] is True
    assert with_map["certificate_details"] == [] and with_map["all_certificates_managed_and_active"] is None
    assert regional["certificate_details"] == [
        {"name": "regional", "scope": "us-east4", "source": "certificate_manager", "resolved": False, "type": None,
         "managed_status": None, "expire_time": None, "days_until_expiry": None, "expired": None},
    ]
    assert regional["uses_certificate_manager"] is True and regional["all_certificates_managed_and_active"] is None
    assert regional["url_map_backend_services"] is None  # regional-map was not among the maps read
    assert regional["ssl_certificates"] == ["regional"]  # the 0.1.0 field still lists the name


def test_a_certificate_that_was_not_read_is_unresolved_and_the_verdict_is_unknown_or_false():
    not_read = fetcher.proxy_record(HTTPS_PROXY, "target_https_proxy", POLICIES)
    assert [d["resolved"] for d in not_read["certificate_details"]] == [False, False]
    assert not_read["all_certificates_managed_and_active"] is None
    assert not_read["forwarding_rules"] is None and not_read["url_map_backend_services"] is None
    assert not_read["url_map_backend_buckets"] is None
    missing = fetcher.proxy_record(HTTPS_PROXY, "target_https_proxy", POLICIES, certificates={})
    assert missing["all_certificates_managed_and_active"] is False
    none_at_all = fetcher.proxy_record({"name": "bare"}, "target_https_proxy", POLICIES, certificates={})
    assert none_at_all["all_certificates_managed_and_active"] is False


def test_certificates_learn_which_proxies_present_them():
    certs = by_key(build()["certificates"])
    assert certs[("global", "web-cert")]["attached_to_proxies"] == ["global/tcp-tls", "global/web-proxy"]
    assert certs[("global", "dead-cert")]["attached_to_proxies"] == [] and certs[("global", "dead-cert")]["attached"] is False
    unknown = fetcher.with_certificate_usage([fetcher.certificate_record(MANAGED_CERT, now=NOW)], None)
    assert unknown[0]["attached_to_proxies"] is None and unknown[0]["attached"] is None


# --- backend services ---

def test_a_serverless_backend_service_names_its_cloud_run_service_and_drops_the_iap_secret():
    record = build()["backend_services"][0]
    assert (record["name"], record["protocol"], record["cleartext_http_protocol"]) == ("api-svc", "HTTP", True)
    assert (record["timeout_sec"], record["connection_draining_timeout_sec"]) == (30, 0)
    assert (record["security_policy"], record["iap_enabled"], record["logging_enabled"]) == ("waf", True, True)
    assert record["backends"] == [{
        "group": "run-neg", "group_kind": "network_endpoint_group", "group_scope": "us-east4",
        "endpoint_type": "SERVERLESS", "cloud_run_service": "api", "cloud_function": None, "app_engine_service": None,
    }]
    assert record["backend_endpoint_types"] == ["SERVERLESS"] and record["all_backends_serverless"] is True
    assert (record["exposure"], record["load_balancing_scheme"]) == ("external", "EXTERNAL_MANAGED")


def test_a_vm_backend_service_is_not_serverless():
    record = build()["backend_services"][1]
    assert (record["protocol"], record["cleartext_http_protocol"], record["timeout_sec"]) == ("HTTP", True, 600)
    assert (record["connection_draining_timeout_sec"], record["cdn_enabled"], record["port_name"]) == (300, True, "http")
    assert record["backend_endpoint_types"] == ["GCE_VM_IP_PORT", "INSTANCE_GROUP"]
    assert record["all_backends_serverless"] is False and record["health_checks"] == ["web-hc"]
    assert (record["security_policy"], record["iap_enabled"]) == (None, False)


def test_a_backend_whose_neg_was_not_read_is_unknown_not_serverless():
    record = build()["backend_services"][2]
    assert (record["scope"], record["protocol"], record["cleartext_http_protocol"]) == ("us-east4", "HTTPS", False)
    assert record["backends"][0]["endpoint_type"] is None
    assert record["backend_endpoint_types"] == ["UNRESOLVED"] and record["all_backends_serverless"] is None
    assert record["connection_draining_timeout_sec"] is None
    no_backends = fetcher.backend_service_record({"name": "empty", "protocol": "H2C"})
    assert no_backends["all_backends_serverless"] is False and no_backends["cleartext_http_protocol"] is True


def test_a_serverless_neg_that_routes_by_url_mask_keeps_the_mask():
    record = fetcher.network_endpoint_group_record(FUNCTION_NEG)
    assert (record["scope"], record["network_endpoint_type"]) == ("us-east4", "SERVERLESS")
    assert (record["cloud_function"], record["cloud_function_url_mask"]) == (None, "/<function>")
    zonal = fetcher.network_endpoint_group_record(ZONAL_NEG)
    assert (zonal["scope"], zonal["network"]) == ("us-east4-a", "vpc")


# --- summary ---

def summary_of(data, **overrides):
    lists = {k: data[k] for k in ("forwarding_rules", "http_proxies", "url_maps", "certificates",
                                   "backend_services", "network_endpoint_groups")}
    lists.update(overrides)
    return fetcher.summarize([], data["proxies"], **lists)


def test_the_summary_answers_each_question_directly():
    summary = summary_of(build())
    new = {k: v for k, v in summary.items() if k not in SUMMARY_KEYS_0_1_0}
    assert new == {
        "forwarding_rules_readable": True,
        "total_forwarding_rules": 6,
        "external_forwarding_rule_count": 4,
        "external_forwarding_rules": ["global/legacy-http", "global/web-http", "global/web-https", "us-east4/vpn-esp"],
        "external_forwarding_rule_addresses": ["34.1.2.3", "34.9.9.9", "35.5.5.5"],
        "external_forwarding_rule_target_kinds": ["target_http_proxy", "target_https_proxy", "target_vpn_gateway"],
        "internal_forwarding_rule_count": 1,
        "forwarding_rules_with_unspecified_scheme": ["global/psc-apis"],
        "external_https_forwarding_rules": ["global/web-https"],
        "external_http_forwarding_rules": ["global/legacy-http", "global/web-http"],
        "http_proxies_readable": True,
        "url_maps_readable": True,
        "total_http_proxies": 2,
        "total_url_maps": 3,
        "http_proxies_redirecting_all_to_https": 1,
        "http_proxies_not_redirecting_to_https": ["global/serving-proxy"],
        "external_http_forwarding_rules_not_redirecting_to_https": ["global/legacy-http"],
        "ssl_certificates_readable": True,
        "total_ssl_certificates": 4,
        "managed_ssl_certificates": 2,
        "self_managed_ssl_certificates": 2,
        "managed_ssl_certificates_not_active": ["us-east4/new-cert"],
        "certificate_expiry_window_days": 30,
        "ssl_certificates_expired": ["global/dead-cert"],
        "ssl_certificates_expiring_within_30_days": ["global/old-cert"],
        "ssl_certificates_with_unknown_expiry": ["us-east4/new-cert"],
        "min_days_until_ssl_certificate_expiry": -7,
        "ssl_certificates_not_attached": ["global/dead-cert", "us-east4/new-cert"],
        "proxies_with_all_certificates_managed_and_active": 1,
        "proxies_with_certificates_not_managed_or_not_active": ["global/web-proxy"],
        "proxies_using_certificate_manager": ["global/map-proxy", "us-east4/regional-proxy"],
        "https_proxies_with_keep_alive_timeout_set": 1,
        "http_keep_alive_timeouts_sec": [300],
        "max_http_keep_alive_timeout_sec": 300,
        "backend_services_readable": True,
        "network_endpoint_groups_readable": True,
        "total_backend_services": 3,
        "total_network_endpoint_groups": 3,
        "serverless_network_endpoint_groups": 2,
        "backend_service_protocols": ["HTTP", "HTTPS"],
        "backend_services_plain_http": ["global/api-svc", "global/web-svc"],
        "backend_services_plain_http_not_all_serverless": ["global/web-svc"],
        "backend_service_timeouts_sec": [30, 600],
        "max_backend_service_timeout_sec": 600,
        "max_connection_draining_timeout_sec": 300,
        "backend_services_with_security_policy": 1,
        "backend_services_with_iap": 1,
    }


def test_the_0_1_0_summary_fields_keep_their_values_whatever_else_was_read():
    data = build()
    old_call = fetcher.summarize([], data["proxies"])
    new_call = summary_of(data)
    assert SUMMARY_KEYS_0_1_0 <= set(old_call)
    assert {k: old_call[k] for k in SUMMARY_KEYS_0_1_0} == {k: new_call[k] for k in SUMMARY_KEYS_0_1_0}
    assert (old_call["total_proxies"], old_call["https_proxies"], old_call["ssl_proxies"]) == (4, 3, 1)
    assert old_call["proxies_with_certificate_map"] == 1  # HTTP proxies are a separate list and are not counted here


def test_a_list_that_was_not_read_says_so_instead_of_reading_as_empty():
    summary = fetcher.summarize([], [])
    for key in ("forwarding_rules_readable", "http_proxies_readable", "url_maps_readable", "ssl_certificates_readable",
                "backend_services_readable", "network_endpoint_groups_readable"):
        assert summary[key] is False
    assert summary["external_forwarding_rule_count"] == 0 and summary["external_forwarding_rules"] == []
    assert summary["min_days_until_ssl_certificate_expiry"] is None
    assert summary["max_http_keep_alive_timeout_sec"] is None and summary["max_backend_service_timeout_sec"] is None


def test_an_external_http_rule_whose_proxy_was_not_read_is_reported_as_not_redirecting():
    data = build()
    summary = summary_of(data, http_proxies=None)
    assert summary["http_proxies_readable"] is False
    assert summary["external_http_forwarding_rules_not_redirecting_to_https"] == ["global/legacy-http", "global/web-http"]


def test_a_project_with_no_load_balancer_is_clean_evidence():
    empty = {k: [] for k in ("forwarding_rules", "http_proxies", "url_maps", "certificates", "backend_services",
                             "network_endpoint_groups", "proxies")}
    summary = summary_of(empty)
    assert summary["forwarding_rules_readable"] is True and summary["external_forwarding_rule_count"] == 0
    assert summary["external_http_forwarding_rules_not_redirecting_to_https"] == []
    assert summary["ssl_certificates_expired"] == [] and summary["backend_services_plain_http"] == []


# --- against Google's own definitions (needs the gcp extra) ---

@pytest.fixture(name="gcp_enums")
def gcp_enums_fixture():
    pytest.importorskip("googleapiclient", reason="needs the gcp extra: pip install -e '.[gcp]'")
    from tests.gcp_fake import _document

    schemas = _document("compute", "v1")["schemas"]
    return lambda schema, field: schemas[schema]["properties"][field]["enum"]


@pytest.fixture(name="compute_v1")
def compute_v1_fixture():
    return pytest.importorskip("google.cloud.compute_v1", reason="needs the gcp extra: pip install -e '.[gcp]'")


REST_FIXTURES = [
    ("ForwardingRule", [FR_HTTPS, FR_HTTP, FR_HTTP_SERVING, FR_INTERNAL, FR_PSC, FR_VPN]),
    ("UrlMap", [REDIRECT_MAP, SERVING_MAP, HALF_REDIRECT_MAP]),
    ("TargetHttpProxy", [HTTP_PROXY_REDIRECT, HTTP_PROXY_SERVING]),
    ("TargetHttpsProxy", [HTTPS_PROXY, HTTPS_PROXY_CERT_MAP, HTTPS_PROXY_REGIONAL_CM]),
    ("TargetSslProxy", [SSL_PROXY]),
    ("SslCertificate", [MANAGED_CERT, SELF_MANAGED_CERT, PROVISIONING_CERT, EXPIRED_CERT]),
    ("NetworkEndpointGroup", [SERVERLESS_NEG, ZONAL_NEG, FUNCTION_NEG]),
    ("BackendService", [SERVERLESS_BACKEND, VM_BACKEND, TLS_BACKEND]),
]


def test_fixtures_use_fields_the_api_defines():
    pytest.importorskip("googleapiclient", reason="needs the gcp extra: pip install -e '.[gcp]'")
    for schema, fixtures in REST_FIXTURES:
        for fixture in fixtures:
            assert unknown_fields("compute", "v1", schema, fixture) == [], schema


def gapic_dict(compute_v1, message: str, rest: dict) -> dict:
    """The REST resource as the client library hands it over: parsed into the message, then `to_dict()`."""
    cls = getattr(compute_v1, message)
    return cls.to_dict(cls.from_json(json.dumps(rest)))


def test_gapic_to_dict_spells_the_fields_the_way_the_record_functions_read_them(compute_v1):
    """The odd ones: I_p_address, I_p_protocol, type_, enable_c_d_n. A wrong spelling would read as null."""
    rule = gapic_dict(compute_v1, "ForwardingRule", FR_HTTPS)
    assert (rule["I_p_address"], rule["I_p_protocol"]) == ("34.1.2.3", "TCP")
    assert "IPAddress" not in rule and "ip_address" not in rule
    assert gapic_dict(compute_v1, "SslCertificate", MANAGED_CERT)["type_"] == "MANAGED"
    assert gapic_dict(compute_v1, "BackendService", VM_BACKEND)["enable_c_d_n"] is True
    assert gapic_dict(compute_v1, "TargetHttpsProxy", HTTPS_PROXY)["http_keep_alive_timeout_sec"] == 300
    # An optional field that was never set is absent, which is how "not set" is told from 0.
    assert "http_keep_alive_timeout_sec" not in gapic_dict(compute_v1, "TargetHttpsProxy", HTTPS_PROXY_CERT_MAP)


def test_every_record_is_the_same_from_the_rest_shape_and_from_gapic_to_dict(compute_v1):
    related = build()
    lookups = {"certificates": by_key(related["certificates"]), "url_maps": by_key(related["url_maps"]),
               "forwarding_rules": related["forwarding_rules"]}
    negs = by_key(related["network_endpoint_groups"])
    record_functions = {
        "ForwardingRule": fetcher.forwarding_rule_record,
        "UrlMap": fetcher.url_map_record,
        "TargetHttpProxy": lambda raw: fetcher.http_proxy_record(raw, url_maps=lookups["url_maps"],
                                                                 forwarding_rules=lookups["forwarding_rules"]),
        "TargetHttpsProxy": lambda raw: fetcher.proxy_record(raw, "target_https_proxy", POLICIES, **lookups),
        "TargetSslProxy": lambda raw: fetcher.proxy_record(raw, "target_ssl_proxy", POLICIES, **lookups),
        "SslCertificate": lambda raw: fetcher.certificate_record(raw, now=NOW),
        "NetworkEndpointGroup": fetcher.network_endpoint_group_record,
        "BackendService": lambda raw: fetcher.backend_service_record(raw, negs=negs),
    }
    for message, fixtures in REST_FIXTURES:
        for fixture in fixtures:
            from_rest = record_functions[message](fixture)
            from_gapic = record_functions[message](gapic_dict(compute_v1, message, fixture))
            assert from_gapic == from_rest, f"{message} {fixture['name']}"


# --- main() through the real Compute clients, with canned HTTP answers (needs the gcp extra) ---

SSL_POLICY = {"name": "fips", "id": "801", "minTlsVersion": "TLS_1_2", "profile": "FIPS_202205"}

METHODS = [
    "compute.sslPolicies.aggregatedList", "compute.sslCertificates.aggregatedList", "compute.urlMaps.aggregatedList",
    "compute.forwardingRules.aggregatedList", "compute.globalForwardingRules.list",
    "compute.targetHttpsProxies.aggregatedList", "compute.targetSslProxies.list",
    "compute.targetHttpProxies.aggregatedList", "compute.networkEndpointGroups.aggregatedList",
    "compute.backendServices.aggregatedList",
]


def route(fake, **overrides):
    """One answer per call the fetcher makes; `overrides` replaces an answer by its URL fragment."""
    answers = {
        "aggregated/sslPolicies": aggregated("SslPoliciesScopedList", [SSL_POLICY]),
        "aggregated/sslCertificates": aggregated(
            "SslCertificatesScopedList", [MANAGED_CERT, SELF_MANAGED_CERT, PROVISIONING_CERT, EXPIRED_CERT]),
        "aggregated/urlMaps": aggregated("UrlMapsScopedList", [REDIRECT_MAP, SERVING_MAP, HALF_REDIRECT_MAP]),
        # The aggregated list returns one global rule here; the global list returns it again with the rest.
        "aggregated/forwardingRules": aggregated("ForwardingRulesScopedList", [FR_HTTPS, FR_INTERNAL, FR_VPN]),
        "global/forwardingRules": listed([FR_HTTPS, FR_HTTP, FR_HTTP_SERVING, FR_PSC]),
        "aggregated/targetHttpsProxies": aggregated(
            "TargetHttpsProxiesScopedList", [HTTPS_PROXY, HTTPS_PROXY_CERT_MAP, HTTPS_PROXY_REGIONAL_CM]),
        "global/targetSslProxies": listed([SSL_PROXY]),
        "aggregated/targetHttpProxies": aggregated("TargetHttpProxiesScopedList", [HTTP_PROXY_REDIRECT, HTTP_PROXY_SERVING]),
        "aggregated/networkEndpointGroups": aggregated(
            "NetworkEndpointGroupsScopedList", [SERVERLESS_NEG, ZONAL_NEG, FUNCTION_NEG]),
        "aggregated/backendServices": aggregated("BackendServicesScopedList", [SERVERLESS_BACKEND, VM_BACKEND, TLS_BACKEND]),
    }
    answers.update({key.replace("__", "/"): value for key, value in overrides.items()})
    for fragment, answer in answers.items():
        fake.on(rf"/{fragment}(\?|$)", *(answer if isinstance(answer, tuple) else (answer,)))
    return fake


def test_main_reads_every_list_through_the_real_clients_and_joins_them(compute_fake, monkeypatch, tmp_path):
    route(compute_fake, aggregated__backendServices=(
        aggregated("BackendServicesScopedList", [SERVERLESS_BACKEND], next_page_token="page2"),
        aggregated("BackendServicesScopedList", [VM_BACKEND, TLS_BACKEND]),
    ))
    code, evidence, status = compute_fake.run_main(fetcher, monkeypatch, tmp_path, environment="prod")
    assert (code, status) == (0, None)
    assert sorted(compute_fake.method_ids) == sorted(METHODS + ["compute.backendServices.aggregatedList"])
    assert compute_fake.calls[-1] == "projects/proj-a/aggregated/backendServices?pageToken=page2"
    results, summary = evidence["results"], evidence["summary"]
    assert set(results) == {"ssl_policies", "proxies", "forwarding_rules", "http_proxies", "url_maps",
                            "ssl_certificates", "backend_services", "network_endpoint_groups"}
    # A global rule that both calls returned is kept once; sorted by scope then name.
    assert [(r["scope"], r["name"]) for r in results["forwarding_rules"]] == [
        ("global", "legacy-http"), ("global", "psc-apis"), ("global", "web-http"), ("global", "web-https"),
        ("us-east4", "ilb"), ("us-east4", "vpn-esp"),
    ]
    https = [r for r in results["forwarding_rules"] if r["name"] == "web-https"][0]
    assert (https["ip_address"], https["ip_protocol"], https["external"], https["target_kind"]) == (
        "34.1.2.3", "TCP", True, "target_https_proxy")
    assert [p["name"] for p in results["proxies"]] == ["map-proxy", "web-proxy", "regional-proxy", "tcp-tls"]
    web = results["proxies"][1]
    assert web["effective_min_tls_version"] == "TLS_1_2" and web["forwarding_rules"] == ["global/web-https"]
    assert (web["http_keep_alive_timeout_sec"], [d["resolved"] for d in web["certificate_details"]]) == (300, [True, True])
    assert [p["redirects_all_to_https"] for p in results["http_proxies"]] == [True, False]
    assert [(c["name"], c["type"], c["attached"]) for c in results["ssl_certificates"]] == [
        ("dead-cert", None, False), ("old-cert", "SELF_MANAGED", True), ("web-cert", "MANAGED", True),
        ("new-cert", "MANAGED", False)]
    # Both pages of backend services, sorted, and joined to the network endpoint groups.
    assert [(s["scope"], s["name"]) for s in results["backend_services"]] == [
        ("global", "api-svc"), ("global", "web-svc"), ("us-east4", "internal-svc")]
    assert results["backend_services"][0]["backends"][0]["cloud_run_service"] == "api"
    assert results["backend_services"][1]["cdn_enabled"] is True
    assert summary["compute_api_readable"] is True and summary["forwarding_rules_readable"] is True
    assert summary["external_forwarding_rules"] == ["global/legacy-http", "global/web-http", "global/web-https", "us-east4/vpn-esp"]
    assert summary["external_http_forwarding_rules_not_redirecting_to_https"] == ["global/legacy-http"]
    assert summary["backend_services_plain_http_not_all_serverless"] == ["global/web-svc"]
    assert (summary["total_proxies"], summary["total_ssl_policies"], summary["total_http_proxies"]) == (4, 1, 2)
    metadata = evidence["metadata"]
    assert (metadata["project"], metadata["environment"]) == ("proj-a", "prod")
    assert metadata["partial_failure"] is False and metadata["api_failures"] == []
    assert "skipped_calls" not in metadata
    assert (tmp_path / "evidence" / "gcp_load_balancer_tls_configuration_proj-a.json").exists()
    blob = json.dumps(evidence)
    for secret in ("PRIVATE KEY", "BEGIN CERTIFICATE", "GOCSPX", "deadbeefcafe", "apps.googleusercontent.com"):
        assert secret not in blob
    compute_fake.assert_clean()


def test_an_api_that_was_never_enabled_is_evidence_not_a_failure(compute_fake, monkeypatch, tmp_path):
    compute_fake.on(r".", service_disabled("compute.googleapis.com"))
    code, evidence, status = compute_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    summary = evidence["summary"]
    assert summary["compute_api_readable"] is False and summary["forwarding_rules_readable"] is False
    assert summary["backend_services_readable"] is False and summary["ssl_certificates_readable"] is False
    assert summary["external_forwarding_rule_count"] == 0 and evidence["results"]["forwarding_rules"] == []
    assert evidence["metadata"]["partial_failure"] is False
    assert sorted(s["operation"] for s in evidence["metadata"]["skipped_calls"]) == sorted(METHODS)
    assert sorted(compute_fake.method_ids) == sorted(METHODS)


def test_a_denied_new_list_fails_the_run_and_leaves_the_old_evidence_intact(compute_fake, monkeypatch, tmp_path):
    route(compute_fake, global__forwardingRules=permission_denied("compute.globalForwardingRules.list"))
    code, evidence, status = compute_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert status["code"] == "not_authorized" and "compute.globalForwardingRules.list" in status["error"]
    assert evidence["metadata"]["partial_failure"] is True
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == ["compute.globalForwardingRules.list"]
    # The regional half was read, but half a list must not look like the whole one.
    assert evidence["results"]["forwarding_rules"] == [] and evidence["summary"]["forwarding_rules_readable"] is False
    web = [p for p in evidence["results"]["proxies"] if p["name"] == "web-proxy"][0]
    assert web["forwarding_rules"] is None and web["externally_exposed"] is None
    # What 0.1.0 collected is still there and still marked readable.
    assert evidence["summary"]["compute_api_readable"] is True and evidence["summary"]["total_proxies"] == 4


def test_a_second_page_that_fails_keeps_no_partial_list(compute_fake, monkeypatch, tmp_path):
    route(compute_fake, aggregated__backendServices=(
        aggregated("BackendServicesScopedList", [SERVERLESS_BACKEND], next_page_token="page2"),
        permission_denied("compute.backendServices.list"),
    ))
    code, evidence, _status = compute_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert evidence["results"]["backend_services"] == [] and evidence["summary"]["backend_services_readable"] is False
    assert evidence["summary"]["backend_services_plain_http"] == []
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == ["compute.backendServices.aggregatedList"]


def test_a_misnamed_scope_field_fails_instead_of_reading_as_none(compute_v1):
    class Client:
        def aggregated_list(self, project):
            return [("global", compute_v1.UrlMapsScopedList())]

    with pytest.raises(AttributeError):
        fetcher._aggregated(Client(), "proj-a", "urlmaps", compute_v1.UrlMap)
    assert fetcher._aggregated(Client(), "proj-a", "url_maps", compute_v1.UrlMap) == []
