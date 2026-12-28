"""gcp_iap_configuration: which applications sit behind IAP and who may pass, and main() against fake Google APIs."""

from __future__ import annotations

import json

from tests.gcp_fake import (
    gcp_fake_fixture,  # noqa: F401
    load_fetcher,
    not_found,
    permission_denied,
    service_disabled,
    unknown_fields,
)

fetcher = load_fetcher("iap_configuration")

NUMBER = "123456"
WEB = f"projects/{NUMBER}/iap_web"
TUNNEL = f"projects/{NUMBER}/iap_tunnel"
LEVEL = "accessPolicies/987/accessLevels/corp_device"
LEVEL_CONDITION = {"title": "Managed device", "expression": f'"{LEVEL}" in request.auth.access_levels'}
ACCESSOR = "roles/iap.httpsResourceAccessor"
TUNNEL_USER = "roles/iap.tunnelResourceAccessor"
COMPUTE = "https://www.googleapis.com/compute/v1/projects/proj-a"

PROJECT = {"name": f"projects/{NUMBER}", "projectId": "proj-a", "parent": "folders/55", "state": "ACTIVE"}
WEB_BACKEND = {
    "name": "web",
    "selfLink": f"{COMPUTE}/global/backendServices/web",
    "loadBalancingScheme": "EXTERNAL_MANAGED",
    "protocol": "HTTPS",
    "backends": [{"group": f"{COMPUTE}/regions/us-east4/networkEndpointGroups/web-neg"}],
    "usedBy": [{"reference": f"{COMPUTE}/global/urlMaps/web-map"}],
    "iap": {"enabled": True, "oauth2ClientId": "1234.apps.googleusercontent.com", "oauth2ClientSecretSha256": "deadbeef"},
}
TCP_BACKEND = {"name": "db-proxy", "loadBalancingScheme": "EXTERNAL", "protocol": "TCP"}
REGIONAL_BACKEND = {
    "name": "api",
    "region": f"{COMPUTE}/regions/us-east4",
    "loadBalancingScheme": "EXTERNAL_MANAGED",
    "protocol": "HTTP2",
    "iap": {"enabled": False},
}
INSTANCE = {"name": "bastion", "zone": f"{COMPUTE}/zones/us-east4-a", "status": "RUNNING"}
RUN_IAP = {
    "name": "projects/proj-a/locations/us-east4/services/portal",
    "uri": "https://portal-abc-uk.a.run.app",
    "ingress": "INGRESS_TRAFFIC_ALL",
    "iapEnabled": True,
}
RUN_BEHIND_LB = {
    "name": "projects/proj-a/locations/us-east4/services/api",
    "ingress": "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER",
    "defaultUriDisabled": True,
}
RUN_OPEN = {"name": "projects/proj-a/locations/us-central1/services/hook", "ingress": "INGRESS_TRAFFIC_ALL"}
APPLICATION = {
    "id": "proj-a",
    "name": "apps/proj-a",
    "servingStatus": "SERVING",
    "defaultHostname": "proj-a.uc.r.appspot.com",
    "iap": {"enabled": True, "oauth2ClientId": "1234.apps.googleusercontent.com", "oauth2ClientSecretSha256": "deadbeef"},
}
APP_SERVICE = {
    "id": "default",
    "name": "apps/proj-a/services/default",
    "networkSettings": {"ingressTrafficAllowed": "INGRESS_TRAFFIC_ALLOWED_ALL"},
}
PROJECT_POLICY = {
    "version": 3,
    "etag": "BwX=",
    "bindings": [
        {"role": "roles/owner", "members": ["user:root@example.com"]},
        {"role": "roles/viewer", "members": ["group:everyone@example.com"]},
        {"role": ACCESSOR, "members": ["group:staff@example.com"], "condition": LEVEL_CONDITION},
    ],
}
WEB_SERVICE_POLICY = {"bindings": [{"role": ACCESSOR, "members": ["user:b@example.com", "domain:example.com"]}]}
RUN_SERVICE_POLICY = {"bindings": [{"role": ACCESSOR, "members": ["allAuthenticatedUsers"]}]}
TUNNEL_POLICY = {"bindings": [{"role": TUNNEL_USER, "members": ["group:admins@example.com"], "condition": LEVEL_CONDITION}]}
SETTINGS = {
    "name": WEB,
    "accessSettings": {
        "reauthSettings": {"method": "SECURE_KEY", "maxAge": "28800s", "policyType": "MINIMUM"},
        "allowedDomainsSettings": {"enable": True, "domains": ["example.com"]},
        "corsSettings": {"allowHttpOptions": True},
        "identitySources": ["WORKFORCE_IDENTITY_FEDERATION"],
        "gcipSettings": {"tenantIds": ["tenant-1"], "loginPageUri": "https://login.example.com"},
        "workforceIdentitySettings": {
            "workforcePools": ["locations/global/workforcePools/staff"],
            "oauth2": {"clientId": "wf-client", "clientSecretSha256": "deadbeef"},
        },
        "oauthSettings": {
            "loginHint": "example.com",
            "clientId": "1234.apps.googleusercontent.com",
            "clientSecretSha256": "deadbeef",
            "programmaticClients": ["5678.apps.googleusercontent.com"],
        },
    },
    "applicationSettings": {"cookieDomain": "example.com"},
}
DEST_GROUP = {"name": f"{TUNNEL}/locations/us-east4/destGroups/onprem", "cidrs": ["10.1.0.0/16"], "fqdns": ["db.corp.example"]}

# Checked in this order, so a service comes before its type and a type before the root.
ROUTES = {
    "project": (r"/v3/projects/proj-a\?", [PROJECT]),
    "project_policy": (r"/v3/projects/proj-a:getIamPolicy", [PROJECT_POLICY]),
    "backend_services": (r"/aggregated/backendServices", [
        {"items": {"global": {"backendServices": [WEB_BACKEND, TCP_BACKEND]},
                   "regions/us-west1": {"warning": {"code": "NO_RESULTS_ON_PAGE"}}}, "nextPageToken": "page2"},
        {"items": {"regions/us-east4": {"backendServices": [REGIONAL_BACKEND]}}},
    ]),
    "instances": (r"/aggregated/instances", [{"items": {"zones/us-east4-a": {"instances": [INSTANCE]}}}]),
    "run_locations": (r"run\.googleapis\.com/v1/projects/proj-a/locations", [
        {"locations": [{"locationId": "us-east4"}, {"locationId": "us-central1"}]}]),
    "run_us_east4": (r"/v2/projects/proj-a/locations/us-east4/services", [{"services": [RUN_IAP, RUN_BEHIND_LB]}]),
    "run_us_central1": (r"/v2/projects/proj-a/locations/us-central1/services", [{"services": [RUN_OPEN]}]),
    "app_services": (r"/v1/apps/proj-a/services", [{"services": [APP_SERVICE]}]),
    "app": (r"/v1/apps/proj-a\?", [not_found("apps/proj-a")]),
    "web_service_policy": (r"/iap_web/compute/services/web:getIamPolicy", [WEB_SERVICE_POLICY]),
    "run_service_policy": (r"/iap_web/cloud_run-us-east4/services/portal:getIamPolicy", [RUN_SERVICE_POLICY]),
    "tunnel_policy": (r"/iap_tunnel:getIamPolicy", [TUNNEL_POLICY]),
    "dest_groups": (r"/iap_tunnel/locations/-/destGroups", [
        {"tunnelDestGroups": [DEST_GROUP], "nextPageToken": "page2"}, {}]),
    "web_settings": (r"/iap_web:iapSettings", [SETTINGS]),
    "project_settings": (rf"/v1/projects/{NUMBER}:iapSettings", [{"name": f"projects/{NUMBER}"}]),
    "service_settings": (r"/services/[a-z]+:iapSettings", [not_found("iap settings")]),
    "other_settings": (r":iapSettings", [{}]),
    "other_policies": (r":getIamPolicy", [{"etag": "ACAB"}]),
}


def routed(fake, **overrides):
    """Install ROUTES on the fake, with any route replaced by name."""
    for name, (pattern, responses) in ROUTES.items():
        replaced = overrides.pop(name, responses)
        fake.on(pattern, *(replaced if isinstance(replaced, list) else [replaced]))
    assert not overrides, f"unknown routes: {sorted(overrides)}"
    return fake


def by_name(records):
    return {r["name"]: r for r in records}


# --- pure transforms (no SDK) ---

def test_a_condition_expression_is_searched_for_access_level_names():
    expression = f'"{LEVEL}" in request.auth.access_levels || "accessPolicies/987/accessLevels/vpn" in request.auth.access_levels'
    assert fetcher.access_levels_named(expression) == ["accessPolicies/987/accessLevels/corp_device", "accessPolicies/987/accessLevels/vpn"]
    assert fetcher.access_levels_named('request.path.startsWith("/admin")') == []
    assert fetcher.access_levels_named(None) == []


def test_a_binding_record_says_what_the_role_grants_at_that_level():
    rows = fetcher.binding_records(PROJECT_POLICY, f"projects/{NUMBER}", "project_iam", fetcher.PROJECT_ROLES)
    assert [r["role"] for r in rows] == ["roles/owner", ACCESSOR]
    owner, accessor = rows
    assert (owner["grants_web_access"], owner["grants_tunnel_access"]) == (False, True)
    assert (accessor["grants_web_access"], accessor["grants_tunnel_access"]) == (True, False)
    assert accessor["has_condition"] is True and accessor["condition_title"] == "Managed device"
    assert accessor["access_levels"] == [LEVEL] and accessor["names_access_level"] is True
    assert owner["has_condition"] is False and owner["condition_expression"] is None and owner["access_levels"] == []


def test_a_role_grants_nothing_on_the_other_surface():
    tunnel_on_web = fetcher.binding_records({"bindings": [{"role": TUNNEL_USER, "members": ["user:a@example.com"]}]}, WEB, "web")[0]
    assert (tunnel_on_web["grants_web_access"], tunnel_on_web["grants_tunnel_access"]) == (False, False)
    owner_on_tunnel = fetcher.binding_records({"bindings": [{"role": "roles/owner", "members": []}]}, TUNNEL, "tunnel")[0]
    assert owner_on_tunnel["grants_tunnel_access"] is False


def test_public_and_domain_members_are_named():
    policy = {"bindings": [{"role": ACCESSOR, "members": ["user:z@example.com", "allUsers", "domain:example.com", "allAuthenticatedUsers"]}]}
    row = fetcher.binding_records(policy, WEB, "web")[0]
    assert row["members"] == ["allAuthenticatedUsers", "allUsers", "domain:example.com", "user:z@example.com"]
    assert row["public_members"] == ["allAuthenticatedUsers", "allUsers"] and row["domain_members"] == ["domain:example.com"]
    assert row["member_count"] == 4
    assert fetcher.binding_records({}, WEB, "web") == [] and fetcher.binding_records({"etag": "x"}, WEB, "web") == []


def test_a_backend_service_record_names_its_iap_resource_and_whether_iap_can_protect_it():
    web = fetcher.backend_service_record(WEB_BACKEND, NUMBER)
    assert (web["scope"], web["region"], web["iap_enabled"], web["iap_supported"], web["external"]) == ("global", None, True, True, True)
    assert web["iap_resource"] == f"{WEB}/compute/services/web"
    assert web["used_by"] == ["urlMaps/web-map"] and web["backend_count"] == 1 and web["custom_oauth_client"] is True
    regional = fetcher.backend_service_record(REGIONAL_BACKEND, NUMBER)
    assert (regional["scope"], regional["iap_enabled"], regional["iap_supported"]) == ("us-east4", False, True)
    assert regional["iap_resource"] == f"{WEB}/compute-us-east4/services/api"
    tcp = fetcher.backend_service_record(TCP_BACKEND, NUMBER)
    assert (tcp["iap_enabled"], tcp["iap_supported"], tcp["external"]) == (False, False, True)
    internal = fetcher.backend_service_record({"name": "i", "loadBalancingScheme": "INTERNAL_MANAGED", "protocol": "HTTP"})
    assert (internal["iap_supported"], internal["external"], internal["iap_resource"]) == (True, False, None)
    passthrough = fetcher.backend_service_record({"name": "p", "loadBalancingScheme": "INTERNAL", "protocol": "TCP"})
    assert passthrough["iap_supported"] is False


def test_a_cloud_run_record_tells_direct_iap_from_open_ingress():
    portal = fetcher.cloud_run_service_record(RUN_IAP, NUMBER)
    assert (portal["name"], portal["region"], portal["iap_enabled"], portal["open_ingress_without_iap"]) == ("portal", "us-east4", True, False)
    assert portal["iap_resource"] == f"{WEB}/cloud_run-us-east4/services/portal"
    behind = fetcher.cloud_run_service_record(RUN_BEHIND_LB, NUMBER)
    assert (behind["iap_enabled"], behind["open_ingress_without_iap"], behind["default_uri_disabled"]) == (False, False, True)
    hook = fetcher.cloud_run_service_record(RUN_OPEN, NUMBER)
    assert (hook["iap_enabled"], hook["open_ingress_without_iap"], hook["default_uri_disabled"]) == (False, True, False)
    odd = fetcher.cloud_run_service_record({"name": "hook"}, NUMBER)
    assert (odd["name"], odd["region"], odd["iap_resource"]) == ("hook", None, None)


def test_an_app_engine_service_carries_the_applications_iap_setting():
    application = fetcher.app_engine_application_record(APPLICATION)
    assert application == {"id": "proj-a", "serving_status": "SERVING", "default_hostname": "proj-a.uc.r.appspot.com",
                           "iap_enabled": True, "custom_oauth_client": True}
    service = fetcher.app_engine_service_record(APP_SERVICE, application, NUMBER)
    assert (service["name"], service["iap_enabled"], service["ingress"]) == ("default", True, "INGRESS_TRAFFIC_ALLOWED_ALL")
    assert service["iap_resource"] == f"{WEB}/appengine-proj-a/services/default"
    assert fetcher.app_engine_application_record({"id": "p"})["iap_enabled"] is False


def test_settings_are_normalized_and_absent_settings_read_as_off():
    record = fetcher.settings_record(SETTINGS, WEB, "web")
    assert (record["reauth_method"], record["reauth_max_age"], record["reauth_policy_type"]) == ("SECURE_KEY", "28800s", "MINIMUM")
    assert record["reauthentication_required"] is True and record["has_settings"] is True
    assert record["allowed_domains_enabled"] is True and record["allowed_domains"] == ["example.com"]
    assert record["allows_unauthenticated_options"] is True and record["uses_external_identities"] is True
    assert record["identity_platform_tenant_ids"] == ["tenant-1"]
    assert record["workforce_pools"] == ["locations/global/workforcePools/staff"]
    assert record["programmatic_clients"] == ["5678.apps.googleusercontent.com"] and record["oauth_login_hint"] == "example.com"
    empty = fetcher.settings_record({"name": WEB}, WEB, "web")
    assert empty["has_settings"] is False and empty["reauth_method"] is None and empty["reauthentication_required"] is False
    assert empty["allowed_domains_enabled"] is False and empty["allows_unauthenticated_options"] is False
    assert empty["uses_external_identities"] is False and empty["programmatic_clients"] == []
    unspecified = fetcher.settings_record({"accessSettings": {"reauthSettings": {"method": "METHOD_UNSPECIFIED"}}}, WEB, "web")
    assert unspecified["reauthentication_required"] is False


def test_no_client_secret_or_hash_reaches_a_record():
    backend = {**WEB_BACKEND, "iap": {**WEB_BACKEND["iap"], "oauth2ClientSecret": "s3cret-value"}}
    settings = json.loads(json.dumps(SETTINGS))
    settings["accessSettings"]["oauthSettings"]["clientSecret"] = "s3cret-value"
    settings["accessSettings"]["workforceIdentitySettings"]["oauth2"]["clientSecret"] = "s3cret-value"
    application = fetcher.app_engine_application_record({**APPLICATION, "iap": {**APPLICATION["iap"], "oauth2ClientSecret": "s3cret-value"}})
    written = json.dumps([fetcher.backend_service_record(backend, NUMBER), fetcher.settings_record(settings, WEB, "web"), application])
    assert "s3cret-value" not in written and "deadbeef" not in written and "ecret" not in written


def test_a_dest_group_record_reads_its_region_from_a_full_name_only():
    group = fetcher.dest_group_record(DEST_GROUP)
    assert group == {"name": "onprem", "region": "us-east4", "resource_name": DEST_GROUP["name"],
                     "cidrs": ["10.1.0.0/16"], "fqdns": ["db.corp.example"]}
    bare = fetcher.dest_group_record({"name": "onprem"})
    assert (bare["name"], bare["region"], bare["resource_name"], bare["cidrs"]) == ("onprem", None, None, [])


def test_who_may_pass_comes_from_every_level_of_the_policy_chain():
    resource = f"{WEB}/compute/services/web"
    assert fetcher.policy_chain(resource) == [f"projects/{NUMBER}", WEB, f"{WEB}/compute", resource]
    bindings = (
        fetcher.binding_records(PROJECT_POLICY, f"projects/{NUMBER}", "project_iam", fetcher.PROJECT_ROLES)
        + fetcher.binding_records(WEB_SERVICE_POLICY, resource, "web_service")
        + fetcher.binding_records(RUN_SERVICE_POLICY, f"{WEB}/cloud_run-us-east4/services/portal", "web_service")
    )
    web = fetcher.with_access(fetcher.backend_service_record(WEB_BACKEND, NUMBER), bindings, set(fetcher.policy_chain(resource)))
    assert web["accessor_members"] == ["domain:example.com", "group:staff@example.com", "user:b@example.com"]
    assert (web["accessor_bindings"], web["accessor_bindings_naming_access_level"]) == (2, 1)
    assert (web["public_access"], web["domain_wide_access"], web["policies_read"]) == (False, True, True)
    assert web["every_accessor_binding_names_access_level"] is False
    partly_read = fetcher.with_access(fetcher.backend_service_record(WEB_BACKEND, NUMBER), bindings, {WEB, resource})
    assert partly_read["policies_read"] is False
    off = fetcher.with_access(fetcher.backend_service_record(REGIONAL_BACKEND, NUMBER), bindings, set())
    assert (off["accessor_members"], off["policies_read"], off["every_accessor_binding_names_access_level"]) == ([], False, None)
    only_levelled = fetcher.with_access(fetcher.backend_service_record(WEB_BACKEND, NUMBER), bindings[:2], set())
    assert only_levelled["every_accessor_binding_names_access_level"] is True


def test_only_applications_with_iap_on_have_resources_to_read():
    applications = [fetcher.backend_service_record(b, NUMBER) for b in (WEB_BACKEND, TCP_BACKEND, REGIONAL_BACKEND)]
    applications.append(fetcher.cloud_run_service_record(RUN_IAP, NUMBER))
    assert fetcher.web_resources(applications) == {
        f"{WEB}/cloud_run-us-east4": "web_type",
        f"{WEB}/cloud_run-us-east4/services/portal": "web_service",
        f"{WEB}/compute": "web_type",
        f"{WEB}/compute/services/web": "web_service",
    }
    assert fetcher.web_resources([fetcher.backend_service_record(WEB_BACKEND)]) == {}


def test_summary_counts_and_is_documented(assert_summary_documented):
    resource = f"{WEB}/compute/services/web"
    portal = f"{WEB}/cloud_run-us-east4/services/portal"
    bindings = (
        fetcher.binding_records(PROJECT_POLICY, f"projects/{NUMBER}", "project_iam", fetcher.PROJECT_ROLES)
        + fetcher.binding_records(WEB_SERVICE_POLICY, resource, "web_service")
        + fetcher.binding_records(RUN_SERVICE_POLICY, portal, "web_service")
        + fetcher.binding_records(TUNNEL_POLICY, TUNNEL, "tunnel")
    )
    read = set(fetcher.policy_chain(resource)) | set(fetcher.policy_chain(portal))
    backends = [fetcher.with_access(fetcher.backend_service_record(b, NUMBER), bindings, read)
                for b in (WEB_BACKEND, TCP_BACKEND, REGIONAL_BACKEND)]
    run = [fetcher.with_access(fetcher.cloud_run_service_record(s, NUMBER), bindings, read) for s in (RUN_IAP, RUN_BEHIND_LB, RUN_OPEN)]
    policies = [{"resource": r, "level": "web", "policy_read": True, "binding_count": 0} for r in sorted(read)]
    policies.append({"resource": f"{TUNNEL}/zones/us-east4-a/instances/bastion", "level": "tunnel_instance", "policy_read": True, "binding_count": 0})
    policies.append({"resource": f"{WEB}/compute", "level": "web_type", "policy_read": False, "binding_count": 0})
    summary = fetcher.summarize(
        backend_services=backends, cloud_run_services=run, app_engine_application=None, app_engine_services=[],
        policies=policies, bindings=bindings, settings=[fetcher.settings_record(SETTINGS, WEB, "web"), fetcher.settings_record({}, resource, "web_service")],
        dest_groups=[fetcher.dest_group_record(DEST_GROUP)], total_instances=1,
    )
    assert summary == {
        "compute_api_readable": True,
        "cloud_run_api_readable": True,
        "app_engine_api_readable": True,
        "iap_api_readable": True,
        "project_iam_policy_readable": True,
        "iap_policies_read": 7,
        "iap_policies_not_read": 1,
        "iap_settings_not_read": 0,
        "custom_role_bindings": 0,
        "total_backend_services": 3,
        "iap_supported_backend_services": 2,
        "backend_services_with_iap": 1,
        "iap_supported_backend_services_without_iap": 1,
        "external_backend_services_without_iap": 1,
        "backend_services_without_iap": ["us-east4/api"],
        "total_cloud_run_services": 3,
        "cloud_run_services_with_iap": 1,
        "cloud_run_services_open_ingress_without_iap": 1,
        "app_engine_application_exists": False,
        "app_engine_iap_enabled": None,
        "total_app_engine_services": 0,
        "applications_with_iap": 2,
        "applications_with_iap_and_public_access": 1,
        "applications_with_iap_and_no_accessor": 0,
        "applications_where_every_accessor_binding_names_access_level": 0,
        "applications_where_every_accessor_binding_requires_access_level": 0,
        "web_accessor_bindings": 3,
        "web_accessor_bindings_naming_access_level": 1,
        "web_accessor_bindings_requiring_access_level": 1,
        "web_accessor_bindings_without_condition": 2,
        "public_web_accessor_bindings": 1,
        "domain_wide_web_accessor_bindings": 1,
        "web_accessor_members": 4,
        "tunnel_accessor_bindings": 1,
        "tunnel_accessor_bindings_naming_access_level": 1,
        "tunnel_accessor_bindings_requiring_access_level": 1,
        "public_tunnel_accessor_bindings": 0,
        "tunnel_accessor_members": 1,
        "project_owner_members": 1,
        "total_tunnel_dest_groups": 1,
        "total_compute_instances": 1,
        "tunnel_instance_policies_read": 1,
        "tunnel_instance_policy_cap_reached": False,
        "iap_settings_read": 2,
        "resources_requiring_reauthentication": 1,
        "resources_with_allowed_domains": 1,
        "resources_allowing_unauthenticated_options": 1,
        "resources_using_external_identities": 1,
    }
    capped = fetcher.summarize(
        backend_services=[], cloud_run_services=[], app_engine_application=fetcher.app_engine_application_record(APPLICATION),
        app_engine_services=[], policies=[], bindings=[], settings=[], dest_groups=[],
        total_instances=fetcher.MAX_TUNNEL_INSTANCE_POLICIES + 1,
    )
    assert capped["tunnel_instance_policy_cap_reached"] is True
    assert (capped["app_engine_application_exists"], capped["app_engine_iap_enabled"]) == (True, True)
    assert_summary_documented("gcp/iap_configuration", summary)


# --- main() through the discovery client (needs the gcp extra) ---

def test_fixtures_use_fields_the_apis_define(gcp_fake):
    for backend in (WEB_BACKEND, TCP_BACKEND, REGIONAL_BACKEND):
        assert unknown_fields("compute", "v1", "BackendService", backend) == []
    assert unknown_fields("compute", "v1", "Instance", INSTANCE) == []
    for service in (RUN_IAP, RUN_BEHIND_LB, RUN_OPEN):
        assert unknown_fields("run", "v2", "GoogleCloudRunV2Service", service) == []
    assert unknown_fields("appengine", "v1", "Application", APPLICATION) == []
    assert unknown_fields("appengine", "v1", "Service", APP_SERVICE) == []
    assert unknown_fields("cloudresourcemanager", "v3", "Project", PROJECT) == []
    assert unknown_fields("cloudresourcemanager", "v3", "Policy", PROJECT_POLICY) == []
    for policy in (WEB_SERVICE_POLICY, RUN_SERVICE_POLICY, TUNNEL_POLICY):
        assert unknown_fields("iap", "v1", "Policy", policy) == []
    assert unknown_fields("iap", "v1", "IapSettings", SETTINGS) == []
    assert unknown_fields("iap", "v1", "TunnelDestGroup", DEST_GROUP) == []
    assert unknown_fields("iap", "v1", "ListTunnelDestGroupsResponse", {"tunnelDestGroups": [DEST_GROUP], "nextPageToken": "t"}) == []
    assert unknown_fields("compute", "v1", "BackendServiceAggregatedList", ROUTES["backend_services"][1][0]) == []
    assert unknown_fields("compute", "v1", "InstanceAggregatedList", ROUTES["instances"][1][0]) == []
    assert unknown_fields("run", "v1", "ListLocationsResponse", ROUTES["run_locations"][1][0]) == []


def test_main_reads_every_application_policy_and_setting(gcp_fake, monkeypatch, tmp_path):
    routed(gcp_fake)
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path, environment="prod")
    assert (code, status) == (0, None)
    results, summary, metadata = evidence["results"], evidence["summary"], evidence["metadata"]

    assert [(b["scope"], b["name"], b["iap_enabled"]) for b in results["backend_services"]] == [
        ("global", "db-proxy", False), ("global", "web", True), ("us-east4", "api", False)]
    web = by_name(results["backend_services"])["web"]
    assert web["accessor_members"] == ["domain:example.com", "group:staff@example.com", "user:b@example.com"]
    assert (web["policies_read"], web["public_access"], web["domain_wide_access"]) == (True, False, True)
    assert [(s["region"], s["name"]) for s in results["cloud_run_services"]] == [
        ("us-central1", "hook"), ("us-east4", "api"), ("us-east4", "portal")]
    portal = by_name(results["cloud_run_services"])["portal"]
    assert portal["accessor_members"] == ["allAuthenticatedUsers", "group:staff@example.com"] and portal["public_access"] is True
    assert results["app_engine_application"] is None and results["app_engine_services"] == []

    assert [(p["resource"], p["level"], p["binding_count"]) for p in results["iap_policies"]] == [
        (TUNNEL, "tunnel", 1),
        (f"{TUNNEL}/locations/us-east4", "tunnel_location", 0),
        (f"{TUNNEL}/locations/us-east4/destGroups/onprem", "tunnel_dest_group", 0),
        (f"{TUNNEL}/zones/us-east4-a", "tunnel_zone", 0),
        (f"{TUNNEL}/zones/us-east4-a/instances/bastion", "tunnel_instance", 0),
        (WEB, "web", 0),
        (f"{WEB}/cloud_run-us-east4", "web_type", 0),
        (f"{WEB}/cloud_run-us-east4/services/portal", "web_service", 1),
        (f"{WEB}/compute", "web_type", 0),
        (f"{WEB}/compute/services/web", "web_service", 1),
    ]
    assert all(p["policy_read"] for p in results["iap_policies"])
    assert [(b["resource"], b["role"]) for b in results["access_bindings"]] == [
        (f"projects/{NUMBER}", ACCESSOR), (f"projects/{NUMBER}", "roles/owner"), (TUNNEL, TUNNEL_USER),
        (f"{WEB}/cloud_run-us-east4/services/portal", ACCESSOR), (f"{WEB}/compute/services/web", ACCESSOR)]
    # The two services answered 404 for their settings: that is no settings, not a failure.
    assert [(s["resource"], s["level"], s["has_settings"]) for s in results["iap_settings"]] == [
        (f"projects/{NUMBER}", "project", False), (WEB, "web", True),
        (f"{WEB}/cloud_run-us-east4", "web_type", False), (f"{WEB}/compute", "web_type", False)]
    assert [g["name"] for g in results["tunnel_dest_groups"]] == ["onprem"]

    assert summary["total_backend_services"] == 3 and summary["backend_services_without_iap"] == ["us-east4/api"]
    assert summary["applications_with_iap"] == 2 and summary["applications_with_iap_and_public_access"] == 1
    assert (summary["iap_policies_read"], summary["iap_policies_not_read"], summary["iap_settings_read"]) == (10, 0, 4)
    assert summary["cloud_run_services_open_ingress_without_iap"] == 1
    assert (summary["tunnel_accessor_bindings"], summary["tunnel_accessor_bindings_naming_access_level"]) == (1, 1)
    assert (summary["total_compute_instances"], summary["tunnel_instance_policies_read"]) == (1, 1)
    assert summary["app_engine_api_readable"] is True and summary["app_engine_application_exists"] is False
    assert all(summary[k] for k in ("compute_api_readable", "cloud_run_api_readable", "iap_api_readable", "project_iam_policy_readable"))

    assert (metadata["project"], metadata["environment"]) == ("proj-a", "prod")
    assert metadata["partial_failure"] is False and metadata["api_failures"] == []
    skipped = [s["operation"] for s in metadata["skipped_calls"]]
    assert skipped == ["appengine.apps.get", f"iap.getIapSettings ({WEB}/cloud_run-us-east4/services/portal)",
                       f"iap.getIapSettings ({WEB}/compute/services/web)"]
    # Both pages of the backend services and of the destination groups were asked for.
    assert sum("aggregated/backendServices" in c for c in gcp_fake.calls) == 2
    assert any("destGroups" in c and "pageToken=page2" in c for c in gcp_fake.calls)
    assert any(c.startswith("POST") and c.split("?")[0].endswith(f"{WEB}/compute/services/web:getIamPolicy") for c in gcp_fake.calls)
    assert (tmp_path / "evidence" / "gcp_iap_configuration_proj-a.json").exists()
    assert "deadbeef" not in json.dumps(evidence)
    gcp_fake.assert_clean()


def test_an_app_engine_application_with_iap_on_has_its_policies_read(gcp_fake, monkeypatch, tmp_path):
    routed(gcp_fake, app=APPLICATION, backend_services={}, instances={}, run_locations={"locations": []})
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 0
    assert evidence["results"]["app_engine_application"]["iap_enabled"] is True
    default = evidence["results"]["app_engine_services"][0]
    assert (default["name"], default["iap_enabled"], default["policies_read"]) == ("default", True, True)
    assert default["accessor_members"] == ["group:staff@example.com"]
    assert default["every_accessor_binding_names_access_level"] is True
    assert f"{WEB}/appengine-proj-a/services/default" in [p["resource"] for p in evidence["results"]["iap_policies"]]
    summary = evidence["summary"]
    assert (summary["app_engine_application_exists"], summary["app_engine_iap_enabled"], summary["total_app_engine_services"]) == (True, True, 1)
    assert summary["applications_where_every_accessor_binding_names_access_level"] == 1
    gcp_fake.assert_clean()


def test_apis_that_were_never_enabled_are_evidence_not_a_failure(gcp_fake, monkeypatch, tmp_path):
    routed(
        gcp_fake,
        backend_services=service_disabled("compute.googleapis.com", NUMBER),
        run_locations=service_disabled("run.googleapis.com", NUMBER),
        app=service_disabled("appengine.googleapis.com", NUMBER),
        other_policies=service_disabled("iap.googleapis.com", NUMBER),
    )
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    summary = evidence["summary"]
    assert [summary[k] for k in ("compute_api_readable", "cloud_run_api_readable", "app_engine_api_readable", "iap_api_readable")] == [False] * 4
    assert summary["project_iam_policy_readable"] is True and summary["project_owner_members"] == 1
    assert (summary["total_backend_services"], summary["iap_policies_read"], summary["iap_policies_not_read"]) == (0, 0, 1)
    assert evidence["metadata"]["partial_failure"] is False
    assert [s["operation"] for s in evidence["metadata"]["skipped_calls"]] == [
        "compute.backendServices.aggregatedList", "run.projects.locations.list", "appengine.apps.get",
        f"iap.getIamPolicy ({WEB})"]
    # With IAP not answering, no settings, tunnel policy or destination group is asked for.
    assert not any("iapSettings" in c or "iap_tunnel" in c for c in gcp_fake.calls)


def test_a_denied_list_fails_the_run_and_says_why(gcp_fake, monkeypatch, tmp_path):
    routed(gcp_fake, backend_services=permission_denied("compute.backendServices.list"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert status["code"] == "not_authorized" and "compute.backendServices.aggregatedList" in status["error"]
    assert evidence["metadata"]["partial_failure"] is True
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == ["compute.backendServices.aggregatedList"]
    assert evidence["summary"]["compute_api_readable"] is False and evidence["results"]["backend_services"] == []


def test_without_the_project_number_no_iap_resource_is_read(gcp_fake, monkeypatch, tmp_path):
    routed(gcp_fake, project=permission_denied("resourcemanager.projects.get"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "not_authorized"
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == ["cloudresourcemanager.projects.get"]
    assert evidence["summary"]["iap_api_readable"] is False and evidence["results"]["iap_policies"] == []
    web = by_name(evidence["results"]["backend_services"])["web"]
    assert (web["iap_enabled"], web["iap_resource"], web["policies_read"]) == (True, None, False)
    assert not any("iap.googleapis.com" in c for c in gcp_fake.calls)


def test_a_policy_that_cannot_be_read_marks_its_application_incomplete(gcp_fake, monkeypatch, tmp_path):
    routed(gcp_fake, web_service_policy=permission_denied("iap.webServices.getIamPolicy"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "not_authorized"
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == [f"iap.getIamPolicy ({WEB}/compute/services/web)"]
    web = by_name(evidence["results"]["backend_services"])["web"]
    assert web["policies_read"] is False and web["accessor_members"] == ["group:staff@example.com"]
    assert by_name(evidence["results"]["cloud_run_services"])["portal"]["policies_read"] is True
    assert evidence["summary"]["iap_policies_not_read"] == 1 and evidence["summary"]["iap_api_readable"] is True


def test_a_location_that_fails_part_way_keeps_no_partial_cloud_run_list(gcp_fake, monkeypatch, tmp_path):
    routed(gcp_fake, run_us_east4=permission_denied("run.services.list"))
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert evidence["results"]["cloud_run_services"] == [] and evidence["summary"]["cloud_run_api_readable"] is False
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == ["run.projects.locations.services.list"]


def test_a_backend_service_page_that_fails_keeps_no_partial_list(gcp_fake, monkeypatch, tmp_path):
    first_page = ROUTES["backend_services"][1][0]
    routed(gcp_fake, backend_services=[first_page, permission_denied("compute.backendServices.list")])
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert evidence["results"]["backend_services"] == [] and evidence["summary"]["compute_api_readable"] is False
    # The instance list is not attempted once Compute Engine has failed.
    assert not any("aggregated/instances" in c for c in gcp_fake.calls)


def test_denied_settings_fail_the_run_once_and_leave_the_policies(gcp_fake, monkeypatch, tmp_path):
    denied = permission_denied("iap.projects.getSettings")
    routed(gcp_fake, project_settings=denied, web_settings=denied, service_settings=denied, other_settings=denied)
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "not_authorized"
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == [f"iap.getIapSettings (projects/{NUMBER})"]
    assert evidence["results"]["iap_settings"] == [] and evidence["summary"]["iap_settings_read"] == 0
    assert evidence["summary"]["iap_settings_not_read"] == 6
    assert evidence["summary"]["iap_policies_read"] == 10


def test_an_instance_deleted_since_the_list_is_skipped(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/instances/bastion:getIamPolicy", not_found("bastion"))
    routed(gcp_fake)
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 0
    instance = [p for p in evidence["results"]["iap_policies"] if p["level"] == "tunnel_instance"]
    assert [(p["policy_read"], p["binding_count"]) for p in instance] == [(False, 0)]
    assert (evidence["summary"]["tunnel_instance_policies_read"], evidence["summary"]["iap_policies_not_read"]) == (0, 1)


def test_a_dest_group_listed_without_its_region_counts_as_a_policy_not_read(gcp_fake, monkeypatch, tmp_path):
    routed(gcp_fake, dest_groups={"tunnelDestGroups": [{"name": "onprem", "cidrs": ["10.1.0.0/16"]}]})
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 0
    assert [(g["name"], g["region"]) for g in evidence["results"]["tunnel_dest_groups"]] == [("onprem", None)]
    group = [p for p in evidence["results"]["iap_policies"] if p["level"] == "tunnel_dest_group"]
    assert [(p["resource"], p["policy_read"]) for p in group] == [(f"{TUNNEL}/locations/-/destGroups/onprem", False)]
    assert evidence["summary"]["iap_policies_not_read"] == 1
    assert not any("destGroups/onprem:getIamPolicy" in c for c in gcp_fake.calls)


def test_a_denied_read_whose_text_holds_404_is_not_taken_for_missing(gcp_fake):
    import httplib2
    from googleapiclient.errors import HttpError

    def error(status, text):
        return HttpError(httplib2.Response({"status": str(status)}), json.dumps({"error": {"message": text}}).encode())

    assert fetcher.missing(error(404, "Requested entity was not found.")) is True
    assert fetcher.missing(error(403, "Permission denied on resource projects/140412345678/iap_web")) is False
    assert fetcher.missing(RuntimeError("404 not found")) is True


# --- review r5: states that made the evidence read better than the project is ---

def test_iap_on_an_application_while_the_iap_api_answers_disabled_is_a_failure(gcp_fake, monkeypatch, tmp_path):
    # The backend service and the Cloud Run service have IAP on, so "IAP is not enabled" cannot be the whole answer:
    # who may pass was not read, and 0 public applications must not be written as if it had been.
    routed(gcp_fake, other_policies=service_disabled("iap.googleapis.com", NUMBER))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status is not None
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == [f"iap.getIamPolicy ({WEB})"]
    assert evidence["summary"]["iap_api_readable"] is False and evidence["summary"]["applications_with_iap"] == 2
    assert by_name(evidence["results"]["backend_services"])["web"]["policies_read"] is False


def test_an_api_that_is_off_in_another_project_is_a_failure(gcp_fake, monkeypatch, tmp_path):
    # Google names the project whose API is off. When that is the project the credentials belong to, and not the
    # project being read, the answer says nothing about this project and must not be written as "not enabled here".
    elsewhere = "998877665544"
    routed(
        gcp_fake,
        backend_services=service_disabled("compute.googleapis.com", elsewhere),
        run_locations=service_disabled("run.googleapis.com", elsewhere),
        app=service_disabled("appengine.googleapis.com", elsewhere),
        other_policies=service_disabled("iap.googleapis.com", elsewhere),
    )
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == [
        "compute.backendServices.aggregatedList", "run.projects.locations.list", "appengine.apps.get",
        f"iap.getIamPolicy ({WEB})"]
    assert "skipped_calls" not in evidence["metadata"]


def test_a_disabled_answer_is_read_for_the_project_it_names():
    def disabled(project):
        return RuntimeError(
            f'<HttpError 403 when requesting https://run.googleapis.com/v1/projects/proj-a/locations?alt=json returned '
            f'"Cloud Run Admin API has not been used in project {project} before or it is disabled. Enable it by visiting '
            f'https://console.developers.google.com/apis/api/run.googleapis.com/overview?project={project} then retry.". '
            f"Details: \"[{{'reason': 'SERVICE_DISABLED', 'metadata': {{'consumer': 'projects/{project}'}}}}]\">")

    here = fetcher.disabled_here("proj-a", NUMBER)
    assert here(disabled(NUMBER)) is True and here(disabled("proj-a")) is True
    # The request URL holds this project's id; only the project the message names counts.
    assert here(disabled("998877665544")) is False
    assert here(RuntimeError("SERVICE_DISABLED")) is True
    assert here(RuntimeError("403 permission denied on project 123456")) is False


def test_a_policy_on_all_destination_groups_of_a_region_is_read(gcp_fake, monkeypatch, tmp_path):
    location = f"{TUNNEL}/locations/us-east4"
    gcp_fake.on(r"/iap_tunnel/locations/us-east4:getIamPolicy", {"bindings": [{"role": TUNNEL_USER, "members": ["allAuthenticatedUsers"]}]})
    routed(gcp_fake)
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 0
    assert (location, "tunnel_location", True) in [(p["resource"], p["level"], p["policy_read"]) for p in evidence["results"]["iap_policies"]]
    row = next(b for b in evidence["results"]["access_bindings"] if b["resource"] == location)
    assert (row["grants_tunnel_access"], row["public_members"]) == (True, ["allAuthenticatedUsers"])
    assert evidence["summary"]["public_tunnel_accessor_bindings"] == 1 and evidence["summary"]["tunnel_accessor_bindings"] == 2
    gcp_fake.assert_clean()


def test_settings_that_were_not_read_are_counted(gcp_fake, monkeypatch, tmp_path):
    routed(gcp_fake)
    _code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    # Six resources were asked (project, all web services, two types, two services); the two services answered 404.
    assert (evidence["summary"]["iap_settings_read"], evidence["summary"]["iap_settings_not_read"]) == (4, 2)


def test_settings_denied_part_way_count_every_resource_left_unread(gcp_fake, monkeypatch, tmp_path):
    routed(gcp_fake, web_settings=permission_denied("iap.web.getSettings"))
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert (evidence["summary"]["iap_settings_read"], evidence["summary"]["iap_settings_not_read"]) == (1, 5)
    assert evidence["summary"]["resources_allowing_unauthenticated_options"] == 0


def test_a_condition_requires_a_level_only_when_nothing_else_can_satisfy_it():
    test = f'"{LEVEL}" in request.auth.access_levels'
    required = fetcher.access_levels_required
    assert required(test) == [LEVEL]
    assert required(f"{test} && request.path.startsWith('/admin')") == [LEVEL]
    assert required(f"({test}) && destination.port == 22") == [LEVEL]
    assert required(f"'{LEVEL}' in request.auth.access_levels") == [LEVEL]
    # Named, but another branch grants access without it, or the test is turned round.
    assert required(f"{test} || request.path.startsWith('/public')") == []
    assert required(f"!({test})") == []
    assert required(f"{test} == false") == []
    assert required(f"request.time < timestamp('2030-01-01T00:00:00Z') ? {test} : true") == []
    assert required("true") == [] and required(None) == []
    row = fetcher.binding_records(
        {"bindings": [{"role": ACCESSOR, "members": ["group:a@example.com"],
                       "condition": {"expression": f"{test} || true"}}]}, WEB, "web")[0]
    assert (row["names_access_level"], row["requires_access_level"], row["has_condition"]) == (True, False, True)


def test_an_application_is_levelled_only_when_every_binding_requires_a_level(gcp_fake, monkeypatch, tmp_path):
    optional = {"title": "Either", "expression": f'"{LEVEL}" in request.auth.access_levels || true'}
    routed(gcp_fake,
           project_policy={"bindings": [{"role": ACCESSOR, "members": ["group:staff@example.com"], "condition": LEVEL_CONDITION}]},
           web_service_policy={"bindings": [{"role": ACCESSOR, "members": ["group:ops@example.com"], "condition": optional}]},
           run_service_policy={"bindings": []})
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 0
    web = by_name(evidence["results"]["backend_services"])["web"]
    assert (web["every_accessor_binding_names_access_level"], web["every_accessor_binding_requires_access_level"]) == (True, False)
    portal = by_name(evidence["results"]["cloud_run_services"])["portal"]
    assert portal["every_accessor_binding_requires_access_level"] is True
    summary = evidence["summary"]
    assert summary["applications_where_every_accessor_binding_names_access_level"] == 2
    assert summary["applications_where_every_accessor_binding_requires_access_level"] == 1
    assert (summary["web_accessor_bindings_naming_access_level"], summary["web_accessor_bindings_requiring_access_level"]) == (2, 1)
    assert summary["tunnel_accessor_bindings_requiring_access_level"] == 1


def test_project_bindings_of_custom_roles_are_counted_because_their_permissions_are_not_read():
    policy = {"bindings": [
        {"role": "projects/proj-a/roles/portalUser", "members": ["group:contractors@example.com"]},
        {"role": "organizations/777/roles/iapAnything", "members": ["allAuthenticatedUsers", "user:a@example.com"]},
        {"role": "roles/viewer", "members": ["user:v@example.com"]},
        {"role": ACCESSOR, "members": ["user:a@example.com"]},
    ]}
    rows = fetcher.binding_records(policy, f"projects/{NUMBER}", "project_iam", fetcher.PROJECT_ROLES)
    assert [(r["role"], r["custom_role"], r["grants_web_access"]) for r in rows] == [
        ("projects/proj-a/roles/portalUser", True, False),
        ("organizations/777/roles/iapAnything", True, False),
        (ACCESSOR, False, True),
    ]
    summary = fetcher.summarize(
        backend_services=[], cloud_run_services=[], app_engine_application=None, app_engine_services=[],
        policies=[], bindings=rows, settings=[], dest_groups=[])
    assert summary["custom_role_bindings"] == 2 and summary["web_accessor_bindings"] == 1


def test_only_the_first_200_instance_policies_are_read_and_the_summary_says_so(gcp_fake, monkeypatch, tmp_path):
    instances = [{"name": f"vm-{i:03d}", "zone": f"{COMPUTE}/zones/us-east4-a"} for i in range(fetcher.MAX_TUNNEL_INSTANCE_POLICIES + 3)]
    routed(gcp_fake, instances={"items": {"zones/us-east4-a": {"instances": instances}}})
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 0
    asked = [c for c in gcp_fake.calls if "/instances/vm-" in c and c.split("?")[0].endswith(":getIamPolicy")]
    assert len(asked) == 200 and asked[0].split("?")[0].endswith("vm-000:getIamPolicy") and "vm-200" not in "".join(asked)
    summary = evidence["summary"]
    assert (summary["total_compute_instances"], summary["tunnel_instance_policies_read"]) == (203, 200)
    assert summary["tunnel_instance_policy_cap_reached"] is True


def test_a_backend_service_with_no_scheme_or_protocol_in_the_answer_is_not_dropped_from_the_verdict():
    # "Not an Application Load Balancer" must be read from a value, never from a field the API left out.
    bare = fetcher.backend_service_record({"name": "bare"}, NUMBER)
    assert (bare["iap_supported"], bare["iap_enabled"], bare["external"]) == (True, False, False)
    no_protocol = fetcher.backend_service_record({"name": "x", "loadBalancingScheme": "EXTERNAL_MANAGED"}, NUMBER)
    assert no_protocol["iap_supported"] is True
    summary = fetcher.summarize(
        backend_services=[bare], cloud_run_services=[], app_engine_application=None, app_engine_services=[],
        policies=[], bindings=[], settings=[], dest_groups=[])
    assert summary["backend_services_without_iap"] == ["global/bare"]
