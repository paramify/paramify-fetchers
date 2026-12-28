"""gcp_secure_web_proxy_configuration: the source each rule matches, the proxy-to-policy join, and main() against fake
Network Services and Network Security APIs."""

from __future__ import annotations

import pytest

from tests.gcp_fake import (
    ApiError,
    gcp_fake_fixture,  # noqa: F401
    load_fetcher,
    permission_denied,
    service_disabled,
    unknown_fields,
)

fetcher = load_fetcher("secure_web_proxy_configuration")

EAST = "projects/proj-a/locations/us-east4"
CENTRAL = "projects/proj-a/locations/us-central1"
SA = "app@proj-a.iam.gserviceaccount.com"
URL_LIST = f"{EAST}/urlLists/allowed"

PROXY = {
    "name": f"{EAST}/gateways/egress-proxy",
    "type": "SECURE_WEB_GATEWAY",
    "addresses": ["10.10.0.5"],
    "ports": [443, 80],
    "network": "projects/proj-a/global/networks/prod",
    "subnetwork": "projects/proj-a/regions/us-east4/subnetworks/proxy",
    "gatewaySecurityPolicy": f"{EAST}/gatewaySecurityPolicies/egress",
    "routingMode": "EXPLICIT_ROUTING_MODE",
    "scope": "egress",
    "certificateUrls": ["projects/proj-a/locations/us-east4/certificates/proxy"],
    "updateTime": "2026-11-02T10:00:00.123456789Z",
}
BARE_PROXY = {"name": f"{CENTRAL}/gateways/bare-proxy", "type": "SECURE_WEB_GATEWAY", "ports": [8080]}
MESH_GATEWAY = {"name": "projects/proj-a/locations/global/gateways/mesh", "type": "OPEN_MESH", "ports": [80]}

POLICY = {
    "name": f"{EAST}/gatewaySecurityPolicies/egress",
    "description": "Egress from prod",
    "tlsInspectionPolicy": f"{EAST}/tlsInspectionPolicies/inspect",
    "updateTime": "2026-11-01T09:00:00Z",
}
SPARE_POLICY = {"name": f"{EAST}/gatewaySecurityPolicies/spare"}


def rule(policy: str, name: str, session: str, **fields) -> dict:
    return {"name": f"{EAST}/gatewaySecurityPolicies/{policy}/rules/{name}", "sessionMatcher": session,
            "basicProfile": "ALLOW", "enabled": True, **fields}


RULE_SA = rule("egress", "allow-app", f"source.matchServiceAccount('{SA}') && inUrlList(host(), '{URL_LIST}')",
               priority=100, applicationMatcher="request.method == 'GET'", tlsInspectionEnabled=True,
               description="App to approved hosts")
RULE_IP = rule("egress", "allow-subnet", "inIpRange(source.ip, '10.0.0.0/8')", priority=150)
RULE_ANY = rule("egress", "allow-any", "true", priority=200)
RULE_ODD = rule("egress", "allow-odd", "source.ip.startsWith('10.')", priority=300)
RULE_DENY = rule("egress", "deny-all", "true", priority=65000, basicProfile="DENY")
RULE_OFF = {"name": f"{EAST}/gatewaySecurityPolicies/egress/rules/old", "sessionMatcher": "host() == 'old.example.com'",
            "basicProfile": "ALLOW"}
SPARE_RULE = rule("spare", "allow-any", "true", priority=1)
EGRESS_RULES = [RULE_SA, RULE_IP, RULE_ANY, RULE_ODD, RULE_DENY, RULE_OFF]

URLS = {"name": URL_LIST, "description": "Approved hosts", "values": ["pypi.org", "*.googleapis.com", "github.com/acme"],
        "updateTime": "2026-10-01T00:00:00Z"}

AUTHZ = {
    "name": f"{CENTRAL}/authzPolicies/swp-allow",
    "action": "ALLOW",
    "policyProfile": "REQUEST_AUTHZ",
    "target": {"resources": ["https://networkservices.googleapis.com/v1/projects/123456/locations/us-central1/gateways/bare-proxy"]},
    "httpRules": [
        {"from": {"sources": [{
            "resources": [{"iamServiceAccount": {"exact": SA}}, {"tagValueIdSet": {"ids": ["tagValues/77"]}}],
            "ipBlocks": [{"prefix": "10.0.0.0", "length": 8}],
            "principals": [{"principalSelector": "CLIENT_CERT_URI_SAN", "principal": {"prefix": "spiffe://acme/"}}],
        }]}},
        {"to": {"operations": [{"hosts": [{"suffix": ".example.com"}]}]}},
    ],
}
LB_AUTHZ = {"name": f"{CENTRAL}/authzPolicies/lb", "action": "DENY",
            "target": {"loadBalancingScheme": "INTERNAL_MANAGED",
                       "resources": ["projects/proj-a/regions/us-central1/forwardingRules/web"]}}


def records(gateways=(PROXY, BARE_PROXY), policies=(POLICY, SPARE_POLICY), rules=(*EGRESS_RULES, SPARE_RULE),
            authz=(AUTHZ, LB_AUTHZ), **join):
    gateway_records = [fetcher.gateway_record(g) for g in gateways]
    policy_records = [fetcher.policy_record(p) for p in policies]
    rule_records = [fetcher.rule_record(r) for r in rules]
    authz_records = fetcher.targeting([fetcher.authz_policy_record(a) for a in authz], gateway_records)
    fetcher.join_records(gateway_records, policy_records, rule_records, authz_records, **join)
    return gateway_records, policy_records, rule_records, authz_records


# --- pure transforms (no SDK): the session matcher ---

@pytest.mark.parametrize("expression, restriction", [
    (f"source.matchServiceAccount('{SA}')", "workload_identity"),
    (f'source.matchServiceAccount("{SA}")', "workload_identity"),
    ("source.matchTag('tagValues/123456') && host() == 'example.com'", "workload_identity"),
    (f"(source.matchServiceAccount('{SA}') || source.matchTag('tagValues/1')) && destination.port == 443", "workload_identity"),
    ("!(host() == 'bad.example.com') && source.matchTag('tagValues/9')", "workload_identity"),
    ("inIpRange(source.ip, '10.0.0.0/8')", "ip_range"),
    ("source.ip == '10.1.2.3'", "ip_range"),
    (f"source.matchServiceAccount('{SA}') || inIpRange(source.ip, '10.0.0.0/8')", "ip_range"),
    ("true", "none"),
    ("host() == 'example.com'", "none"),
    (f"inUrlList(host(), '{URL_LIST}')", "none"),
    ("inIpRange(source.ip, '0.0.0.0/0')", "none"),
    # One way to match needs no identity, so the rule as a whole does not need one.
    (f"source.matchServiceAccount('{SA}') || host() == 'example.com'", "none"),
    (f"source.matchServiceAccount('{SA}') && host() == 'a.com' || host() == 'b.com'", "none"),
])
def test_the_documented_forms_are_read(expression, restriction):
    assert fetcher.source_match(expression)["source_restriction"] == restriction


@pytest.mark.parametrize("expression", [
    f"!source.matchServiceAccount('{SA}')",            # everyone but this identity
    "source.ip.startsWith('10.')",
    "source.port == 8080",
    f'source.matchServiceAccount(R"{SA}")',            # raw string
    f"source.matchServiceAccount('a\\'{SA}')",          # escape in the name
    "source.matchTag('tagValues/1') ? true : false",
    "(source.matchTag('tagValues/1')) == true",
    "source.matchTag('tagValues/1') &&",
    "(source.matchTag('tagValues/1')",
    "source.matchTag(tag)",
    "",
    None,
])
def test_anything_else_is_reported_unparsed_not_guessed(expression):
    read = fetcher.source_match(expression)
    assert read["source_restriction"] == "unparsed"
    assert read["source_service_accounts"] == [] and read["source_secure_tags"] == [] and read["source_ip_ranges"] == []
    assert read["matches_every_session"] is None


def test_the_identities_a_matcher_names_are_listed_once_and_sorted():
    read = fetcher.source_match(
        "(source.matchTag('tagValues/2') || source.matchTag('tagValues/1') || source.matchTag('tagValues/2'))"
        f" && (source.matchServiceAccount('{SA}') || inIpRange(source.ip, '10.0.0.0/8'))")
    assert read["source_restriction"] == "workload_identity"
    assert read["source_secure_tags"] == ["tagValues/1", "tagValues/2"]
    assert read["source_service_accounts"] == [SA] and read["source_ip_ranges"] == ["10.0.0.0/8"]


def test_only_the_single_word_true_matches_every_session():
    assert fetcher.source_match("true")["matches_every_session"] is True
    assert fetcher.source_match(" ( true ) ")["matches_every_session"] is True
    assert fetcher.source_match("true && host() == 'a.com'")["matches_every_session"] is False
    assert fetcher.source_match("false")["matches_every_session"] is False


# --- pure transforms (no SDK): records ---

def test_a_rule_keeps_both_expressions_beside_what_was_read_from_them():
    record = fetcher.rule_record(RULE_SA)
    assert record["name"] == "allow-app" and record["location"] == "us-east4"
    assert record["policy_resource_name"] == f"{EAST}/gatewaySecurityPolicies/egress"
    assert (record["priority"], record["enabled"], record["action"]) == (100, True, "ALLOW")
    assert record["session_matcher"] == RULE_SA["sessionMatcher"]
    assert record["application_matcher"] == "request.method == 'GET'"
    assert record["source_restriction"] == "workload_identity" and record["source_service_accounts"] == [SA]
    assert record["url_lists_referenced"] == [URL_LIST]
    assert record["tls_inspection_enabled"] is True and record["catch_all"] is False


def test_a_rule_with_fields_left_out_is_disabled_at_priority_zero():
    record = fetcher.rule_record(RULE_OFF)
    assert (record["priority"], record["enabled"], record["tls_inspection_enabled"]) == (0, False, False)
    assert record["application_matcher"] is None and record["description"] is None
    assert record["source_restriction"] == "none" and record["catch_all"] is False


def test_catch_all_needs_a_true_session_matcher_and_no_application_test():
    assert fetcher.rule_record(RULE_ANY)["catch_all"] is True
    assert fetcher.rule_record({**RULE_ANY, "applicationMatcher": "true"})["catch_all"] is True
    assert fetcher.rule_record({**RULE_ANY, "applicationMatcher": "request.method == 'GET'"})["catch_all"] is False
    assert fetcher.rule_record(RULE_ODD)["catch_all"] is None


def test_a_gateway_reads_its_network_and_policy_and_handles_what_is_left_out():
    record = fetcher.gateway_record(PROXY)
    assert (record["name"], record["location"]) == ("egress-proxy", "us-east4")
    assert record["addresses"] == ["10.10.0.5"] and record["ports"] == [80, 443]
    assert record["network"] == "projects/proj-a/global/networks/prod"
    assert record["gateway_security_policy"] == f"{EAST}/gatewaySecurityPolicies/egress"
    bare = fetcher.gateway_record(BARE_PROXY)
    assert bare["gateway_security_policy"] is None and bare["addresses"] == [] and bare["network"] is None
    assert bare["all_ports"] is False and bare["allow_global_access"] is False


def test_a_full_url_reference_is_cut_to_its_resource_name():
    full = {**PROXY, "network": "https://www.googleapis.com/compute/v1/projects/proj-a/global/networks/prod"}
    assert fetcher.gateway_record(full)["network"] == "projects/proj-a/global/networks/prod"


def test_a_long_url_list_is_counted_in_full_and_cut_with_a_flag():
    values = [f"host-{i:04d}.example.com" for i in range(fetcher.MAX_URL_LIST_ENTRIES + 3)]
    record = fetcher.url_list_record({"name": URL_LIST, "values": list(reversed(values))})
    assert record["entry_count"] == len(values) and record["entries_truncated"] is True
    assert record["entries"] == values[:fetcher.MAX_URL_LIST_ENTRIES]
    short = fetcher.url_list_record(URLS)
    assert short["entries"] == ["*.googleapis.com", "github.com/acme", "pypi.org"] and short["entries_truncated"] is False
    assert fetcher.url_list_record({"name": URL_LIST})["entry_count"] == 0


def test_an_authorization_policy_lists_the_sources_its_rules_name():
    record = fetcher.authz_policy_record(AUTHZ)
    assert (record["name"], record["location"], record["action"]) == ("swp-allow", "us-central1", "ALLOW")
    assert record["targets"] == ["projects/123456/locations/us-central1/gateways/bare-proxy"]
    assert (record["rule_count"], record["rules_without_source"]) == (2, 1)
    assert record["source_service_accounts"] == [f"exact={SA}"]
    assert record["source_tag_value_ids"] == ["tagValues/77"] and record["source_ip_blocks"] == ["10.0.0.0/8"]
    assert record["source_principals"] == ["prefix=spiffe://acme/"]


def test_join_ties_gateways_to_policies_by_location_and_id():
    gateways, policies, rules, authz = records()
    proxy, bare = sorted(gateways, key=lambda g: g["name"], reverse=True)
    assert proxy["gateway_security_policy_found"] is True
    assert proxy["tls_inspection_policy"] == f"{EAST}/tlsInspectionPolicies/inspect" and proxy["authz_policies"] == []
    assert bare["gateway_security_policy_found"] is None and bare["tls_inspection_policy"] is None
    # The authorization policy names the project by number and the gateway by id: still the same gateway.
    assert bare["authz_policies"] == [AUTHZ["name"]] and [a["name"] for a in authz] == ["swp-allow"]
    by_name = {p["name"]: p for p in policies}
    assert by_name["egress"]["attached_gateways"] == [PROXY["name"]] and by_name["egress"]["rule_count"] == 6
    assert by_name["spare"]["attached_gateways"] == [] and by_name["spare"]["rule_count"] == 1
    assert [r["policy_attached"] for r in rules] == [True] * 6 + [False]


def test_a_named_policy_that_is_not_in_the_project_is_not_found():
    gateways, _policies, _rules, _authz = records(policies=(SPARE_POLICY,), rules=())
    assert gateways[0]["gateway_security_policy_found"] is False
    unread, _p, _r, _a = records(policies=(), rules=(), authz=(), policies_read=False)
    assert unread[0]["gateway_security_policy_found"] is None


def test_summary_counts_and_is_documented(assert_summary_documented):
    gateways, policies, rules, authz = records()
    summary = fetcher.summarize(gateways, policies, rules, [fetcher.url_list_record(URLS)], authz, locations_checked=3)
    assert summary == {
        "network_services_api_readable": True,
        "policies_readable": True,
        "locations_checked": 3,
        "secure_web_proxy_in_use": True,
        "total_proxies": 2,
        "proxy_locations": ["us-central1", "us-east4"],
        "proxies_with_gateway_security_policy": 1,
        "proxies_with_policy_not_found": 0,
        "proxies_with_authz_policy": 1,
        "proxies_without_policy": 0,
        "proxies_with_tls_inspection_policy": 1,
        "proxies_without_enforced_rules": 0,
        "total_gateway_security_policies": 2,
        "attached_gateway_security_policies": 1,
        "total_authz_policies": 1,
        "authz_allow_rules_without_source": 1,
        "enforced_rules": 5,
        "enforced_allow_rules": 4,
        "enforced_deny_rules": 1,
        "disabled_rules": 1,
        "rules_with_tls_inspection": 1,
        "allow_rules_with_workload_identity": 1,
        "allow_rules_with_ip_range_only": 1,
        "allow_rules_without_source_identity": 1,
        "allow_rules_unparsed": 1,
        "catch_all_allow_rules": 1,
        "source_service_accounts": [SA],
        "source_secure_tags": [],
        "total_url_lists": 1,
        "url_list_entries": 3,
        "url_lists_truncated": 0,
    }
    assert_summary_documented("gcp/secure_web_proxy_configuration", summary)


def test_no_proxy_reads_as_not_in_use_and_an_unread_list_as_unknown():
    empty = fetcher.summarize([], [], [], [], [], locations_checked=40)
    assert empty["secure_web_proxy_in_use"] is False and empty["network_services_api_readable"] is True
    assert empty["policies_readable"] is None and empty["total_proxies"] == 0
    api_off = fetcher.summarize([], [], [], [], [], gateways_readable=None)
    assert api_off["secure_web_proxy_in_use"] is False and api_off["network_services_api_readable"] is False
    failed = fetcher.summarize([], [], [], [], [], gateways_readable=False)
    assert failed["secure_web_proxy_in_use"] is None and failed["network_services_api_readable"] is False


def test_a_proxy_with_no_policy_of_either_kind_is_counted():
    gateways, policies, rules, authz = records(gateways=(BARE_PROXY,), policies=(), rules=(), authz=(LB_AUTHZ,))
    summary = fetcher.summarize(gateways, policies, rules, [], authz)
    assert summary["proxies_without_policy"] == 1 and summary["total_authz_policies"] == 0


# --- main() through the discovery client (needs the gcp extra) ---

SERVICES = r"networkservices\.googleapis\.com/v1/projects/proj-a/locations"
SECURITY = r"networksecurity\.googleapis\.com/v1/projects/proj-a/locations"
LOCATIONS = {"locations": [{"locationId": "us-east4"}, {"locationId": "global"}, {"locationId": "us-central1"}]}


def route_gateways(gcp_fake):
    gcp_fake.on(SERVICES + r"\?", LOCATIONS)
    gcp_fake.on(SERVICES + r"/us-east4/gateways", {"gateways": [MESH_GATEWAY], "nextPageToken": "page2"}, {"gateways": [PROXY]})
    gcp_fake.on(SERVICES + r"/us-central1/gateways", {"gateways": [BARE_PROXY]})
    gcp_fake.on(SERVICES + r"/global/gateways", {})


def route_policies(gcp_fake, egress_rules=None):
    gcp_fake.on(SECURITY + r"/us-east4/gatewaySecurityPolicies/egress/rules",
                *(egress_rules or ({"gatewaySecurityPolicyRules": EGRESS_RULES[:3], "nextPageToken": "page2"},
                                   {"gatewaySecurityPolicyRules": EGRESS_RULES[3:]})))
    gcp_fake.on(SECURITY + r"/us-east4/gatewaySecurityPolicies/spare/rules", {"gatewaySecurityPolicyRules": [SPARE_RULE]})
    gcp_fake.on(SECURITY + r"/us-east4/gatewaySecurityPolicies\?", {"gatewaySecurityPolicies": [SPARE_POLICY, POLICY]})
    gcp_fake.on(SECURITY + r"/us-central1/gatewaySecurityPolicies\?", {})
    gcp_fake.on(SECURITY + r"/us-east4/urlLists", {"urlLists": [URLS]})
    gcp_fake.on(SECURITY + r"/us-central1/urlLists", {})
    gcp_fake.on(SECURITY + r"/us-east4/authzPolicies", {})
    gcp_fake.on(SECURITY + r"/us-central1/authzPolicies", {"authzPolicies": [LB_AUTHZ, AUTHZ]})


def test_fixtures_use_fields_the_api_defines(gcp_fake):
    for gateway in (PROXY, BARE_PROXY, MESH_GATEWAY):
        assert unknown_fields("networkservices", "v1", "Gateway", gateway) == []
    for policy in (POLICY, SPARE_POLICY):
        assert unknown_fields("networksecurity", "v1", "GatewaySecurityPolicy", policy) == []
    for one in (*EGRESS_RULES, SPARE_RULE):
        assert unknown_fields("networksecurity", "v1", "GatewaySecurityPolicyRule", one) == []
    assert unknown_fields("networksecurity", "v1", "UrlList", URLS) == []
    for policy in (AUTHZ, LB_AUTHZ):
        assert unknown_fields("networksecurity", "v1", "AuthzPolicy", policy) == []
    assert unknown_fields("networkservices", "v1", "ListLocationsResponse", LOCATIONS) == []
    assert unknown_fields("networkservices", "v1", "ListGatewaysResponse", {"gateways": [PROXY], "unreachable": ["x"]}) == []


def test_main_reads_every_page_and_writes_sorted_evidence(gcp_fake, monkeypatch, tmp_path):
    route_gateways(gcp_fake)
    route_policies(gcp_fake)
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path, environment="prod")
    assert (code, status) == (0, None)
    results, summary, metadata = evidence["results"], evidence["summary"], evidence["metadata"]

    assert [g["name"] for g in results["gateways"]] == ["bare-proxy", "egress-proxy"]   # the mesh gateway is left out
    assert any("us-east4/gateways" in c and "pageToken=page2" in c for c in gcp_fake.calls)
    assert [p["name"] for p in results["gateway_security_policies"]] == ["egress", "spare"]
    assert [r["name"] for r in results["rules"]] == [
        "old", "allow-app", "allow-subnet", "allow-any", "allow-odd", "deny-all", "allow-any"]
    assert any("egress/rules" in c and "pageToken=page2" in c for c in gcp_fake.calls)
    assert [u["name"] for u in results["url_lists"]] == ["allowed"]
    assert [a["name"] for a in results["authz_policies"]] == ["swp-allow"]
    egress = results["gateways"][1]
    assert egress["gateway_security_policy_found"] is True and egress["tls_inspection_policy"].endswith("/inspect")

    assert summary["secure_web_proxy_in_use"] is True and summary["total_proxies"] == 2
    assert summary["locations_checked"] == 3 and summary["policies_readable"] is True
    assert summary["proxies_with_gateway_security_policy"] == 1 and summary["proxies_with_authz_policy"] == 1
    assert summary["proxies_without_policy"] == 0
    assert (summary["enforced_allow_rules"], summary["enforced_deny_rules"], summary["disabled_rules"]) == (4, 1, 1)
    assert summary["allow_rules_without_source_identity"] == 1 and summary["catch_all_allow_rules"] == 1
    assert summary["allow_rules_unparsed"] == 1 and summary["source_service_accounts"] == [SA]

    assert (metadata["project"], metadata["environment"]) == ("proj-a", "prod")
    assert metadata["partial_failure"] is False and metadata["api_failures"] == []
    assert "skipped_calls" not in metadata
    assert (tmp_path / "evidence" / "gcp_secure_web_proxy_configuration_proj-a.json").exists()
    # The location with no proxy is not asked for policies.
    assert not any("networksecurity" in c and "/global/" in c for c in gcp_fake.calls)
    gcp_fake.assert_clean()


def test_a_project_with_no_proxy_is_clean_evidence_and_asks_for_no_policies(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(SERVICES + r"\?", LOCATIONS)
    gcp_fake.on(SERVICES + r"/global/gateways", {"gateways": [MESH_GATEWAY]})
    gcp_fake.on(SERVICES + r"/[a-z0-9-]+/gateways", {})
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    summary = evidence["summary"]
    assert summary["secure_web_proxy_in_use"] is False and summary["network_services_api_readable"] is True
    assert summary["total_proxies"] == 0 and summary["policies_readable"] is None and summary["locations_checked"] == 3
    assert evidence["results"] == {"gateways": [], "gateway_security_policies": [], "rules": [], "url_lists": [],
                                   "authz_policies": []}
    assert evidence["metadata"]["partial_failure"] is False and "skipped_calls" not in evidence["metadata"]
    assert not any("networksecurity" in c for c in gcp_fake.calls)
    gcp_fake.assert_clean()


def test_an_api_that_was_never_enabled_is_evidence_not_a_failure(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(SERVICES, service_disabled("networkservices.googleapis.com"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    summary = evidence["summary"]
    assert summary["network_services_api_readable"] is False and summary["secure_web_proxy_in_use"] is False
    assert summary["total_proxies"] == 0 and summary["policies_readable"] is None
    assert evidence["metadata"]["partial_failure"] is False
    assert [s["operation"] for s in evidence["metadata"]["skipped_calls"]] == ["networkservices.projects.locations.list"]
    assert len(gcp_fake.calls) == 1


def test_a_denied_list_fails_the_run_and_says_why(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(SERVICES + r"\?", LOCATIONS)
    gcp_fake.on(SERVICES + r"/[a-z0-9-]+/gateways", permission_denied("networkservices.gateways.list"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert status["code"] == "not_authorized" and "networkservices.projects.locations.gateways.list" in status["error"]
    assert evidence["metadata"]["partial_failure"] is True
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == ["networkservices.projects.locations.gateways.list"]
    summary = evidence["summary"]
    assert summary["network_services_api_readable"] is False and summary["secure_web_proxy_in_use"] is None


def test_a_gateway_list_that_fails_in_a_later_location_keeps_no_partial_list(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(SERVICES + r"\?", LOCATIONS)
    gcp_fake.on(SERVICES + r"/global/gateways", {})
    gcp_fake.on(SERVICES + r"/us-central1/gateways", {"gateways": [BARE_PROXY]})
    gcp_fake.on(SERVICES + r"/us-east4/gateways", permission_denied("networkservices.gateways.list"))
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert evidence["results"]["gateways"] == [] and evidence["summary"]["secure_web_proxy_in_use"] is None
    assert not any("networksecurity" in c for c in gcp_fake.calls)


def test_rules_that_fail_part_way_leave_no_policy_data_that_reads_as_complete(gcp_fake, monkeypatch, tmp_path):
    route_gateways(gcp_fake)
    route_policies(gcp_fake, egress_rules=({"gatewaySecurityPolicyRules": EGRESS_RULES[:3], "nextPageToken": "page2"},
                                           permission_denied("networksecurity.gatewaySecurityPolicyRules.list")))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "not_authorized"
    results, summary = evidence["results"], evidence["summary"]
    assert results["rules"] == [] and results["gateway_security_policies"] == [] and results["url_lists"] == []
    assert [g["name"] for g in results["gateways"]] == ["bare-proxy", "egress-proxy"]
    assert results["gateways"][1]["gateway_security_policy_found"] is None
    assert summary["policies_readable"] is False and summary["secure_web_proxy_in_use"] is True
    assert summary["enforced_allow_rules"] == 0
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == [
        "networksecurity.projects.locations.gatewaySecurityPolicies.rules.list"]


def test_a_list_that_reports_unreachable_locations_is_a_failure(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(SERVICES + r"\?", LOCATIONS)
    gcp_fake.on(SERVICES + r"/us-east4/gateways", {"gateways": [PROXY], "unreachable": ["projects/proj-a/locations/us-east4"]})
    gcp_fake.on(SERVICES + r"/[a-z0-9-]+/gateways", {})
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "target_unreachable"
    assert evidence["results"]["gateways"] == [] and evidence["summary"]["secure_web_proxy_in_use"] is None


def test_a_proxy_whose_policy_api_is_off_says_the_policies_were_not_read(gcp_fake, monkeypatch, tmp_path):
    # No proxy names a gateway security policy, so a Network Security API that is not enabled is believable.
    gcp_fake.on(SERVICES + r"\?", LOCATIONS)
    gcp_fake.on(SERVICES + r"/us-central1/gateways", {"gateways": [BARE_PROXY]})
    gcp_fake.on(SERVICES + r"/[a-z0-9-]+/gateways", {})
    gcp_fake.on(SECURITY, service_disabled("networksecurity.googleapis.com"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    assert evidence["summary"]["policies_readable"] is False and evidence["summary"]["total_proxies"] == 1
    assert [s["operation"] for s in evidence["metadata"]["skipped_calls"]] == [
        "networksecurity.projects.locations.gatewaySecurityPolicies.list"]


def test_a_policy_api_that_is_off_while_a_proxy_names_a_policy_fails_the_run(gcp_fake, monkeypatch, tmp_path):
    # The policy a proxy names lives in that API: its rules exist and are enforced, and they were not read.
    route_gateways(gcp_fake)
    gcp_fake.on(SECURITY, service_disabled("networksecurity.googleapis.com"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status is not None
    assert "skipped_calls" not in evidence["metadata"]
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == [
        "networksecurity.projects.locations.gatewaySecurityPolicies.list"]
    assert evidence["summary"]["policies_readable"] is False and evidence["summary"]["enforced_allow_rules"] == 0


def test_a_server_error_is_a_failure_not_an_empty_project(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(SERVICES, ApiError(503, "The service is currently unavailable.", grpc_status="UNAVAILABLE"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "target_unreachable"
    assert evidence["summary"]["secure_web_proxy_in_use"] is None


# --- review r4 ---

@pytest.mark.parametrize("expression", [
    "true", "(true)", "1 == 1", "'a' == 'a'", "!false", "true || false", "2 > 1",
    f"source.matchServiceAccount('{SA}') || true",
    f"true || source.matchServiceAccount('{SA}')",
    f"source.matchServiceAccount('{SA}') || 1 == 1",
    f"source.matchServiceAccount('{SA}') || !false",
    f"source.matchServiceAccount('{SA}') || !(1 == 2)",
    f"source.matchServiceAccount('{SA}') || destination.port > 0",
    f"source.matchServiceAccount('{SA}') || host().size() >= 0",
    f"source.matchServiceAccount('{SA}')\n|| true",
    f"true && source.matchServiceAccount('{SA}') || true",
    f"!source.matchServiceAccount('{SA}')",
    f"!(source.matchServiceAccount('{SA}') && false)",
    f"source.matchServiceAccount('{SA}') == false",
    f"source.matchServiceAccount('{SA}') != true",
    f"source.matchServiceAccount('{SA}') ? true : true",
    f"true ? true : source.matchServiceAccount('{SA}')",
    f"[source.matchServiceAccount('{SA}'), true].exists(x, x)",
    f"source.matchServiceAccount('{SA}') || !source.matchTag('tagValues/1')",
    f"source.matchServiceAccount('{SA}') || inIpRange(source.ip, '0.0.0.0/0')",
    f"source.matchServiceAccount('{SA}') || inIpRange(source.ip, '::/0')",
    f"source.matchServiceAccount('{SA}') // || true",
    "source.matchServiceAccount", "source", "",
])
def test_an_expression_that_can_match_without_an_identity_is_never_read_as_workload_identity(expression):
    assert fetcher.source_match(expression)["source_restriction"] in ("none", "unparsed")
    record = fetcher.rule_record(rule("egress", "r", expression))
    assert record["source_restriction"] in ("none", "unparsed")


def test_a_rule_belongs_to_the_policy_whose_list_returned_it(gcp_fake, monkeypatch, tmp_path):
    # If rule names carry the project number while policy names carry the project id, an enforced catch-all allow
    # rule must still be tied to its policy, or it drops out of every count.
    by_number = [{**r, "name": r["name"].replace("projects/proj-a/", "projects/123456789012/")} for r in (RULE_ANY, RULE_SA)]
    route_gateways(gcp_fake)
    route_policies(gcp_fake, egress_rules=({"gatewaySecurityPolicyRules": by_number},))
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 0
    egress = [r for r in evidence["results"]["rules"] if r["policy_resource_name"] == POLICY["name"]]
    assert [r["name"] for r in egress] == ["allow-app", "allow-any"] and all(r["policy_attached"] for r in egress)
    summary = evidence["summary"]
    assert (summary["enforced_allow_rules"], summary["allow_rules_without_source_identity"]) == (2, 1)
    assert summary["catch_all_allow_rules"] == 1 and summary["allow_rules_with_workload_identity"] == 1
    policy = next(p for p in evidence["results"]["gateway_security_policies"] if p["name"] == "egress")
    assert policy["rule_count"] == 2


def test_a_policy_in_another_project_is_not_taken_for_the_local_one_of_the_same_name():
    elsewhere = {**PROXY, "gatewaySecurityPolicy": POLICY["name"].replace("projects/proj-a/", "projects/other-proj/")}
    gateways, policies, rules, _authz = records(gateways=(elsewhere,))
    assert gateways[0]["gateway_security_policy_found"] is False and gateways[0]["tls_inspection_policy"] is None
    assert not any(r["policy_attached"] for r in rules) and policies[0]["attached_gateways"] == []
    summary = fetcher.summarize(gateways, policies, rules, [], [])
    assert (summary["proxies_with_policy_not_found"], summary["enforced_rules"]) == (1, 0)
    # The same policy named by project number, or as a full URL, is the local one.
    for reference in (POLICY["name"].replace("projects/proj-a/", "projects/123456789012/"),
                      "https://networksecurity.googleapis.com/v1/" + POLICY["name"]):
        gateways, _p, rules, _a = records(gateways=({**PROXY, "gatewaySecurityPolicy": reference},))
        assert gateways[0]["gateway_security_policy_found"] is True and sum(r["policy_attached"] for r in rules) == 6


def test_an_authorization_rule_whose_source_names_nothing_counts_as_without_source():
    def without_source(*rules):
        return fetcher.authz_policy_record({"name": f"{CENTRAL}/authzPolicies/a", "action": "ALLOW", "httpRules": list(rules)})["rules_without_source"]

    assert without_source({"from": {"sources": [{}]}}) == 1
    assert without_source({"from": {"notSources": [{"ipBlocks": [{"prefix": "10.0.0.0", "length": 8}]}]}}) == 1
    assert without_source({"to": {}}, {}) == 2
    assert without_source({"from": {"sources": [{"resources": [{}]}]}}) == 1
    assert without_source({"from": {"sources": [{"ipBlocks": [{"prefix": "0.0.0.0"}]}]}}) == 1, "a /0 block holds every address"
    assert without_source({"from": {"sources": [{"resources": [{"iamServiceAccount": {"exact": SA}}]}]}}) == 0
    assert without_source({"from": {"sources": [{"ipBlocks": [{"prefix": "10.0.0.0", "length": 8}]}]}}) == 0
    assert without_source({"from": {"sources": [{"principals": [{"principal": {"exact": "spiffe://a"}}]}]}}) == 0


def test_a_proxy_whose_policy_has_no_enabled_rule_is_counted():
    gateways, policies, rules, authz = records(rules=(RULE_OFF, SPARE_RULE))
    summary = fetcher.summarize(gateways, policies, rules, [], authz)
    assert (summary["enforced_rules"], summary["disabled_rules"]) == (0, 1)
    assert summary["proxies_without_enforced_rules"] == 1
    gateways, policies, rules, authz = records()
    assert fetcher.summarize(gateways, policies, rules, [], authz)["proxies_without_enforced_rules"] == 0
    unread, policies, rules, authz = records(policies=(), rules=(), authz=(), policies_read=False)
    assert fetcher.summarize(unread, policies, rules, [], authz, policies_readable=False)["proxies_without_enforced_rules"] == 0


def test_an_answer_of_the_wrong_shape_fails_the_run_and_still_writes_evidence(gcp_fake, monkeypatch, tmp_path):
    route_gateways(gcp_fake)
    route_policies(gcp_fake, egress_rules=({"gatewaySecurityPolicyRules": [{**RULE_SA, "applicationMatcher": {"not": "text"}}]},))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status is not None and evidence is not None
    assert evidence["summary"]["policies_readable"] is False and evidence["results"]["rules"] == []
    assert evidence["metadata"]["partial_failure"] is True
