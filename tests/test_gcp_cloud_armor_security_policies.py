"""gcp_cloud_armor_security_policies: rule order, WAF expressions, redaction, the policy-to-backend join, and main()
against a fake Compute Engine API."""

from __future__ import annotations

import json

import pytest

from tests.gcp_fake import (
    ApiError,
    gcp_fake_fixture,  # noqa: F401
    load_fetcher,
    permission_denied,
    service_disabled,
    unknown_fields,
)

fetcher = load_fetcher("cloud_armor_security_policies")

ROOT = "https://www.googleapis.com/compute/v1/projects/proj-a"
SQLI = "evaluatePreconfiguredWaf('sqli-v33-stable', {'sensitivity': 1})"
XSS = "evaluatePreconfiguredWaf('xss-v33-stable')"


def rule(priority, action="deny(403)", *, expr=None, ranges=None, **fields) -> dict:
    match = ({"expr": {"expression": expr}} if expr is not None
             else {"versionedExpr": "SRC_IPS_V1", "config": {"srcIpRanges": ranges or ["*"]}})
    return {"priority": priority, "action": action, "match": match, **fields}


DEFAULT_ALLOW = rule(2147483647, "allow", description="default rule")


def policy(name, *rules, region=None, **fields) -> dict:
    where = f"regions/{region}" if region else "global"
    made = {"name": name, "id": "1", "type": "CLOUD_ARMOR", "selfLink": f"{ROOT}/{where}/securityPolicies/{name}",
            "rules": list(rules) or [DEFAULT_ALLOW], **fields}
    if region:
        made["region"] = f"{ROOT}/regions/{region}"
    return made


def service(name, security=None, edge=None, *, scheme="EXTERNAL_MANAGED", protocol="HTTPS", region=None) -> dict:
    made = {"name": name, "loadBalancingScheme": scheme, "protocol": protocol}
    if region:
        made["region"] = f"{ROOT}/regions/{region}"
    if security:
        made["securityPolicy"] = f"{ROOT}/{security}"
    if edge:
        made["edgeSecurityPolicy"] = f"{ROOT}/{edge}"
    return made


WEB = policy(
    "web", DEFAULT_ALLOW,
    rule(1000, expr=f"{SQLI} || {XSS}"),
    rule(500, "allow", ranges=["203.0.113.0/24"], description="Scanner"),
    rule(2000, expr="evaluatePreconfiguredWaf('rce-v33-stable')", preview=True),
    rule(3000, "throttle", rateLimitOptions={
        "rateLimitThreshold": {"count": 100, "intervalSec": 60}, "conformAction": "allow", "exceedAction": "deny(429)",
        "enforceOnKeyConfigs": [{"enforceOnKeyType": "IP"}, {"enforceOnKeyType": "HTTP_HEADER", "enforceOnKeyName": "x-id"}]}),
    description="Web WAF",
    adaptiveProtectionConfig={"layer7DdosDefenseConfig": {"enable": True, "ruleVisibility": "STANDARD"}},
    advancedOptionsConfig={"jsonParsing": "STANDARD", "logLevel": "VERBOSE", "userIpRequestHeaders": ["x-client-ip"]},
)
REGIONAL = policy("web", rule(2147483647, "deny(403)"), region="us-east4")
SPARE = policy("spare")
EDGE = policy("edge", type="CLOUD_ARMOR_EDGE")
NETWORK = policy("net", {"priority": 2147483647, "action": "allow", "networkMatch": {"srcIpRanges": ["*"]}},
                 region="us-east4", type="CLOUD_ARMOR_NETWORK", ddosProtectionConfig={"ddosProtection": "ADVANCED"})

SERVICES = [
    service("app", "global/securityPolicies/web", "global/securityPolicies/edge"),
    service("regional", "regions/us-east4/securityPolicies/web", region="us-east4"),
    service("open"),
    service("gone", "global/securityPolicies/deleted"),
    service("mesh", scheme="INTERNAL_SELF_MANAGED"),
    service("tcp", scheme="EXTERNAL", protocol="TCP"),
]
BUCKETS = [{"name": "static", "bucketName": "assets", "enableCdn": True, "edgeSecurityPolicy": f"{ROOT}/global/securityPolicies/edge"},
           {"name": "downloads", "bucketName": "files"}]


def aggregated(key, items, **extra) -> dict:
    scopes: dict = {"regions/us-west1": {"warning": {"code": "NO_RESULTS_ON_PAGE", "message": "empty"}}}
    for item in items:
        scope = "regions/" + item["region"].rsplit("/", 1)[-1] if item.get("region") else "global"
        scopes.setdefault(scope, {key: []})[key].append(item)
    return {"items": scopes, **extra}


def without_rules(item) -> dict:
    return {k: v for k, v in item.items() if k != "rules"}


def routes(fake, policies=(WEB, REGIONAL, SPARE, EDGE, NETWORK), services=SERVICES, buckets=BUCKETS):
    fake.on(r"/aggregated/securityPolicies\?", aggregated("securityPolicies", [without_rules(p) for p in policies]))
    for p in policies:
        fake.on(p["selfLink"].split("/projects/proj-a")[1] + r"\?", p)
    fake.on(r"/aggregated/backendServices\?", aggregated("backendServices", list(services)))
    fake.on(r"/aggregated/backendBuckets\?", aggregated("backendBuckets", list(buckets)))
    return fake


def summary_of(*policies, services=(), buckets=()):
    made = [fetcher.policy_record(p) for p in policies]
    back = [fetcher.backend_service_record(s) for s in services]
    held = [fetcher.backend_bucket_record(b) for b in buckets]
    fetcher.join_records(made, back, held)
    return fetcher.summarize(made, back, held), made, back


# --- WAF expressions ---

@pytest.mark.parametrize("expression, sets, applies", [
    (XSS, ["xss-v33-stable"], "every_request"),
    (f"({SQLI}) || {XSS}", ["sqli-v33-stable", "xss-v33-stable"], "every_request"),
    ("evaluatePreconfiguredExpr('sqli-stable', ['owasp-crs-v030001-id942251-sqli'])", ["sqli-stable"], "every_request"),
    ("evaluateManagedRules('google:sqli:stable')", ["google:sqli:stable"], "every_request"),
    (f"request.path.matches('/api') && {XSS}", ["xss-v33-stable"], "unclear"),
    (f"!{XSS}", ["xss-v33-stable"], "unclear"),
    (f"{XSS} == false", ["xss-v33-stable"], "unclear"),
    (f"{XSS} || origin.region_code == 'AU'", ["xss-v33-stable"], "unclear"),
    ("request.path.matches('evaluatePreconfiguredWaf(')", [], None),
    ("evaluatePreconfiguredExpr('sourceiplist-fastly')", [], None),
    (f"evaluatePreconfiguredExpr('sourceiplist-fastly') && {XSS}", ["xss-v33-stable"], "unclear"),
    ("origin.region_code == 'AU'", [], None),
    (None, [], None),
])
def test_waf_calls(expression, sets, applies):
    calls, applies_to = fetcher.waf_calls(expression)
    assert [c["rule_set"] for c in calls] == sets
    assert applies_to == applies


def test_waf_call_options():
    (call,), _ = fetcher.waf_calls(
        "evaluatePreconfiguredWaf('sqli-v422-stable', {'sensitivity': 4, 'opt_out_rule_ids': ['b', 'a']})")
    assert (call["sensitivity"], call["opt_out_rule_ids"], call["family"]) == (4, ["a", "b"], "sqli")
    (call,), _ = fetcher.waf_calls("evaluatePreconfiguredExpr('xss-stable', ['id-1'])")
    assert call["opt_out_rule_ids"] == ["id-1"]
    (off,), _ = fetcher.waf_calls("evaluatePreconfiguredWaf('sqli-v33-stable', {'sensitivity': 0})")
    assert off["evaluates_signatures"] is False
    (some,), _ = fetcher.waf_calls("evaluatePreconfiguredWaf('cve-canary', {'sensitivity': 0, 'opt_in_rule_ids': ['x']})")
    assert (some["evaluates_signatures"], some["opt_in_rule_ids"], some["family"]) == (True, ["x"], "cve")


# --- redaction ---

@pytest.mark.parametrize("expression, expected", [
    ("request.headers['x-origin-verify'] != 's3cret'", "request.headers['x-origin-verify'] != '[REDACTED]'"),
    ("'s3cret' == request.headers['x-cdn']", "'[REDACTED]' == request.headers['x-cdn']"),
    ("!request.headers[\"x-cdn\"].contains(\"s3cret\") && origin.region_code == 'US'",
     "!request.headers[\"x-cdn\"].contains('[REDACTED]') && origin.region_code == 'US'"),
    ("request.headers['cookie'].contains('session=s3cret')", "request.headers['cookie'].contains('[REDACTED]')"),
    ("request.query.contains('api_key=s3cret')", "request.query.contains('[REDACTED]')"),
    ("request.headers['x-a'].matches('a||s3cret')", "request.headers['x-a'].matches('[REDACTED]')"),
])
def test_values_that_may_be_secret_are_left_out(expression, expected):
    text, redacted = fetcher.redact_expression(expression)
    assert (text, redacted) == (expected, True)
    assert "s3cret" not in text


@pytest.mark.parametrize("expression", [
    "request.headers['user-agent'].contains('curl')", "request.headers['Host'] == 'a.example.com'",
    "origin.region_code == 'AU' || request.path.matches('/admin')", f"{SQLI} || {XSS}", "has(request.headers['x-cdn'])",
])
def test_other_expressions_are_written_as_they_are(expression):
    assert fetcher.redact_expression(expression) == (expression, False)


def test_an_expression_that_cannot_be_read_is_left_out():
    assert fetcher.redact_expression("request.headers['x-cdn'] == 's3cret") == (None, True)


def test_header_values_and_redirect_paths_are_left_out():
    record = fetcher.rule_record(rule(
        1, "redirect", redirectOptions={"type": "EXTERNAL_302", "target": "https://a.example.com/x?token=s3cret"},
        headerAction={"requestHeadersToAdds": [{"headerName": "x-verify", "headerValue": "s3cret"}]}))
    assert record["request_headers_added"] == ["x-verify"]
    assert record["redirect"] == {"type": "EXTERNAL_302", "target_host": "a.example.com"}
    assert "s3cret" not in json.dumps(record)


# --- rule order ---

def test_a_rule_that_matches_everyone_hides_the_waf_behind_it():
    for first_rule in (rule(1, "allow"), rule(1, "allow", ranges=["0.0.0.0/0"]), rule(1, "throttle"),
                       rule(1, "allow", expr="true"), rule(1, "allow", expr="inIpRange(origin.ip, '0.0.0.0/0')")):
        made = fetcher.policy_record(policy("p", first_rule, rule(10, expr=XSS), DEFAULT_ALLOW))
        assert made["waf_blocks"] is False
        assert [r["reachable"] for r in made["rules"]] == [True, False, False]


def test_a_preview_rule_hides_nothing_and_blocks_nothing():
    made = fetcher.policy_record(policy("p", rule(1, "allow", preview=True), rule(10, expr=XSS), DEFAULT_ALLOW))
    assert made["waf_blocks"] is True
    assert made["rules_that_let_requests_skip_the_waf"] == 0
    made = fetcher.policy_record(policy("p", rule(10, expr=XSS, preview=True), DEFAULT_ALLOW))
    assert (made["waf_blocks"], made["waf_families_blocking"]) == (False, [])


@pytest.mark.parametrize("action", ["allow", "throttle", "redirect"])
def test_only_a_deny_action_counts_as_a_blocking_waf(action):
    assert fetcher.policy_record(policy("p", rule(10, action, expr=XSS), DEFAULT_ALLOW))["waf_blocks"] is False


def test_priority_zero_is_left_out_by_the_api_and_comes_first():
    first_rule = rule(0, "allow", ranges=["10.0.0.0/8"])
    del first_rule["priority"]
    made = fetcher.policy_record(policy("p", rule(10, expr=XSS), first_rule, DEFAULT_ALLOW))
    assert [r["priority"] for r in made["rules"]] == [0, 10, 2147483647]
    assert made["rules_that_let_requests_skip_the_waf"] == 1


# --- the join ---

def test_a_regional_policy_is_not_taken_for_the_global_one_of_the_same_name():
    summary, _, back = summary_of(WEB, services=[service("r", "regions/us-east4/securityPolicies/web", region="us-east4")])
    assert back[0]["security_policy_found"] is False
    assert back[0]["waf_blocks"] is None
    assert summary["external_http_backends_with_policy_not_found"] == ["us-east4/r"]
    assert summary["external_http_backends_without_blocking_waf"] == ["us-east4/r"]


@pytest.mark.parametrize("project, found", [("proj-a", True), ("123456789", True), ("proj-b", False)])
def test_a_policy_of_another_project_is_not_this_one(project, found):
    svc = service("s")
    svc["securityPolicy"] = f"https://www.googleapis.com/compute/v1/projects/{project}/global/securityPolicies/web"
    assert summary_of(WEB, services=[svc])[2][0]["security_policy_found"] is found


def test_an_edge_policy_alone_is_not_a_waf():
    summary, _, _ = summary_of(EDGE, services=[service("cdn", edge="global/securityPolicies/edge")])
    assert summary["cloud_armor_in_use"] is True
    assert summary["external_http_backends_without_policy"] == ["global/cdn"]
    assert summary["external_http_backends_with_blocking_waf"] == 0


def test_an_unknown_scheme_or_protocol_counts_as_internet_facing():
    odd = [service("a", scheme="EXTERNAL_NEW"), {"name": "b"}]
    assert summary_of(services=odd)[0]["external_http_backends_without_policy"] == ["global/a", "global/b"]


def test_a_network_policy_is_not_called_unattached():
    summary, made, _ = summary_of(NETWORK)
    assert made[0]["attached"] is None
    assert (summary["unattached_policies"], summary["network_policies"], summary["cloud_armor_in_use"]) == ([], 1, False)


# --- main() ---

def test_fixtures_use_real_fields(gcp_fake):  # noqa: F811
    for item in (WEB, REGIONAL, SPARE, EDGE, NETWORK):
        assert not unknown_fields("compute", "v1", "SecurityPolicy", item)
    for item in SERVICES:
        assert not unknown_fields("compute", "v1", "BackendService", item)
    for item in BUCKETS:
        assert not unknown_fields("compute", "v1", "BackendBucket", item)


def test_main(gcp_fake, monkeypatch, tmp_path, assert_summary_documented):  # noqa: F811
    code, evidence, status = routes(gcp_fake).run_main(fetcher, monkeypatch, tmp_path, environment="prod")
    gcp_fake.assert_clean()
    assert (code, status) == (0, None)
    summary = evidence["summary"]
    assert summary == {
        "security_policies_readable": True, "backend_services_readable": True, "backend_buckets_readable": True,
        "cloud_armor_in_use": True, "total_security_policies": 5, "backend_policies": 3, "edge_policies": 1,
        "network_policies": 1, "attached_policies": 3, "unattached_policies": ["global/spare"],
        "external_http_backend_services": 4, "external_http_backends_with_policy": 2,
        "external_http_backends_without_policy": ["global/open"],
        "external_http_backends_with_policy_not_found": ["global/gone"],
        "external_http_backends_with_blocking_waf": 1,
        "external_http_backends_without_blocking_waf": ["global/gone", "global/open", "us-east4/regional"],
        "backend_buckets": 2, "backend_buckets_without_edge_policy": ["global/downloads"],
        "enforced_rules": 6, "preview_rules": 1, "unreachable_rules": 1, "deny_rules": 2, "rate_limit_rules": 1,
        "policies_denying_by_default": 1, "policies_allowing_by_default": 2,
        "waf_rules": 2, "waf_rules_blocking": 1, "waf_rules_blocking_some_requests": 0, "waf_rules_in_preview": 1,
        "waf_rules_with_exclusions": 0, "waf_families_blocking": ["sqli", "xss"],
        "policies_with_rules_that_skip_the_waf": ["global/web"], "policies_with_adaptive_protection": 1,
    }
    assert_summary_documented("gcp/cloud_armor_security_policies", summary)
    web = next(p for p in evidence["results"]["security_policies"] if (p["scope"], p["name"]) == ("global", "web"))
    assert web["attached_backend_services"] == ["global/app"]
    assert [r["priority"] for r in web["rules"]] == [500, 1000, 2000, 3000, 2147483647]
    assert web["rules"][3]["rate_limit"]["keys"] == ["IP", "HTTP_HEADER"]


def test_pages_are_followed(gcp_fake, monkeypatch, tmp_path):  # noqa: F811
    gcp_fake.on(r"/aggregated/backendServices\?", aggregated("backendServices", SERVICES[:1], nextPageToken="p2"),
                aggregated("backendServices", SERVICES[2:3]))
    code, evidence, _ = routes(gcp_fake).run_main(fetcher, monkeypatch, tmp_path)
    gcp_fake.assert_clean()
    assert code == 0
    assert [s["name"] for s in evidence["results"]["backend_services"]] == ["app", "open"]


def test_a_project_with_nothing(gcp_fake, monkeypatch, tmp_path):  # noqa: F811
    code, evidence, _ = routes(gcp_fake, (), (), ()).run_main(fetcher, monkeypatch, tmp_path)
    assert code == 0
    assert evidence["summary"]["cloud_armor_in_use"] is False
    assert evidence["summary"]["total_security_policies"] == 0


def test_compute_not_enabled_is_not_a_clean_answer(gcp_fake, monkeypatch, tmp_path, assert_summary_documented):  # noqa: F811
    gcp_fake.on("compute", service_disabled("compute.googleapis.com"))
    code, evidence, _ = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    summary = evidence["summary"]
    assert code == 0
    assert len(evidence["metadata"]["skipped_calls"]) == 3
    assert {k: v for k, v in summary.items() if v is not None} == {
        "security_policies_readable": False, "backend_services_readable": False, "backend_buckets_readable": False}
    assert_summary_documented("gcp/cloud_armor_security_policies", summary)


@pytest.mark.parametrize("path, unreadable", [
    (r"/aggregated/securityPolicies\?", "security_policies_readable"),
    (r"/global/securityPolicies/web\?", "security_policies_readable"),
    (r"/aggregated/backendServices\?", "backend_services_readable"),
    (r"/aggregated/backendBuckets\?", "backend_buckets_readable"),
])
def test_a_denied_read_fails_the_run(gcp_fake, monkeypatch, tmp_path, path, unreadable):  # noqa: F811
    gcp_fake.on(path, permission_denied("compute.x.list"))
    code, evidence, status = routes(gcp_fake).run_main(fetcher, monkeypatch, tmp_path)
    assert (code, status["code"]) == (1, "not_authorized")
    assert evidence["summary"][unreadable] is False
    assert evidence["summary"]["cloud_armor_in_use"] is None
    assert evidence["summary"]["waf_rules_blocking"] is None


@pytest.mark.parametrize("answer", [
    aggregated("backendServices", SERVICES[:1], unreachables=["regions/us-east4"]),
    {"items": {"regions/us-east4": {"warning": {"code": "UNREACHABLE"}}}},
    ApiError(503, "try later", grpc_status="UNAVAILABLE"),
])
def test_a_short_list_fails_the_run(gcp_fake, monkeypatch, tmp_path, answer):  # noqa: F811
    gcp_fake.on(r"/aggregated/backendServices\?", answer)
    code, evidence, status = routes(gcp_fake).run_main(fetcher, monkeypatch, tmp_path)
    assert (code, status["code"]) == (1, "target_unreachable")
    assert evidence["summary"]["external_http_backends_without_policy"] is None


def test_a_policy_answered_without_rules_fails_the_run(gcp_fake, monkeypatch, tmp_path):  # noqa: F811
    gcp_fake.on(r"/global/securityPolicies/web\?", without_rules(WEB))
    code, evidence, _ = routes(gcp_fake).run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert evidence["summary"]["total_security_policies"] is None


def test_no_project(gcp_fake, monkeypatch, tmp_path, assert_summary_documented):  # noqa: F811
    monkeypatch.setattr(fetcher, "resolve_project", lambda _c: {"project": None, "project_source": "unresolved"})
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path, project=None)
    assert (code, status["code"]) == (1, "bad_config")
    assert_summary_documented("gcp/cloud_armor_security_policies", evidence["summary"])
