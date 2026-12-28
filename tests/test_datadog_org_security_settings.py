"""datadog_org_security_settings: what a refused, partial or empty read says, and how each result is reached."""

from __future__ import annotations

import pytest
import requests

from tests.datadog_access_fake import Datadog, ago, run

SHORT = "org_security_settings"
CONFIGS, ORGS = ("GET", "/api/v2/org_configs"), ("GET", "/api/v1/org")
IP, DOMAINS = ("GET", "/api/v2/ip_allowlist"), ("GET", "/api/v2/domain_allowlist")
ROLES, AUDIT = ("GET", "/api/v2/roles"), ("POST", "/api/v2/audit/events/search")
NEWEST, KEPT = ago(0.1), ago(80)


def role(name, users):
    return {"type": "roles", "id": f"id-{name}", "attributes": {"name": name, "user_count": users}}


def audit(newest=None, older=None):
    """One answer for each of the two searches: a list of event times, or a status or body to return as is."""
    def answer(call):
        found = (older if call["body"]["filter"]["to"] == "now-8d" else newest)
        found = ([KEPT] if call["body"]["filter"]["to"] == "now-8d" else [NEWEST]) if found is None else found
        return {"data": [{"id": "a", "type": "audit", "attributes": {"timestamp": t}} for t in found],
                "meta": {"status": "done"}} if isinstance(found, list) else found
    return answer


def routes(**changes):
    base = {
        CONFIGS: {"data": [
            {"id": "c1", "type": "org_configs", "attributes": {
                "name": "monitor_timezone", "description": "Time zone", "value": "UTC", "value_type": "string",
                "modified_at": ago(400)}},
            {"id": "c2", "type": "org_configs", "attributes": {
                "name": "example_setting", "description": "Example", "value": True, "value_type": "bool",
                "modified_at": ago(3)}}]},
        ORGS: {"orgs": [{"public_id": "abc123", "name": "Example Org", "created": "2020-01-01 00:00:00", "settings": {
            "saml": {"enabled": True}, "saml_strict_mode": {"enabled": False},
            "saml_idp_initiated_login": {"enabled": False},
            "saml_autocreate_users_domains": {"enabled": True, "domains": ["example.com"]},
            "saml_autocreate_access_role": "ro", "saml_idp_metadata_uploaded": True,
            "saml_login_url": "https://login.example.invalid/x", "private_widget_share": False}}]},
        IP: {"data": {"type": "ip_allowlist", "id": "o", "attributes": {"enabled": True, "entries": [
            {"data": {"type": "ip_allowlist_entry", "id": "e1", "attributes": {
                "cidr_block": "203.0.113.0/24", "note": "Office", "created_at": ago(200), "modified_at": ago(2)}}},
            {"data": {"type": "ip_allowlist_entry", "id": "e2", "attributes": {
                "cidr_block": "198.51.100.7/32", "note": "VPN", "created_at": ago(200), "modified_at": ago(200)}}}]}}},
        DOMAINS: {"data": {"type": "domain_allowlist", "id": "o", "attributes": {
            "enabled": True, "domains": ["@example.com"]}}},
        ROLES: [role("Datadog Admin Role", 3), role("Datadog Standard Role", 9), role("Datadog Read Only Role", 0),
                role("Log Operators", 4), role("Unused", 0)],
        AUDIT: audit(),
    }
    base.update(changes.pop("over", {}))
    return base


def result_of(evidence, rid):
    return next(r for r in evidence["data"]["recommendations"] if r["id"] == rid)


@pytest.fixture
def collect(monkeypatch, tmp_path):
    return lambda over=None, **env: run(monkeypatch, tmp_path, SHORT, Datadog(routes(over=over or {})), **env)


def test_a_full_read(collect, assert_summary_documented):
    code, evidence, status = collect(DATADOG_MAX_ADMIN_USERS="5")
    summary = evidence["summary"]

    assert (code, status, evidence["status"]) == (0, None, "success")
    assert evidence["metadata"] == {"partial_failure": False, "api_failures": []}
    assert summary["admin_role_users"] == 3
    assert summary["custom_roles_with_users"] == 1
    assert (summary["latest_audit_event_at"], summary["audit_event_older_than_7_days_at"]) == (NEWEST, KEPT)
    assert summary["organizations_with_saml_enabled"] == 1
    assert summary["organizations_requiring_saml"] == 0
    assert summary["ip_allowlist_allows_any_address"] is False
    assert summary["org_configs_changed_recently"] == ["example_setting"]
    assert summary["ip_allowlist_entries_changed_recently"] == 1
    assert summary["settings_not_read"] == []
    assert summary["recommendations_by_result"] == {"meets": 2, "differs": 0, "not_judged": 1, "not_readable": 6}
    assert_summary_documented("datadog/org_security_settings", summary)


@pytest.mark.parametrize("rid", ["sso_configuration", "mfa_enforcement", "password_complexity", "saml_configuration",
                                 "review_user_access", "separate_duties"])
def test_what_the_api_cant_show_never_meets(collect, rid):
    record = result_of(collect()[1], rid)
    assert (record["result"], record["value"]) == ("not_readable", None)


@pytest.mark.parametrize("limit, result", [({}, "not_judged"), ({"DATADOG_MAX_ADMIN_USERS": "3"}, "meets"),
                                           ({"DATADOG_MAX_ADMIN_USERS": "2"}, "differs")])
def test_admin_users_are_judged_only_against_the_setting(collect, limit, result):
    assert result_of(collect(**limit)[1], "limit_admin_role")["result"] == result


def test_no_custom_role_in_use_differs(collect):
    _, evidence, _ = collect({ROLES: [role("Datadog Admin Role", 3), role("Unused", 0)]})
    assert result_of(evidence, "use_custom_roles")["result"] == "differs"
    assert evidence["summary"]["recommendations_that_differ"] == ["use_custom_roles"]


def test_audit_trail_meets_only_on_an_event_kept_past_7_days(collect):
    assert result_of(collect()[1], "enable_audit_trail")["value"] == KEPT
    code, evidence, _ = collect({AUDIT: audit(older=[])})
    record = result_of(evidence, "enable_audit_trail")
    assert (code, record["result"], record["value"]) == (0, "not_judged", NEWEST)
    assert "neither on nor off" in record["reason"]


def test_no_audit_event_is_not_read_as_off(collect):
    code, evidence, _ = collect({AUDIT: audit(newest=[], older=[])})
    record = result_of(evidence, "enable_audit_trail")
    assert (code, record["result"], record["value"]) == (0, "not_judged", None)


@pytest.mark.parametrize("which", ["newest", "older"])
@pytest.mark.parametrize("answer", [
    403, {"data": [], "meta": {"status": "timeout"}}, {"data": [], "meta": {"warnings": [{"code": "partial"}]}},
    {"data": [{"id": "a", "attributes": {}}]}, {"data": ["not an event"]}, [ago(0.1), "x"],
])
def test_an_audit_search_without_a_full_answer_is_a_failed_read(collect, which, answer):
    if which == "newest" and isinstance(answer, list):
        answer = ["not a time"]
    code, evidence, _ = collect({AUDIT: audit(**{which: answer})})
    assert (code, evidence["status"]) == (1, "partial_failure")
    assert result_of(evidence, "enable_audit_trail")["result"] == "not_readable"
    assert evidence["summary"]["settings_not_read"] == ["audit_trail"]
    assert evidence["summary"]["recommendations_that_differ"] is None


@pytest.mark.parametrize("route, setting, nulls", [
    (ORGS, "organizations", ["organizations_total", "organizations_with_saml_enabled", "organizations_requiring_saml",
                             "organizations_sharing_widgets"]),
    (IP, "ip_allowlist", ["ip_allowlist_enabled", "ip_allowlist_entries", "ip_allowlist_allows_any_address",
                          "ip_allowlist_entries_changed_recently"]),
    (DOMAINS, "domain_allowlist", ["domain_allowlist_enabled", "domain_allowlist_domains"]),
    (CONFIGS, "org_configs", ["org_configs_total", "org_configs_changed_recently"]),
    (ROLES, "roles", ["recommendations_that_differ", "admin_role_users", "custom_roles_with_users"]),
    (AUDIT, "audit_trail", ["recommendations_that_differ", "latest_audit_event_at",
                            "audit_event_older_than_7_days_at"]),
])
def test_a_refused_read_fails_the_run_and_is_named(collect, route, setting, nulls):
    code, evidence, status = collect({route: 403})
    summary = evidence["summary"]

    assert (code, evidence["status"], status["code"]) == (1, "partial_failure", "partial_failure")
    assert evidence["metadata"]["partial_failure"] is True
    assert [f["status_code"] for f in evidence["metadata"]["api_failures"]] == [403]
    assert summary["settings_not_read"] == [setting]
    assert "403" in evidence["data"]["settings_not_read"][0]["reason"]
    assert [summary[k] for k in nulls] == [None] * len(nulls)
    others = [k for k, v in summary.items() if v is None and k not in nulls]
    assert others == ["max_admin_users"]


def test_reads_that_need_org_management_can_be_skipped(monkeypatch, tmp_path):
    fake = Datadog({k: v for k, v in routes().items() if k not in (ORGS, IP, DOMAINS)})
    code, evidence, _ = run(monkeypatch, tmp_path, SHORT, fake, DATADOG_READ_ORG_MANAGEMENT="false")

    assert code == 0
    assert evidence["summary"]["settings_not_read"] == ["organizations", "ip_allowlist", "domain_allowlist"]
    assert evidence["summary"]["ip_allowlist_enabled"] is None
    assert {s["reason"] for s in evidence["data"]["settings_not_read"]} == {
        "not collected: the read_org_management setting is false"}


def test_every_read_refused_is_an_error(collect):
    code, evidence, status = collect({r: 401 for r in routes()})
    assert (code, evidence["status"], status["code"]) == (1, "error", "auth_failed")
    assert evidence["metadata"]["partial_failure"] is False


@pytest.mark.parametrize("route, setting", [(IP, "ip_allowlist"), (DOMAINS, "domain_allowlist")])
@pytest.mark.parametrize("body", [
    404, {}, {"data": None}, {"errors": ["sent with a 200"]}, {"data": {}}, {"data": {"attributes": {"enabled": True}}},
    {"data": {"attributes": {"entries": [], "domains": []}}},
])
def test_an_allowlist_without_its_content_is_a_failed_read(collect, route, setting, body):
    code, evidence, _ = collect({route: body})
    assert (code, evidence["data"][setting], evidence["summary"]["settings_not_read"]) == (1, None, [setting])


def test_an_unreadable_network_is_not_read_as_a_narrow_one(collect):
    def answer(*entries):
        return {IP: {"data": {"attributes": {"enabled": True, "entries": [{"data": {"attributes": e}} for e in entries]}}}}

    assert collect(answer({"note": "x"}))[1]["summary"]["ip_allowlist_allows_any_address"] is None
    both = collect(answer({"note": "x"}, {"cidr_block": "0.0.0.0/0"}))[1]
    assert both["summary"]["ip_allowlist_allows_any_address"] is True
    assert both["summary"]["ip_allowlist_entries_changed_recently"] is None  # neither entry has a date


def test_a_setting_without_its_date_is_not_read_as_unchanged(collect):
    configs = routes()[CONFIGS]["data"]
    del configs[0]["attributes"]["modified_at"]
    code, evidence, _ = collect({CONFIGS: {"data": configs}})
    assert (code, evidence["summary"]["org_configs_changed_recently"]) == (0, None)
    configs[0]["attributes"]["modified_at"] = None  # null is Datadog's "never"
    assert collect({CONFIGS: {"data": configs}})[1]["summary"]["org_configs_changed_recently"] == ["example_setting"]


@pytest.mark.parametrize("route, body, setting", [
    (CONFIGS, {"data": [{"id": "c1", "attributes": {"name": "monitor_timezone"}}]}, "org_configs"),
    (CONFIGS, {"data": ["monitor_timezone"]}, "org_configs"),
    (ORGS, {"orgs": []}, "organizations"),
    (ROLES, {"data": []}, "roles"),
])
def test_an_answer_that_cant_be_whole_is_a_failed_read(collect, route, body, setting):
    code, evidence, _ = collect({route: body})
    assert (code, evidence["summary"]["settings_not_read"]) == (1, [setting])


@pytest.mark.parametrize("roles", [
    [role("Datadog Standard Role", 9)], [role("Datadog Admin Role", 1), role("Odd", None)],
    [role("Datadog Admin Role", 1), role(None, 2)],
])
def test_a_role_list_that_cant_be_judged_leaves_what_differs_unknown(collect, roles):
    assert collect({ROLES: roles})[1]["summary"]["recommendations_that_differ"] is None


def test_a_key_in_a_note_is_withheld(collect):
    entry = {"data": {"attributes": {"cidr_block": "203.0.113.0/24", "note": "for key_" + "0123456789abcdef" * 2}}}
    _, evidence, _ = collect({IP: {"data": {"attributes": {"enabled": True, "entries": [entry]}}}})
    assert evidence["data"]["ip_allowlist"]["entries"][0]["note"] == "for key_<withheld>"


def test_a_missing_saml_flag_is_unknown_not_off(collect):
    _, evidence, _ = collect({ORGS: {"orgs": [{"public_id": "abc123", "name": "Example Org"}]}})
    assert evidence["summary"]["organizations_total"] == 1
    assert evidence["summary"]["organizations_with_saml_enabled"] is None


@pytest.mark.parametrize("cidr", ["0.0.0.0/0", "::/0"])
def test_an_entry_for_every_address_shows(collect, cidr):
    entry = {"data": {"attributes": {"cidr_block": cidr}}}
    _, evidence, _ = collect({IP: {"data": {"attributes": {"enabled": True, "entries": [entry]}}}})
    assert evidence["summary"]["ip_allowlist_allows_any_address"] is True


def test_a_role_list_that_ends_short_is_not_counted(monkeypatch, tmp_path):
    code, evidence, _ = run(monkeypatch, tmp_path, SHORT, Datadog(routes(), total=9))
    assert (code, evidence["summary"]["admin_role_users"]) == (1, None)
    assert evidence["metadata"]["api_failures"][0]["type"] == "ShortWalk"


def test_a_refused_header_never_reaches_the_evidence(collect):
    leak = requests.exceptions.InvalidHeader("Invalid header value: 'made-up-key\\n'")
    code, evidence, status = collect({r: leak for r in routes()})
    assert code == 1
    assert "made-up-key" not in str(evidence) + str(status)


@pytest.mark.parametrize("env", [{"DATADOG_MAX_ADMIN_USERS": "few"}, {"DATADOG_READ_ORG_MANAGEMENT": "maybe"},
                                 {"DATADOG_CHANGES_DAYS": "0"}])
def test_a_bad_setting_fails_before_any_read(monkeypatch, tmp_path, env):
    fake = Datadog({})
    code, evidence, status = run(monkeypatch, tmp_path, SHORT, fake, **env)
    assert (code, status["code"], fake.calls) == (1, "bad_config", [])
