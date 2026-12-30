"""datadog_org_security_settings: what a refused, partial or empty read says, and how each result is reached."""

from __future__ import annotations

import json
import shutil
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qsl, urlparse

import pytest
import requests

from framework import api
from tests.datadog_access_fake import Datadog, Response, ago, run
from tests.local_http import serving

SHORT = "org_security_settings"
CONFIGS, ORGS = ("GET", "/api/v2/org_configs"), ("GET", "/api/v1/org")
IP, DOMAINS = ("GET", "/api/v2/ip_allowlist"), ("GET", "/api/v2/domain_allowlist")
ROLES, AUDIT = ("GET", "/api/v2/roles"), ("POST", "/api/v2/audit/events/search")
NEWEST, KEPT = ago(0.1), ago(80)


# Setting names and descriptions are Datadog's own; the values are made up.
SECURITY = {
    "mfa_enforcement": (True, "Allows the admin to set whether all users are required to have MFA enabled for password "
                              "logins"),
    "max_session_duration": (43200.0, "Maximum session duration in seconds."),
    "idle_session_timeout": (True, "Controls how long users in your organization can remain signed in without activity "
                                   "before being automatically logged out."),
    "admin_only_invites": (True, "Restrict user invites to only admins"),
    "30d_invite_expiration": (False, "This will set the expiration date of Org invites to 30 days instead of the default "
                                     "2 days"),
    "is_open_shared_dashboards_enabled": (False, "Enable creation of open shared dashboards"),
    "is_invite_shared_dashboards_enabled": (True, "Enable creation of invite-only shared dashboards"),
    "is_embed_shared_dashboards_enabled": (False, "Enable creation of embeddable shared dashboards"),
    "embedded_graphs_enabled": (False, "Enable creation of emeddable graphs"),
    "widget_copy_paste_public_urls": ("private", "Widget copy-paste behavior for the org."),
    "restrict_export_to_csv": (True, "Disables the ability to export Logs and APM Traces to CSV via the API and UI for "
                                     "all users of an org."),
    "audit_trail_enabled": (True, "Enables the paid features of the Audit Trail product"),
    "personal_access_token_max_ttl_seconds": (7776000, "Maximum lifetime in seconds for newly created personal access "
                                                       "tokens. Defaults to 1 year (31536000 seconds)."),
    "otr_app_keys_enabled": (True, "Controls whether one-time-read mode is enabled for application keys"),
}
LISTED = {
    "enable_domain_allowlist": (True, "domain allowlist enablement for emails to be sent"),
    "domain_allowlist": (["@example.com", "@example.org"], "domain allowlist for emails to be sent"),
    "security_contacts": (["security@example.com"], "List of emails for security event notifications of an organization"),
}


def configs(**changes):
    """The org_configs answer with these settings changed; None leaves one out."""
    found = {**{k: v for k, (v, _) in {**SECURITY, **LISTED}.items()}, **changes}
    return {"data": [
        {"id": "c1", "type": "org_configs", "attributes": {
            "name": "monitor_timezone", "description": "Time zone", "value": "UTC", "value_type": "string",
            "modified_at": ago(400)}},
        {"id": "c2", "type": "org_configs", "attributes": {
            "name": "example_setting", "description": "Example", "value": True, "value_type": "bool",
            "modified_at": ago(3)}},
        *({"id": n, "type": "org_configs", "attributes": {
            "name": n, "description": {**SECURITY, **LISTED}[n][1], "value": v, "value_type": type(v).__name__,
            "modified_at": None}}
          for n, v in found.items() if v is not None)]}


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
        CONFIGS: configs(),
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
    assert (summary["ip_allowlist_read"], summary["ip_allowlist_allows_any_address"]) == ("read", False)
    assert summary["org_configs_changed_recently"] == ["example_setting"]
    assert summary["ip_allowlist_entries_changed_recently"] == 1
    assert summary["settings_not_read"] == []
    assert summary["recommendations_by_result"] == {"meets": 2, "differs": 0, "not_judged": 2, "not_readable": 5}
    assert summary["security_settings"] == {n: v for n, (v, _) in SECURITY.items()}
    assert type(summary["security_settings"]["max_session_duration"]) is int
    assert summary["security_contacts_total"] == 1
    assert (summary["domain_allowlist_domains"], summary["domain_allowlist_read_from"]) == (1, DOMAINS[1])
    assert_summary_documented("datadog/org_security_settings", summary)


@pytest.mark.parametrize("rid", ["sso_configuration", "password_complexity", "saml_configuration",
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


@pytest.mark.parametrize("setting, newest, older, result, reason", [
    (True, None, None, "meets", "recorded an event in the last 24 hours"),
    (True, None, [], "meets", "recorded an event in the last 24 hours"),
    (True, [], None, "not_judged", "no event from the last 24 hours to show that it records"),
    (False, None, None, "differs", "false; an event older than 7 days shows that it was enabled before"),
    (False, None, [], "differs", "false; Datadog holds no event older than 7 days"),
    (False, [], [], "differs", "false; Datadog holds no event older than 7 days"),
    (False, 403, None, "differs", "false; the events were not read: Datadog refused this read (403)"),
    (True, 403, None, "not_readable", "Datadog refused this read (403)"),
    # Without the setting, no event shows that it is still on.
    (None, None, None, "not_judged", "doesn't show that it still is"),
    (None, None, [], "not_judged", "neither on nor off"),
    (None, [], None, "not_judged", "doesn't show that it still is"),
    (None, [], [], "not_judged", "neither on nor off"),
    ("false", [], [], "not_judged", "neither on nor off"),
])
def test_audit_trail_is_judged_from_its_setting_and_its_events(collect, setting, newest, older, result, reason):
    code, evidence, _ = collect({CONFIGS: configs(audit_trail_enabled=setting), AUDIT: audit(newest, older)})
    record = result_of(evidence, "enable_audit_trail")
    assert (code, record["result"]) == (1 if newest == 403 else 0, result)
    assert reason in record["reason"]
    if newest != 403:
        assert record["value"] == {"audit_trail_enabled": setting if isinstance(setting, bool) else None,
                                   "latest_event_at": NEWEST if newest is None else None,
                                   "event_older_than_7_days_at": KEPT if older is None else None}
    assert evidence["summary"]["recommendations_that_differ"] == (
        None if result == "not_readable" else ["enable_audit_trail"] if result == "differs" else [])


@pytest.mark.parametrize("setting, result, reason", [
    (False, "differs", "says nothing about people who sign in through SSO"),
    (True, "not_judged", "doesn't show that MFA is required"),
    (None, "not_readable", "Datadog didn't list this setting"),
    ("true", "not_readable", "a value of another kind"),
])
def test_mfa_enforcement_never_meets(collect, setting, result, reason):
    code, evidence, _ = collect({CONFIGS: configs(mfa_enforcement=setting)})
    record = result_of(evidence, "mfa_enforcement")
    assert (code, record["result"]) == (0, result)
    assert record["value"] is (setting if isinstance(setting, bool) else None)
    assert reason in record["reason"]
    assert evidence["summary"]["recommendations_that_differ"] == (
        None if result == "not_readable" else ["mfa_enforcement"] if setting is False else [])


@pytest.mark.parametrize("strict, result", [([True], "not_judged"), ([True, False], "differs"), ([None], "differs")])
def test_mfa_for_passwords_is_not_judged_where_everyone_has_to_use_saml(collect, strict, result):
    orgs = [{"public_id": f"o{i}", "settings": {"saml_strict_mode": {"enabled": on}}} for i, on in enumerate(strict)]
    _, evidence, _ = collect({CONFIGS: configs(mfa_enforcement=False), ORGS: {"orgs": orgs}})
    assert result_of(evidence, "mfa_enforcement")["result"] == result


@pytest.mark.parametrize("name, value", [
    ("mfa_enforcement", 0), ("audit_trail_enabled", "true"), ("max_session_duration", True),
    ("max_session_duration", 0), ("max_session_duration", -1), ("max_session_duration", 0.5),
    ("max_session_duration", float("inf")), ("personal_access_token_max_ttl_seconds", "31536000"),
    ("widget_copy_paste_public_urls", "off"), ("widget_copy_paste_public_urls", ["public"]),
])
def test_a_security_setting_with_an_odd_value_is_unknown(collect, name, value):
    code, evidence, _ = collect({CONFIGS: configs(**{name: value})})
    [row] = [r for r in evidence["data"]["security_settings"] if r["unknown_because"]]
    assert (code, evidence["summary"]["security_settings"][name]) == (0, None)
    assert (row["name"], row["value"], row["description"]) == (name, None, SECURITY[name][1])
    assert "data.org_configs has it" in row["unknown_because"]


@pytest.mark.parametrize("name", SECURITY)
def test_a_security_setting_datadog_doesnt_list_is_unknown_not_off(collect, name):
    code, evidence, _ = collect({CONFIGS: configs(**{name: None})})
    [row] = [r for r in evidence["data"]["security_settings"] if r["value"] is None]
    assert (code, evidence["summary"]["security_settings"][name]) == (0, None)
    assert (row["name"], row["unknown_because"]) == (name, "Datadog didn't list this setting")


def test_security_settings_after_a_refused_list_say_so(collect):
    code, evidence, _ = collect({CONFIGS: 403})
    rows = evidence["data"]["security_settings"]
    assert (code, len(rows), {r["value"] for r in rows}) == (1, len(SECURITY), {None})
    assert {r["unknown_because"] for r in rows} == {"Datadog refused this read (403)"}
    assert result_of(evidence, "mfa_enforcement")["reason"] == "Datadog refused this read (403)"


def test_each_security_setting_keeps_datadogs_description_and_what_it_shows(collect):
    rows = collect()[1]["data"]["security_settings"]
    assert {r["name"]: (r["value"], r["description"]) for r in rows} == SECURITY
    assert all(r["shows"] and r["unknown_because"] is None for r in rows)


@pytest.mark.parametrize("value, total", [(["a@example.com", "b@example.com"], 2), ([], 0), (None, None), ("a@b.c", None)])
def test_security_contacts_are_counted_only_from_a_list(collect, value, total):
    assert collect({CONFIGS: configs(security_contacts=value)})[1]["summary"]["security_contacts_total"] == total


@pytest.mark.parametrize("over, enabled, domains, source, missing", [
    ({}, True, 2, CONFIGS[1], False),
    ({"enable_domain_allowlist": False, "domain_allowlist": []}, False, 0, CONFIGS[1], False),
    ({"domain_allowlist": None}, True, None, CONFIGS[1], True),
    ({"domain_allowlist": [{"odd": 1}]}, True, None, CONFIGS[1], True),
    ({"enable_domain_allowlist": "on"}, None, 2, CONFIGS[1], True),
    ({"enable_domain_allowlist": None, "domain_allowlist": None}, None, None, None, True),
])
def test_the_domain_allowlist_can_come_from_the_settings_list(collect, over, enabled, domains, source, missing):
    code, evidence, _ = collect({CONFIGS: configs(**over)}, DATADOG_READ_ORG_MANAGEMENT="false")
    summary, found = evidence["summary"], evidence["data"]["domain_allowlist"]
    assert (code, summary["domain_allowlist_enabled"], summary["domain_allowlist_domains"]) == (0, enabled, domains)
    assert summary["domain_allowlist_read_from"] == source == (found and found["read_from"])
    assert ("domain_allowlist" in summary["settings_not_read"]) is missing
    assert ("the domain allowlist" in evidence["message"]) is missing


@pytest.mark.parametrize("which", ["newest", "older"])
@pytest.mark.parametrize("answer", [
    403, {"data": [], "meta": {"status": "timeout"}}, {"data": [], "meta": {"warnings": [{"code": "partial"}]}},
    {"data": [{"id": "a", "attributes": {}}]}, {"data": ["not an event"]}, [ago(0.1), "x"],
])
@pytest.mark.parametrize("setting", [True, None])
def test_an_audit_search_without_a_full_answer_is_a_failed_read(collect, which, answer, setting):
    if which == "newest" and isinstance(answer, list):
        answer = ["not a time"]
    code, evidence, _ = collect({AUDIT: audit(**{which: answer}), CONFIGS: configs(audit_trail_enabled=setting)})
    assert (code, evidence["status"]) == (1, "partial_failure")
    assert result_of(evidence, "enable_audit_trail")["result"] == "not_readable"
    assert evidence["summary"]["settings_not_read"] == ["audit_trail"]
    assert evidence["summary"]["recommendations_that_differ"] is None


@pytest.mark.parametrize("route, setting, nulls", [
    (ORGS, "organizations", ["organizations_total", "organizations_with_saml_enabled", "organizations_requiring_saml",
                             "organizations_sharing_widgets"]),
    (IP, "ip_allowlist", ["ip_allowlist_enabled", "ip_allowlist_entries", "ip_allowlist_allows_any_address",
                          "ip_allowlist_entries_changed_recently"]),
    (DOMAINS, "domain_allowlist", []),  # the settings list has it too
    (CONFIGS, "org_configs", ["org_configs_total", "org_configs_changed_recently", "security_contacts_total",
                              "recommendations_that_differ"]),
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
    assert set(summary["security_settings"].values()) == {None} if route == CONFIGS else None not in summary[
        "security_settings"].values()


CHECK = ": check the role of the key's account, and the application key's scopes if it has any."
NO_PERMISSION_LISTED = ("Datadog refused (403) /api/v2/org_configs, for which it lists no permission: check whether the "
                        "application key has scopes.")
SKIP = "To run without org_management, set read_org_management to false."


def test_a_refused_run_names_the_permissions_the_scopes_and_the_setting(collect):
    everything = dict.fromkeys((CONFIGS, ORGS, IP, DOMAINS, ROLES, AUDIT), 403)
    _, evidence, status = collect(everything)
    assert status["error"].startswith(
        "Datadog refused (403) reads that need org_management, user_access_read, audit_logs_read"
        f"{CHECK} {NO_PERMISSION_LISTED} {SKIP} Incomplete collection: ")
    assert [f["permission"] for f in evidence["metadata"]["api_failures"]] == [
        r["permission"] for r in evidence["data"]["settings_not_read"]] == [
        "none listed", *["org_management"] * 3, "user_access_read", "audit_logs_read"]

    error = collect(everything, DATADOG_READ_ORG_MANAGEMENT="false")[2]["error"]
    assert error.startswith(f"Datadog refused (403) reads that need user_access_read, audit_logs_read{CHECK} ")
    assert "org_management" not in error


@pytest.mark.parametrize("answer, expected", [(403, NO_PERMISSION_LISTED), (401, "Incomplete"), (500, "Incomplete")])
def test_only_a_403_is_read_as_a_missing_permission_or_scope(collect, answer, expected):
    _, evidence, status = collect({CONFIGS: answer})
    assert status["error"].startswith(expected) and "reads that need" not in status["error"]
    assert ("permission" in evidence["metadata"]["api_failures"][0]) is (answer == 403)


SKIPPED = ["organizations", "ip_allowlist"]


def assert_only_the_skipped_reads_are_missing(evidence, full):
    """The run says what it didn't read and why, and every other figure is the one a full read gives."""
    summary, of_skipped = evidence["summary"], ("organizations_", "ip_allowlist_")
    about = {k for k in summary if k.startswith(of_skipped)} - {"ip_allowlist_read"}
    assert (evidence["status"], evidence["metadata"]) == ("success", {"partial_failure": False, "api_failures": []})
    assert (summary["read_org_management"], summary["settings_not_read"]) == (False, SKIPPED)
    assert evidence["message"].startswith("Not read, because the read_org_management setting is false: ")
    assert "the domain allowlist" not in evidence["message"]
    assert (summary["domain_allowlist_domains"], summary["domain_allowlist_read_from"]) == (2, CONFIGS[1])
    assert {summary[k] for k in about} == {None} and len(about) == 8
    changed = {"read_org_management", "settings_not_read", "domain_allowlist_domains", "domain_allowlist_read_from",
               "ip_allowlist_read"}
    assert summary["ip_allowlist_read"] == "skipped"
    rest = {k: v for k, v in summary.items() if k not in about | changed}
    assert rest == {k: full["summary"][k] for k in rest} and None not in rest.values()
    rows = evidence["data"]["settings_not_read"]
    assert {r["reason"] for r in rows} == {"not collected: the read_org_management setting is false"}
    assert [r["changes_are_counted_in"].split(".")[1] for r in rows] == ["saml_configuration", "ip_allowlist"]
    assert "not collected" in result_of(evidence, "saml_configuration")["reason"]


def test_reads_that_need_org_management_can_be_skipped(monkeypatch, tmp_path):
    settings = {"DATADOG_MAX_ADMIN_USERS": "5"}
    _, full, _ = run(monkeypatch, tmp_path, SHORT, Datadog(routes()), **settings)
    fake = Datadog({k: v for k, v in routes().items() if k not in (ORGS, IP, DOMAINS)})  # any call to them fails
    code, evidence, status = run(monkeypatch, tmp_path, SHORT, fake, DATADOG_READ_ORG_MANAGEMENT="false", **settings)

    assert (code, status) == (0, None)
    assert "message" not in full
    assert_only_the_skipped_reads_are_missing(evidence, full)


def test_the_runner_passes_a_run_without_org_management(monkeypatch, tmp_path):
    _, full, _ = run(monkeypatch, tmp_path, SHORT, Datadog(routes()), DATADOG_MAX_ADMIN_USERS="5")
    fake = Datadog({**routes(), ORGS: 403, IP: 403, DOMAINS: 403})

    class Handler(BaseHTTPRequestHandler):
        def answer(self):
            size, url = int(self.headers.get("Content-Length") or 0), urlparse(self.path)
            found = fake(self.command, self.path, params=dict(parse_qsl(url.query)),
                         json=json.loads(self.rfile.read(size)) if size else None)
            body = json.dumps(found.json()).encode()
            self.send_response(found.status_code)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = do_POST = answer

        def log_message(self, *args):
            pass

    root, repo = tmp_path / "repo", Path(__file__).resolve().parent.parent  # a copy: no .env above it
    for part in ("fetchers/_lib", "fetchers/datadog/_shared", f"fetchers/datadog/{SHORT}", "framework/schemas"):
        shutil.copytree(repo / part, root / part, ignore=shutil.ignore_patterns("__pycache__"))
    (root / "fetchers" / "_categories").mkdir()
    shutil.copy(repo / "fetchers/_categories/datadog.yaml", root / "fetchers/_categories")
    with serving(HTTPServer(("127.0.0.1", 0), Handler)) as base_url:
        monkeypatch.setenv("DATADOG_BASE_URL", base_url)
        ran = api.run({"run": {"output_dir": str(root / "out"), "fetchers": [{
            "use": "datadog_org_security_settings",
            "secrets": {n: f"${{env:DATADOG_{n.upper()}}}" for n in ("api_key", "app_key", "base_url")},
            "config": {"read_org_management": False, "max_admin_users": 5}}]}}, root)

    envelope = json.loads((Path(ran["run_dir"]) / "datadog_org_security_settings.json").read_text())
    assert (envelope["metadata"]["status"], envelope["metadata"].get("error")) == ("success", None)
    assert {c["path"] for c in fake.calls} == {r[1] for r in (CONFIGS, ROLES, AUDIT)}
    assert_only_the_skipped_reads_are_missing(envelope["payload"], full)


def test_every_read_refused_is_an_error(collect):
    code, evidence, status = collect({r: 401 for r in routes()})
    assert (code, evidence["status"], status["code"]) == (1, "error", "auth_failed")
    assert evidence["metadata"]["partial_failure"] is False


IP_FIGURES = ["ip_allowlist_enabled", "ip_allowlist_entries", "ip_allowlist_allows_any_address",
              "ip_allowlist_entries_changed_recently"]


def error(status, body):
    return requests.exceptions.HTTPError(f"{status} Error", response=Response(status, body))


def test_a_404_for_the_ip_allowlist_means_datadog_has_none(collect, assert_summary_documented):
    full = collect()[1]
    code, evidence, status = collect({IP: 404})
    summary = evidence["summary"]

    assert (code, status, evidence["status"]) == (0, None, "success")
    assert evidence["metadata"] == {"partial_failure": False, "api_failures": []}
    assert evidence["message"].startswith("Datadog has no IP allowlist for this organization: it answered 404")
    assert summary["ip_allowlist_read"] == "none_for_this_organization"
    assert (evidence["data"]["ip_allowlist"], summary["settings_not_read"]) == (None, [])
    assert [summary[k] for k in IP_FIGURES] == [None] * 4
    rest = summary.keys() - {"ip_allowlist_read", *IP_FIGURES}
    assert {k: summary[k] for k in rest} == {k: full["summary"][k] for k in rest}
    assert_summary_documented("datadog/org_security_settings", summary)


@pytest.mark.parametrize("answer", [401, 403, 410, 500, error(404, "a proxy's page"), error(404, {}),
                                    error(404, {"errors": "text"}), requests.exceptions.ConnectionError("made up")])
def test_any_other_error_for_the_ip_allowlist_still_fails_the_run(collect, answer):
    code, evidence, _ = collect({IP: answer})
    assert (code, evidence["status"], evidence["summary"]["ip_allowlist_read"]) == (1, "partial_failure", "failed")
    assert evidence["summary"]["settings_not_read"] == ["ip_allowlist"]


@pytest.mark.parametrize("answer", [403, 404, 500])
def test_a_404_for_the_ip_allowlist_says_nothing_when_the_organization_record_was_not_read(collect, answer):
    code, evidence, _ = collect({ORGS: answer, IP: 404})
    assert (code, evidence["summary"]["ip_allowlist_read"]) == (1, "failed")
    assert evidence["summary"]["settings_not_read"] == ["organizations", "ip_allowlist"]


@pytest.mark.parametrize("route, setting", [(CONFIGS, "org_configs"), (ORGS, "organizations"), (ROLES, "roles"),
                                            (DOMAINS, "domain_allowlist"), (AUDIT, "audit_trail")])
def test_a_404_for_any_other_read_fails_the_run(collect, route, setting):
    code, evidence, _ = collect({route: 404})
    assert (code, evidence["status"], evidence["summary"]["settings_not_read"]) == (1, "partial_failure", [setting])


@pytest.mark.parametrize("route, setting", [(IP, "ip_allowlist"), (DOMAINS, "domain_allowlist")])
@pytest.mark.parametrize("body", [
    {}, {"data": None}, {"errors": ["sent with a 200"]}, {"data": {}}, {"data": {"attributes": {"enabled": True}}},
    {"data": {"attributes": {"entries": [], "domains": []}}},
])
def test_an_allowlist_without_its_content_is_a_failed_read(collect, route, setting, body):
    bare = configs(enable_domain_allowlist=None, domain_allowlist=None)
    code, evidence, _ = collect({route: body, CONFIGS: bare})
    assert (code, evidence["data"][setting], evidence["summary"]["settings_not_read"]) == (1, None, [setting])


def test_an_unreadable_network_is_not_read_as_a_narrow_one(collect):
    def answer(*entries):
        return {IP: {"data": {"attributes": {"enabled": True, "entries": [{"data": {"attributes": e}} for e in entries]}}}}

    assert collect(answer({"note": "x"}))[1]["summary"]["ip_allowlist_allows_any_address"] is None
    both = collect(answer({"note": "x"}, {"cidr_block": "0.0.0.0/0"}))[1]
    assert both["summary"]["ip_allowlist_allows_any_address"] is True
    assert both["summary"]["ip_allowlist_entries_changed_recently"] is None  # neither entry has a date


def test_a_setting_without_its_date_is_not_read_as_unchanged(collect):
    listed = configs()["data"]
    del listed[0]["attributes"]["modified_at"]
    code, evidence, _ = collect({CONFIGS: {"data": listed}})
    assert (code, evidence["summary"]["org_configs_changed_recently"]) == (0, None)
    listed[0]["attributes"]["modified_at"] = None  # null is Datadog's "never"
    assert collect({CONFIGS: {"data": listed}})[1]["summary"]["org_configs_changed_recently"] == ["example_setting"]


@pytest.mark.parametrize("route, body, setting", [
    (CONFIGS, {"data": [{"id": "c1", "attributes": {"name": "monitor_timezone"}}]}, "org_configs"),
    (CONFIGS, {"data": ["monitor_timezone"]}, "org_configs"),
    (ORGS, {"orgs": []}, "organizations"),
    (ROLES, {"data": []}, "roles"),
])
def test_an_answer_that_cant_be_whole_is_a_failed_read(collect, route, body, setting):
    code, evidence, _ = collect({route: body})
    [row] = evidence["data"]["settings_not_read"]
    assert (code, row["setting"]) == (1, setting)
    assert row["reason"] == f"this read failed: {evidence['metadata']['api_failures'][0]['message']}"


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


def test_only_named_fields_are_kept(collect):
    planted, answer = "madeupsecret", routes()
    answer[CONFIGS]["data"][0]["attributes"]["extra"] = planted
    answer[ORGS]["orgs"][0].update(extra=planted, settings={**answer[ORGS]["orgs"][0]["settings"], "extra": planted})
    answer[IP]["data"]["attributes"]["entries"][0]["data"]["attributes"]["extra"] = planted
    answer[DOMAINS]["data"]["attributes"]["extra"] = planted
    code, evidence, _ = collect(answer)
    assert (code, planted in str(evidence)) == (0, False)
