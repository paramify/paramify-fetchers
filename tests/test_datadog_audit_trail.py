"""datadog_audit_trail: no event is never "off", a partial search is never a count, and nothing secret is kept."""

from __future__ import annotations

import re

import pytest

from tests.datadog_access_fake import Datadog, ago, run

SHORT = "audit_trail"
SEARCH = ("POST", "/api/v2/audit/events/search")
PLANTED = "madeupsecret"
API_KEY_SHAPE, APP_KEY_SHAPE = "0123456789abcdef" * 2, "0123456789" * 4


def event(ident, name, action, asset, actor="ada@example.com", at=1.0, **more):
    return {"type": "audit", "id": ident, "attributes": {
        "timestamp": ago(at), "message": f"message {PLANTED}", "service": "x", "tags": [PLANTED], "attributes": {
            "evt": {"name": name, "actor": {"type": "USER"}}, "action": action,
            "asset": {"type": asset, "id": f"id-{ident}", "name": f"asset {ident}", "new_value": PLANTED},
            "usr": {"id": "u-ada", "email": actor, "name": "Ada"}, "network": {"client": {"ip": "203.0.113.9"}},
            "status": "info", "http": {"method": "POST", "url_details": {"path": f"/api/v1/api_key/{PLANTED}"},
                                       "request": {"body": PLANTED}},
            "metadata": {"prev_value": PLANTED}, **more}}}


CHANGES = [
    event("e1", "Authentication", "login", "user", at=9), event("e2", "Authentication", "login", "user", "ben@example.com"),
    event("e3", "Authentication", "created", "api_key"), event("e4", "Access Management", "modified", "role"),
    event("e5", "Organization Management", "modified", "audit_logs_settings", at=5),
    event("e6", "Log Management", "deleted", "pipeline"), event("e7", "Security Notification", "notification", "api_key"),
    event("e8", "Access Management", "created", "application_key"), event("e9", "Monitor", "modified", "monitor"),
]
VIEWS = [event("v1", "Sensitive Data Scanner", "accessed", "redacted_value")]
KEY_VIEWS = [event("k1", "Authentication", "accessed", "api_key", "cat@example.com")]
KEPT = [event("o1", "Request", "accessed", "api", at=80)]
SETTING_CHANGES = [
    CHANGES[4], event("s1", "Organization Management", "modified", "saml_configuration"),
    event("s2", "Access Management", "modified", "ip_allowlist"),
    event("s3", "Access Management", "deleted", "ip_allowlist", at=2),
    event("s4", "Cloud Security Platform", "modified", "security_rule"),
    event("s5", "Sensitive Data Scanner", "deleted", "sensitive_data_scanner_scanning_group"),
]
NEWEST = [event("r1", "Request", "accessed", "api", at=0.01)]


def paged(events, call, size=4):
    start = int(call["body"]["page"].get("cursor") or 0)
    after = start + size
    meta = {"status": "done", "page": {"after": str(after)} if after < len(events) else {}}
    return {"data": events[start:after], "meta": meta}


def audit(newest=NEWEST, older=KEPT, changes=CHANGES, views=VIEWS, key_views=KEY_VIEWS,
          settings=SETTING_CHANGES):
    """One answer for each search: a list to page through, or a status or body to return as is."""
    def answer(call):
        query, until = call["body"]["filter"]["query"], call["body"]["filter"]["to"]
        found = (older if until == "now-8d" else newest) if query == "*" else settings if query[0] == "(" else \
            views if "redacted_value" in query else key_views if "@action:accessed" in query.split(" -")[0] else changes
        found = found(call) if callable(found) else found
        return paged(found, call) if isinstance(found, list) else found
    return {SEARCH: answer}


def routes():
    return audit()


@pytest.fixture
def collect(monkeypatch, tmp_path):
    return lambda env=None, **parts: run(monkeypatch, tmp_path, SHORT, Datadog(audit(**parts)), **(env or {}))


def test_a_full_read(collect, assert_summary_documented):
    code, evidence, status = collect()
    summary = evidence["summary"]

    assert (code, status, evidence["status"]) == (0, None, "success")
    assert summary["audit_trail_recording"] is True
    assert summary["event_older_than_7_days_at"] == KEPT[0]["attributes"]["timestamp"]
    assert summary["events_total"] == 11
    assert summary["events_by_category"] == {
        "sign_ins": 2, "keys_and_tokens": 2, "people_and_access": 1, "organization": 1, "configuration": 2,
        "redacted_value_views": 1, "key_views": 1, "security_notifications": 1}
    assert (summary["events_without_actor"], summary["actors_total"]) == (0, 3)
    assert summary["setting_changes"] == {
        "saml_configuration": 1, "sign_in_methods": 0, "sign_in_method_overrides": 0, "saml_role_mappings": 0,
        "user_mfa": 0, "ip_allowlist": 2, "domain_allowlist": 0, "audit_trail": 1, "sensitive_data_scanner": 1,
        "security_rules": 1}
    assert "Integration" in summary["event_names_with_no_events"]
    assert "Monitor" not in summary["event_names_with_no_events"]
    assert [(e["id"], e["setting"]) for e in evidence["data"]["setting_changes"]][-2:] == [
        ("s3", "ip_allowlist"), ("e5", "audit_trail")]
    assert_summary_documented("datadog/audit_trail", summary)


def test_events_are_grouped_by_type(collect):
    [row] = [r for r in collect()[1]["data"]["event_types"] if r["action"] == "login"]
    assert (row["category"], row["event"], row["count"], row["actors"]) == ("sign_ins", "Authentication", 2, 2)
    assert row["first_at"] < row["last_at"]


def test_the_searches_share_one_window_and_leave_out_reads(monkeypatch, tmp_path):
    fake = Datadog(routes())
    _, evidence, _ = run(monkeypatch, tmp_path, SHORT, fake, DATADOG_AUDIT_LOOKBACK_DAYS="7")
    filters = [c["body"]["filter"] for c in fake.calls]
    assert (filters[1]["from"], filters[1]["to"], fake.calls[1]["body"]["sort"]) == ("now-90d", "now-8d", "timestamp")
    assert {f["from"] for f in [filters[0], *filters[2:]]} == {evidence["summary"]["window"]["from"]}
    assert '"Access Management"' in filters[2]["query"]
    assert [c["body"]["page"].get("cursor") for c in fake.calls[2:5]] == [None, "4", "8"]
    assert {c["body"]["page"]["limit"] for c in fake.calls[2:]} == {1000}
    searches = evidence["data"]["searches"]
    assert searches[0]["leaves_out"] == ["@action:accessed", "@asset.type:logs_query"]
    assert [" -".join([s["finds"], *s["leaves_out"]]) for s in searches] == list(
        dict.fromkeys(f["query"] for f in filters[2:]))


def test_nothing_that_can_hold_a_secret_is_kept(collect):
    leaky = event("x", "Authentication", "deleted", "api_key")
    leaky["attributes"]["attributes"]["asset"] = {"type": "api_key", "id": API_KEY_SHAPE, "name": f"old {APP_KEY_SHAPE}"}
    token = event("y", "Authentication", "deleted", "personal_access_token")
    token["attributes"]["attributes"]["asset"]["name"] = "ddpat_abc_madeup"
    joined = event("z", "Authentication", "deleted", "api_key")
    joined["attributes"]["attributes"]["asset"]["name"] = f"key_{API_KEY_SHAPE}_prod svc_ddapp_madeup"
    code, evidence, _ = collect(changes=[*CHANGES, leaky, token, joined])
    text = str(evidence)
    assert code == 0
    assert not [s for s in (PLANTED, API_KEY_SHAPE, APP_KEY_SHAPE, "ddpat_abc", "ddapp_") if s in text]
    assert next(e for e in evidence["data"]["events"] if e["id"] == "x")["asset_name"] == "old <withheld>"


def test_the_fields_of_an_event(collect):
    [first] = [e for e in collect()[1]["data"]["events"] if e["id"] == "e4"]
    assert (first["actor"], first["client_ip"], first["status"]) == ("ada@example.com", "203.0.113.9", "info")
    assert set(first) == {
        "id", "at", "event", "action", "asset_type", "asset_id", "asset_name", "actor_type", "actor", "actor_id",
        "client_ip", "status", "category"}


def test_no_event_at_all_is_not_read_as_off(collect):
    code, evidence, status = collect(newest=[], older=[], changes=[], views=[], key_views=[], settings=[])
    assert (code, status, evidence["status"]) == (0, None, "partial_or_empty")
    assert (evidence["summary"]["audit_trail_recording"], evidence["summary"]["events_total"]) == (None, 0)
    assert "doesn't show that Audit Trail is off" in evidence["message"]
    assert "EVD-DD-ORG-SECURITY-SETTINGS has the setting, as audit_trail_enabled" in evidence["message"]


def test_an_old_newest_event_does_not_show_that_it_records_now(collect):
    summary = collect(newest=[event("r", "Request", "accessed", "api", at=3)])[1]["summary"]
    assert (summary["audit_trail_recording"], summary["hours_since_latest_event"]) == (None, 72.0)


@pytest.mark.parametrize("status, code", [(401, "auth_failed"), (403, "not_authorized")])
def test_a_refused_search_is_not_an_empty_one(collect, status, code):
    exit_code, evidence, status_file = collect(newest=status, older=status, changes=status, views=status,
                                               key_views=status, settings=status)
    summary = evidence["summary"]
    assert (exit_code, evidence["status"], status_file["code"]) == (1, "error", code)
    assert status_file["error"].startswith("Datadog refused (403) reads that need audit_logs_read: ") is (status == 403)
    assert (summary["events_total"], summary["audit_trail_recording"]) == (None, None)
    assert set(summary["setting_changes"].values()) == {None}
    assert set(summary["events_by_category"].values()) == {None}
    assert (summary["events_listed"], summary["event_older_than_7_days_at"]) == (None, None)
    assert {k: v for k, v in evidence["data"].items() if k != "searches"} == {
        "event_types": None, "setting_changes": None, "events": None}


@pytest.mark.parametrize("which", ["changes", "views", "key_views"])
def test_one_refused_search_is_not_an_empty_list(collect, which):
    quiet = {"changes": [], "views": [], "key_views": [], which: 403}
    code, evidence, _ = collect(**quiet)
    assert (code, evidence["data"]["events"], evidence["data"]["event_types"]) == (1, None, None)
    assert evidence["summary"]["setting_changes"]["ip_allowlist"] == 2


@pytest.mark.parametrize("settings", [
    403, {"data": SETTING_CHANGES[:1], "meta": {"status": "timeout"}},
    [event("odd", "Organization Management", "modified", "made_up_setting")],
])
def test_an_unread_settings_search_is_not_read_as_no_change(collect, settings):
    code, evidence, _ = collect(settings=settings)
    assert (code, evidence["data"]["setting_changes"]) == (1, None)
    assert set(evidence["summary"]["setting_changes"].values()) == {None}
    assert evidence["summary"]["events_total"] == 11


# Datadog's own queries: https://docs.datadoghq.com/account_management/audit_trail/events/
@pytest.mark.parametrize("name, asset, setting", [
    ("Organization Management", "saml_configuration", "saml_configuration"),
    ("Access Management", "identity_provider", "sign_in_methods"),
    ("Security Notification", "user", "sign_in_method_overrides"),
    ("Authentication", "authn_mapping", "saml_role_mappings"),
    ("Authentication", "user_mfa", "user_mfa"),
    ("Access Management", "ip_allowlist", "ip_allowlist"),
    ("Organization Management", "email_domain_allowlist", "domain_allowlist"),
    ("Organization Management", "audit_logs_settings", "audit_trail"),
    ("Sensitive Data Scanner", "sensitive_data_scanner_scanning_rule", "sensitive_data_scanner"),
    ("Sensitive Data Scanner", "sensitive_data_scanner_scanning_group", "sensitive_data_scanner"),
    ("Sensitive Data Scanner", "sensitive_data_scanner_scanning_group_list", "sensitive_data_scanner"),
    ("Sensitive Data Scanner", "sensitive_data_scanner_targeted_obfuscation", "sensitive_data_scanner"),
    ("Cloud Security Platform", "security_rule", "security_rules"),
])
def test_each_documented_setting_event_is_searched_for_and_counted(monkeypatch, tmp_path, name, asset, setting):
    fake = Datadog(audit(settings=[event("s", name, "modified", asset)]))
    code, evidence, _ = run(monkeypatch, tmp_path, SHORT, fake)
    counts = evidence["summary"]["setting_changes"]
    assert (code, counts[setting], sum(counts.values())) == (0, 1, 1)
    [query] = [q for q in (c["body"]["filter"]["query"] for c in fake.calls) if q.startswith("(")]
    [group] = [g for g in query.split("(@evt.name:")[1:] if g.startswith(f'"{name}"') and asset in re.findall(r"\w+", g)]


def test_setting_changes_are_counted_whatever_event_names_are_chosen(monkeypatch, tmp_path):
    fake = Datadog(audit(changes=[CHANGES[8]]))
    _, evidence, _ = run(monkeypatch, tmp_path, SHORT, fake, DATADOG_AUDIT_EVENT_NAMES="Monitor",
                         DATADOG_AUDIT_EVENTS_LISTED="1")
    assert evidence["summary"]["setting_changes"]["ip_allowlist"] == 2
    # One for each setting, though e5 and s1 share a category.
    assert {e["id"] for e in evidence["data"]["setting_changes"]} == {"e5", "s1", "s2", "s4", "s5"}
    [query] = {c["body"]["filter"]["query"] for c in fake.calls if c["body"]["filter"]["query"][0] == "("}
    assert query.endswith(") -@action:accessed -@action:validated")
    assert '(@evt.name:"Organization Management" @asset.type:(email_domain_allowlist))' in query


@pytest.mark.parametrize("later", [
    500, {"errors": ["sent with a 200"]}, {"data": ["not an event"]},
    {"data": [{"id": "x", "attributes": {"timestamp": ago(1), "attributes": {"action": "deleted"}}}]},
    {"data": [{"id": "x", "attributes": {"attributes": {"evt": {"name": "Monitor"}}}}]},
    {"data": CHANGES[4:], "meta": {"status": "timeout"}},
    {"data": CHANGES[4:], "meta": {"status": "done", "warnings": [{"code": "partial"}]}},
    {"data": CHANGES[4:], "meta": {"page": {"after": "4"}}},
])
def test_a_search_cut_short_gives_no_counts(collect, later):
    changes = lambda call: later if call["body"]["page"].get("cursor") else CHANGES  # noqa: E731
    code, evidence, _ = collect(changes=changes)
    summary = evidence["summary"]
    assert (code, evidence["status"]) == (1, "partial_failure")
    assert (summary["events_total"], summary["event_names_with_no_events"], summary["actors_total"]) == (None,) * 3
    assert summary["events_by_category"]["sign_ins"] is None
    assert summary["events_by_category"]["redacted_value_views"] == 1
    assert evidence["data"]["events"]


def test_a_page_refused_later_names_its_permission(collect):
    status = collect(changes=lambda call: 403 if call["body"]["page"].get("cursor") else CHANGES)[2]
    assert status["error"].startswith("Datadog refused (403) reads that need audit_logs_read: ")


def test_a_failed_view_search_leaves_the_other_counts(collect):
    code, evidence, _ = collect(views=500)
    by_category = evidence["summary"]["events_by_category"]
    assert (code, by_category["redacted_value_views"], by_category["sign_ins"]) == (1, None, 2)
    assert evidence["summary"]["events_total"] is None


def test_the_list_is_cut_by_category_and_the_counts_are_not(collect):
    many = [event(f"s{i}", "Authentication", "login", "user", at=i + 1) for i in range(20)]
    _, evidence, _ = collect({"DATADOG_AUDIT_EVENTS_LISTED": "3"}, changes=[*many, CHANGES[3]])
    listed = [e["id"] for e in evidence["data"]["events"]]
    assert [i for i in listed if i.startswith("s")] == ["s0", "s1", "s2"]
    assert "e4" in listed
    assert evidence["summary"]["events_by_category"]["sign_ins"] == 20
    assert evidence["summary"]["events_not_listed"] == 17


def test_an_event_on_two_pages_counts_once(collect):
    _, evidence, _ = collect(changes=[*CHANGES[:4], CHANGES[3], *CHANGES[4:]],
                             settings=[*SETTING_CHANGES[:4], SETTING_CHANGES[3], *SETTING_CHANGES[4:]])
    assert evidence["summary"]["events_total"] == 11
    assert evidence["summary"]["setting_changes"]["ip_allowlist"] == 2


@pytest.mark.parametrize("older", [[], 403, [event("o", "Request", "accessed", "api", at=1)]])
def test_only_an_event_past_7_days_says_the_trail_was_enabled(collect, older):
    code, evidence, _ = collect(older=older)
    assert evidence["summary"]["event_older_than_7_days_at"] is None
    assert code == (0 if older == [] else 1)


@pytest.mark.parametrize("oldest, lookback, held", [
    (80, "30", True), (12, "30", None), (None, "30", None), (12, "7", True), (89.9, "90", True), (80, "90", None)])
def test_a_window_datadog_may_not_hold_in_full_says_so(collect, oldest, lookback, held):
    older = [event("o", "Request", "accessed", "api", at=oldest)] if oldest else []
    code, evidence, _ = collect({"DATADOG_AUDIT_LOOKBACK_DAYS": lookback}, older=older, settings=[])
    assert (code, evidence["summary"]["events_held_for_whole_window"]) == (0, held)
    assert evidence["summary"]["setting_changes"]["audit_trail"] == 0


@pytest.mark.parametrize("names, unsearched", [
    ("Monitor", ["sign_ins", "keys_and_tokens", "people_and_access", "organization", "security_notifications"]),
    ("authentication", ["organization", "security_notifications", "configuration"]),
])
def test_a_category_nobody_searched_has_no_count(collect, names, unsearched):
    changes = [CHANGES[8]] if names == "Monitor" else CHANGES[:3]
    _, evidence, _ = collect({"DATADOG_AUDIT_EVENT_NAMES": names}, changes=changes)
    assert [k for k, v in evidence["summary"]["events_by_category"].items() if v is None] == unsearched
    assert evidence["summary"]["event_names_with_no_events"] == []


@pytest.mark.parametrize("field", ["action", "asset"])
def test_an_event_that_cant_be_placed_leaves_its_categories_unknown(collect, field):
    odd = event("odd", "Authentication", "created", "api_key")
    del odd["attributes"]["attributes"][field]
    by_category = collect(changes=[*CHANGES, odd])[1]["summary"]["events_by_category"]
    assert [k for k, v in by_category.items() if v is None] == ["sign_ins", "keys_and_tokens", "people_and_access"]


def test_events_that_name_nobody_are_not_read_as_no_actor(collect):
    def nameless(found):
        return {**found, "attributes": {**found["attributes"], "attributes": {
            k: v for k, v in found["attributes"]["attributes"].items() if k != "usr"}}}

    some = collect(changes=[nameless(CHANGES[0]), *CHANGES[1:]])[1]["summary"]
    assert (some["events_without_actor"], some["actors_total"]) == (1, 3)
    none = collect(changes=[nameless(c) for c in CHANGES], views=[], key_views=[])[1]["summary"]
    assert (none["events_without_actor"], none["actors_total"]) == (9, None)


def test_dotted_attribute_names_are_read_too(collect):
    flat = event("f", "x", "x", "x")
    flat["attributes"]["attributes"] = {"evt.name": "Monitor", "action": "deleted", "asset.type": "monitor",
                                        "usr.email": "cat@example.com"}
    [found] = [e for e in collect(changes=[flat])[1]["data"]["events"] if e["id"] == "f"]
    assert (found["event"], found["asset_type"], found["actor"]) == ("Monitor", "monitor", "cat@example.com")


@pytest.mark.parametrize("env", [{"DATADOG_AUDIT_EVENT_NAMES": 'Monitor" OR "x'}, {"DATADOG_AUDIT_LOOKBACK_DAYS": "91"}])
def test_a_bad_setting_fails_before_any_search(monkeypatch, tmp_path, env):
    fake = Datadog({})
    code, _, status = run(monkeypatch, tmp_path, SHORT, fake, **env)
    assert (code, status["code"], fake.calls) == (1, "bad_config", [])
