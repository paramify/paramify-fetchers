"""datadog_audit_trail: no event is never "off", a partial search is never a count, and nothing secret is kept."""

from __future__ import annotations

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
NEWEST = [event("r1", "Request", "accessed", "api", at=0.01)]


def paged(events, call, size=4):
    start = int(call["body"]["page"].get("cursor") or 0)
    after = start + size
    meta = {"status": "done", "page": {"after": str(after)} if after < len(events) else {}}
    return {"data": events[start:after], "meta": meta}


def audit(newest=NEWEST, changes=CHANGES, views=VIEWS):
    """One answer for each of the three searches: a list to page through, or a status or body to return as is."""
    def answer(call):
        query = call["body"]["filter"]["query"]
        found = newest if query == "*" else views if "redacted_value" in query else changes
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
    assert summary["events_total"] == 10
    assert summary["events_by_category"] == {
        "sign_ins": 2, "keys_and_tokens": 2, "people_and_access": 1, "organization": 1, "configuration": 2,
        "redacted_value_views": 1, "security_notifications": 1}
    assert (summary["audit_trail_setting_changes"], summary["actors_total"]) == (1, 2)
    assert "Integration" in summary["event_names_with_no_events"]
    assert "Monitor" not in summary["event_names_with_no_events"]
    assert evidence["data"]["audit_trail_setting_changes"][0]["id"] == "e5"
    assert_summary_documented("datadog/audit_trail", summary)


def test_events_are_grouped_by_type(collect):
    [row] = [r for r in collect()[1]["data"]["event_types"] if r["action"] == "login"]
    assert (row["category"], row["event"], row["count"], row["actors"]) == ("sign_ins", "Authentication", 2, 2)
    assert row["first_at"] < row["last_at"]


def test_the_searches_share_one_window_and_leave_out_reads(monkeypatch, tmp_path):
    fake = Datadog(routes())
    _, evidence, _ = run(monkeypatch, tmp_path, SHORT, fake, DATADOG_AUDIT_LOOKBACK_DAYS="7")
    filters = [c["body"]["filter"] for c in fake.calls]
    assert {f["from"] for f in filters} == {evidence["summary"]["window"]["from"]}
    assert "-@action:accessed" in filters[1]["query"] and '"Access Management"' in filters[1]["query"]
    assert [c["body"]["page"].get("cursor") for c in fake.calls[1:4]] == [None, "4", "8"]
    assert {c["body"]["page"]["limit"] for c in fake.calls[1:]} == {1000}


def test_nothing_that_can_hold_a_secret_is_kept(collect):
    leaky = event("x", "Authentication", "deleted", "api_key")
    leaky["attributes"]["attributes"]["asset"] = {"type": "api_key", "id": API_KEY_SHAPE, "name": f"old {APP_KEY_SHAPE}"}
    token = event("y", "Authentication", "deleted", "personal_access_token")
    token["attributes"]["attributes"]["asset"]["name"] = "ddpat_abc_madeup"
    code, evidence, _ = collect(changes=[*CHANGES, leaky, token])
    text = str(evidence)
    assert code == 0
    assert not [s for s in (PLANTED, API_KEY_SHAPE, APP_KEY_SHAPE, "ddpat_abc") if s in text]
    assert next(e for e in evidence["data"]["events"] if e["id"] == "x")["asset_name"] == "old <withheld>"


def test_the_fields_of_an_event(collect):
    assert set(collect()[1]["data"]["events"][0]) == {
        "id", "at", "event", "action", "asset_type", "asset_id", "asset_name", "actor_type", "actor", "actor_id",
        "client_ip", "status", "category"}


def test_no_event_at_all_is_not_read_as_off(collect):
    code, evidence, status = collect(newest=[], changes=[], views=[])
    assert (code, status, evidence["status"]) == (0, None, "partial_or_empty")
    assert (evidence["summary"]["audit_trail_recording"], evidence["summary"]["events_total"]) == (None, 0)
    assert "doesn't show that Audit Trail is off" in evidence["message"]


def test_an_old_newest_event_does_not_show_that_it_records_now(collect):
    summary = collect(newest=[event("r", "Request", "accessed", "api", at=3)])[1]["summary"]
    assert (summary["audit_trail_recording"], summary["hours_since_latest_event"]) == (None, 72.0)


@pytest.mark.parametrize("status, code", [(401, "auth_failed"), (403, "not_authorized")])
def test_a_refused_search_is_not_an_empty_one(collect, status, code):
    exit_code, evidence, status_file = collect(newest=status, changes=status, views=status)
    summary = evidence["summary"]
    assert (exit_code, evidence["status"], status_file["code"]) == (1, "error", code)
    assert (summary["events_total"], summary["audit_trail_recording"], summary["audit_trail_setting_changes"]) == (
        None, None, None)
    assert set(summary["events_by_category"].values()) == {None}


@pytest.mark.parametrize("later", [
    500, {"errors": ["sent with a 200"]},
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
    assert collect(changes=[*CHANGES[:4], CHANGES[3], *CHANGES[4:]])[1]["summary"]["events_total"] == 10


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
