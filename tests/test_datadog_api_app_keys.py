"""datadog_api_app_keys: no key value is ever asked for or written, and unknown is never read as fine."""

from __future__ import annotations

import pytest

from tests.datadog_access_fake import Datadog, ago, rel, rel_one, run

SHORT = "api_app_keys"
API, APP = ("GET", "/api/v2/api_keys"), ("GET", "/api/v2/application_keys")
TOKENS, USERS = ("GET", "/api/v2/personal_access_tokens"), ("GET", "/api/v2/users")
PLANTED = "madeupsecret"


def user(ident, status="Active", service=False):
    return {"type": "users", "id": ident, "attributes": {
        "name": f"Name {ident}", "email": f"{ident}@example.com", "status": status, "disabled": status == "Disabled",
        "service_account": service}, "relationships": {"roles": rel("roles", "r1")}}


def api_key(ident, creator, created, used):
    return {"type": "api_keys", "id": ident, "attributes": {
        "name": f"key {ident}", "category": "", "created_at": created, "modified_at": created, "date_last_used": used,
        "last4": f"{PLANTED}1", "key": f"{PLANTED}2", "remote_config_read_enabled": True},
        "relationships": {"created_by": rel_one("users", creator)}}


def app_key(ident, owner, created, used, **attrs):
    return {"type": "application_keys", "id": ident, "attributes": {
        "name": f"app {ident}", "created_at": created, "last_used_at": used, "last4": f"{PLANTED}3",
        "key": f"{PLANTED}4", **attrs}, "relationships": {"owned_by": rel_one("users", owner)}}


def token(ident, owner, kind, expires, leak=None):
    return {"type": kind, "id": ident, "attributes": {
        "name": f"token {ident}", "created_at": ago(10), "last_used_at": ago(1), "expires_at": expires,
        "public_portion": f"{PLANTED}5", "scopes": ["dashboards_read"]},
        "relationships": {"owned_by": rel_one("users", owner), "leak_information": rel_one("leaked_keys", leak)}}


def routes(over=None):
    return {
        API: [api_key("k1", "alice", ago(400), ago(2)), api_key("k2", "bob", ago(50), None),
              api_key("k3", "ghost", ago(5), None), api_key("k4", None, ago(100), ago(40))],
        APP: [app_key("a1", "svc", ago(20), ago(1), scopes=["monitors_read"]),
              app_key("a2", "alice", ago(200), None, scopes=None), app_key("a3", "alice", ago(20), ago(1))],
        TOKENS: [token("t1", "alice", "personal_access_tokens", ago(-90)),
                 token("t2", "svc", "service_access_tokens", None, leak="leak1")],
        USERS: [user("alice"), user("bob", "Disabled"), user("svc", service=True), user("new", "Pending")],
        **(over or {}),
    }


@pytest.fixture
def collect(monkeypatch, tmp_path):
    return lambda over=None, **env: run(monkeypatch, tmp_path, SHORT, Datadog(routes(over)), **env)


def by_id(evidence, kind):
    return {r["id"]: r for r in evidence["data"][kind]}


def test_a_full_read(collect, assert_summary_documented):
    code, evidence, status = collect()
    summary = evidence["summary"]

    assert (code, status, evidence["status"]) == (0, None, "success")
    assert summary["api_keys_by_owner_state"] == {"active": 1, "pending": 0, "disabled": 1, "not_found": 1, "none": 1}
    assert (summary["api_keys_total"], summary["api_keys_orphaned"]) == (4, 2)
    assert (summary["api_keys_older_than_max_age"], summary["api_keys_unused"]) == (2, 2)
    assert summary["application_keys_with_all_owner_rights"] == 2
    assert summary["application_keys_owned_by_service_accounts"] == 1
    assert summary["access_tokens_by_type"] == {"personal": 1, "service": 1}
    assert (summary["access_tokens_that_never_expire"], summary["access_tokens_leaked"]) == (1, 1)
    assert_summary_documented("datadog/api_app_keys", summary)


def test_only_the_list_routes_are_called(monkeypatch, tmp_path):
    fake = Datadog(routes())
    run(monkeypatch, tmp_path, SHORT, fake)
    assert {(c["method"], c["path"]) for c in fake.calls} == {API, APP, TOKENS, USERS}


def test_no_part_of_a_key_value_is_written(collect):
    assert PLANTED not in str(collect()[1])


def test_the_list_fields_of_each_record(collect):
    _, evidence, _ = collect()
    common = {"id", "name", "created_at", "age_days", "older_than_max_age", "last_used_at", "days_since_last_use",
              "unused", "owner", "orphaned"}
    assert set(evidence["data"]["api_keys"][0]) == common | {"category", "modified_at", "remote_config_read_enabled"}
    assert set(evidence["data"]["application_keys"][0]) == common | {"scopes", "has_all_owner_rights"}
    assert set(evidence["data"]["access_tokens"][0]) == common | {"type", "scopes", "expires_at", "never_expires",
                                                                  "leaked"}


def test_no_scopes_means_every_right_of_the_owner(collect):
    keys = by_id(collect({APP: [app_key("none", "alice", ago(9), None), app_key("null", "alice", ago(9), None, scopes=None),
                                app_key("empty", "alice", ago(9), None, scopes=[]),
                                app_key("one", "alice", ago(9), None, scopes=["x"])]})[1], "application_keys")
    assert {k: v["has_all_owner_rights"] for k, v in keys.items()} == {"none": True, "null": True, "empty": True,
                                                                       "one": False}


@pytest.mark.parametrize("limit, created, used, unused", [
    ("30", 50, None, True),      # nothing in Datadog's 30 days
    ("30", 5, None, False),      # too new to be unused for 30 days
    ("30", 50, 31, True),
    ("30", 50, 3, False),
    ("60", 90, None, None),      # Datadog shows 30 days, so 60 can't be told
    ("60", 50, None, False),
    ("60", 90, 61, True),
])
def test_unused_says_unknown_past_what_datadog_shows(collect, limit, created, used, unused):
    key = api_key("k", "alice", ago(created), ago(used) if used else None)
    _, evidence, _ = collect({API: [key]}, DATADOG_KEY_UNUSED_DAYS=limit)
    assert evidence["data"]["api_keys"][0]["unused"] is unused
    assert evidence["summary"]["api_keys_unused"] == (1 if unused else 0)
    assert evidence["summary"]["api_keys_use_unknown"] == (1 if unused is None else 0)


@pytest.mark.parametrize("route, prefix", [(API, "api_keys"), (APP, "application_keys"), (TOKENS, "access_tokens")])
def test_a_refused_list_gives_null_counts_and_fails_the_run(collect, route, prefix):
    code, evidence, status = collect({route: 403})
    assert (code, status["code"], evidence["data"][prefix]) == (1, "partial_failure", None)
    assert {v for k, v in evidence["summary"].items() if k.startswith(prefix)} == {None}


def test_tokens_are_not_counted_when_only_the_callers_own_may_be_listed(collect):
    _, evidence, _ = collect({APP: 403})
    assert evidence["summary"]["access_tokens_total"] is None
    assert evidence["summary"]["api_keys_total"] == 4


@pytest.mark.parametrize("users", [403, {"data": None}, {"errors": ["sent with a 200"]}])
def test_an_unread_user_list_never_makes_an_owner_gone(collect, users):
    code, evidence, _ = collect({USERS: users})
    summary = evidence["summary"]
    assert code == 1
    assert {k["owner"]["state"] for k in evidence["data"]["api_keys"]} == {None, "none"}
    assert (summary["api_keys_by_owner_state"], summary["api_keys_orphaned"]) == (None, None)
    assert summary["application_keys_owned_by_service_accounts"] is None
    assert summary["api_keys_total"] == 4


def test_a_user_list_cut_short_never_makes_an_owner_gone(collect):
    people = [user(f"u{i}") for i in range(100)]

    def page(call):
        return {"data": people} if call["params"]["page[number]"] == 0 else 500

    code, evidence, _ = collect({USERS: page})
    assert (code, evidence["summary"]["api_keys_orphaned"]) == (1, None)


def test_keys_are_read_past_the_first_page_and_counted_once(collect):
    keys = [api_key(f"k{i}", "alice", ago(1), None) for i in range(230)]
    _, evidence, _ = collect({API: keys})
    assert evidence["summary"]["api_keys_total"] == 230


def test_a_token_with_no_leak_answer_is_unknown(collect):
    quiet = token("t", "alice", "personal_access_tokens", None)
    del quiet["relationships"]["leak_information"]
    assert collect({TOKENS: [quiet]})[1]["summary"]["access_tokens_leaked"] is None


def test_an_organization_with_no_tokens_is_a_normal_answer(collect):
    code, evidence, _ = collect({TOKENS: []})
    assert (code, evidence["summary"]["access_tokens_total"]) == (0, 0)
