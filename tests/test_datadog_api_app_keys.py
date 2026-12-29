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
              app_key("a2", "alice", ago(200), None, scopes=None), app_key("a3", "alice", ago(20), ago(1), scopes=None)],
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
    assert summary["access_tokens_by_type"] == {"personal": 1, "service": 1, "other": 0}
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
              "unused", "owner", "orphaned", "on_approved_list"}
    assert set(evidence["data"]["api_keys"][0]) == common | {"category", "modified_at", "remote_config_read_enabled"}
    assert set(evidence["data"]["application_keys"][0]) == common | {"scopes", "has_all_owner_rights"}
    assert set(evidence["data"]["access_tokens"][0]) == common | {"type", "scopes", "expires_at", "never_expires",
                                                                  "leaked"}


def test_no_scopes_means_every_right_of_the_owner(collect):
    keys = by_id(collect({APP: [app_key("none", "alice", ago(9), None), app_key("null", "alice", ago(9), None, scopes=None),
                                app_key("empty", "alice", ago(9), None, scopes=[]),
                                app_key("one", "alice", ago(9), None, scopes=["x"])]})[1], "application_keys")
    assert {k: v["has_all_owner_rights"] for k, v in keys.items()} == {"none": None, "null": True, "empty": True,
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


def test_a_refused_run_names_every_permission(collect):
    _, evidence, status = collect(dict.fromkeys((API, APP, TOKENS, USERS), 403))
    assert (status["code"], [f["permission"] for f in evidence["metadata"]["api_failures"]]) == (
        "not_authorized", ["api_keys_read", "org_app_keys_read", "org_app_keys_read", "user_access_read"])
    assert status["error"].startswith(
        "Datadog refused (403) reads that need api_keys_read, org_app_keys_read, user_access_read: check the role of "
        "the key's account, and the application key's scopes if it has any. Incomplete collection: ")


@pytest.mark.parametrize("answer", [403, 404, 500, {"data": None}])
def test_tokens_are_not_counted_when_only_the_callers_own_may_be_listed(collect, answer):
    _, evidence, _ = collect({APP: answer})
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


def without(items, field=None):
    """The records without one attribute, or without their relationships."""
    for item in items:
        if field:
            item["attributes"].pop(field, None)
        else:
            del item["relationships"]
    return items


@pytest.mark.parametrize("route, prefix", [(API, "api_keys"), (APP, "application_keys"), (TOKENS, "access_tokens")])
def test_a_key_without_its_owner_passes_and_is_counted(collect, route, prefix):
    code, evidence, _ = collect({route: without(routes()[route])})
    summary = evidence["summary"]
    assert (code, evidence["status"]) == (0, "success")
    assert summary[f"{prefix}_owner_not_given"] == len(evidence["data"][prefix])
    assert (summary[f"{prefix}_orphaned"], summary[f"{prefix}_by_owner_state"]) == (None, None)
    assert summary[f"{prefix}_total"] == len(evidence["data"][prefix])
    assert {(r["owner"]["state"], r["orphaned"]) for r in evidence["data"][prefix]} == {(None, None)}


def test_one_key_without_its_owner_leaves_only_the_owner_figures_unknown(collect):
    keys = routes()[API]
    del keys[0]["relationships"]["created_by"]
    code, evidence, _ = collect({API: keys})
    summary = evidence["summary"]
    assert (code, summary["api_keys_owner_not_given"], summary["api_keys_total"]) == (0, 1, 4)
    assert (summary["api_keys_orphaned"], summary["api_keys_by_owner_state"]) == (None, None)
    assert (summary["application_keys_owner_not_given"], summary["application_keys_orphaned"]) == (0, 0)


@pytest.mark.parametrize("users", [403, {"data": None}])
def test_an_unread_user_list_is_not_counted_as_owners_not_given(collect, users):
    assert collect({USERS: users})[1]["summary"]["api_keys_owner_not_given"] == 0


@pytest.mark.parametrize("route, field, prefix, unknown", [
    (API, "date_last_used", "api_keys", 4), (APP, "last_used_at", "application_keys", 3),
    (TOKENS, "last_used_at", "access_tokens", 2)])
def test_a_missing_last_use_is_unknown_not_unused(collect, route, field, prefix, unknown):
    summary = collect({route: without(routes()[route], field)})[1]["summary"]
    assert (summary[f"{prefix}_unused"], summary[f"{prefix}_use_unknown"]) == (0, unknown)


@pytest.mark.parametrize("route, field, figure", [
    (TOKENS, "expires_at", "access_tokens_that_never_expire"),
    (APP, "scopes", "application_keys_with_all_owner_rights"),
    (USERS, "service_account", "application_keys_owned_by_service_accounts"),
])
def test_a_missing_field_leaves_its_figure_unknown(collect, route, field, figure):
    assert collect({route: without(routes()[route], field)})[1]["summary"][figure] is None


def test_an_owner_whose_state_is_missing_is_not_active(collect):
    people = without(without(routes()[USERS], "status"), "disabled")
    _, evidence, _ = collect({USERS: people})
    assert by_id(evidence, "api_keys")["k1"]["owner"]["state"] is None
    assert evidence["summary"]["api_keys_orphaned"] is None


@pytest.mark.parametrize("name", ["agent 0123456789abcdef0123456789abcdef", "key_0123456789ABCDEF0123456789abcdef_prod",
                                  "cafe0123456789abcdef0123456789abcdef", "svc_ddapp_madeup", "ddpat_madeup"])
def test_a_key_value_typed_into_a_name_is_withheld(collect, name):
    keys = [api_key("k", "alice", ago(1), None)], [app_key("a", "alice", ago(1), None)]
    for [item] in keys:
        item["attributes"]["name"] = name
    _, evidence, _ = collect({API: keys[0], APP: keys[1]})
    assert "0123456789abcdef" not in str(evidence).lower() and "madeup" not in str(evidence)
    assert "<withheld>" in evidence["data"]["api_keys"][0]["name"]


@pytest.mark.parametrize("route", [API, USERS])
def test_a_list_that_is_never_empty_is_a_failed_read_when_it_is(collect, route):
    code, evidence, _ = collect({route: []})
    assert (code, evidence["summary"]["api_keys_orphaned"]) == (1, None)


def test_a_new_kind_of_token_shows(collect):
    kinds = [token("t", "alice", "made_up_tokens", None)]
    assert collect({TOKENS: kinds})[1]["summary"]["access_tokens_by_type"] == {"personal": 0, "service": 0, "other": 1}


KINDS = ("api_keys", "application_keys", "access_tokens")


def not_approved(evidence):
    return [evidence["summary"][f"{kind}_not_approved"] for kind in KINDS]


@pytest.mark.parametrize("env", [{}, {"DATADOG_APPROVED_KEYS": " , "}])
def test_without_an_approved_list_no_key_is_judged(collect, env):
    code, evidence, _ = collect({TOKENS: []}, **env)  # no token at all is not "0 not approved" either
    summary, data = evidence["summary"], evidence["data"]
    assert (code, not_approved(evidence), data["keys_not_approved"]) == (0, [None] * 3, None)
    assert {summary[k] for k in summary if k.startswith("approved_keys")} == {None}
    assert data["keys_each_approved_entry_covers"] is None
    assert {r["on_approved_list"] for r in data["api_keys"]} == {None}


def test_an_approved_list_names_the_keys_that_are_not_on_it(collect):
    code, evidence, _ = collect(DATADOG_APPROVED_KEYS="key k1, K2,app a1 ,app a2,a3, token t1, gone")
    assert (code, not_approved(evidence)) == (0, [2, 0, 1])
    assert evidence["data"]["keys_not_approved"] == [
        {"kind": "api_keys", "name": "key k3", "id": "k3"}, {"kind": "api_keys", "name": "key k4", "id": "k4"},
        {"kind": "access_tokens", "name": "token t2", "id": "t2"}]
    assert evidence["summary"]["approved_keys_not_found"] == ["gone"]
    assert evidence["summary"]["approved_keys_covering_several"] == []


def test_a_name_covers_every_key_that_has_it_and_says_how_many(collect):
    twins = [api_key("k1", "alice", ago(1), None), api_key("k2", "alice", ago(1), None)]
    app = app_key("a1", "alice", ago(1), None)
    for item in (*twins, app):
        item["attributes"]["name"] = "ci"
    over = {API: twins, APP: [app], TOKENS: []}
    _, evidence, _ = collect(over, DATADOG_APPROVED_KEYS="ci")
    assert not_approved(evidence) == [0, 0, 0]
    assert evidence["data"]["keys_each_approved_entry_covers"] == [
        {"entry": "ci", "api_keys": 2, "application_keys": 1, "access_tokens": 0}]
    assert evidence["summary"]["approved_keys_covering_several"] == ["ci"]
    _, evidence, _ = collect(over, DATADOG_APPROVED_KEYS="k1")
    assert [k["id"] for k in evidence["data"]["keys_not_approved"]] == ["k2", "a1"]


def test_a_name_must_match_exactly_and_an_id_covers_a_name_with_a_comma(collect):
    odd = api_key("k9", "alice", ago(1), None)
    odd["attributes"]["name"] = "ci, west"
    over = {API: [odd, api_key("k1", "alice", ago(1), None)], APP: [], TOKENS: []}
    assert not_approved(collect(over, DATADOG_APPROVED_KEYS="ci, west,KEY K1")[1])[0] == 2
    assert not_approved(collect(over, DATADOG_APPROVED_KEYS="k9")[1])[0] == 1


@pytest.mark.parametrize("value", ["0123456789abcdef" * 2, "0123456789" * 4, "old_" + "0123456789ABCDEF" * 2,
                                   "ddapp_madeupvalue", "ddpat_madeup_value", "my ddsat_madeupvalue"])
def test_a_key_value_in_the_approved_list_is_refused_and_not_repeated(monkeypatch, tmp_path, caplog, capfd, value):
    fake = Datadog({})
    code, evidence, status = run(monkeypatch, tmp_path, SHORT, fake, DATADOG_APPROVED_KEYS=f"key k1,{value}")
    assert (code, status["code"], fake.calls) == (1, "bad_config", [])
    assert status["error"] == "entry 2 of DATADOG_APPROVED_KEYS looks like a key's value; use the key's name or id"
    written = str(evidence) + str(status) + caplog.text + "".join(capfd.readouterr())
    assert value not in written and "madeup" not in written


@pytest.mark.parametrize("route, nulls", [(API, [0]), (APP, [1, 2]), (TOKENS, [2])])
def test_an_unread_key_list_is_not_judged(collect, route, nulls):
    code, evidence, _ = collect({route: 403}, DATADOG_APPROVED_KEYS="key k1,gone")
    assert code == 1
    assert [i for i, v in enumerate(not_approved(evidence)) if v is None] == nulls
    assert evidence["data"]["keys_not_approved"] is None
    assert evidence["summary"]["approved_keys"] == ["key k1", "gone"]
    assert (evidence["summary"]["approved_keys_not_found"], evidence["summary"]["approved_keys_covering_several"]) == (
        None, None)
    row = evidence["data"]["keys_each_approved_entry_covers"][0]
    assert [i for i, kind in enumerate(KINDS) if row[kind] is None] == nulls
