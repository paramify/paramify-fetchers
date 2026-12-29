"""datadog_users_roles: privilege comes from permission names, and an unread list never hides someone."""

from __future__ import annotations

import pytest

from tests.datadog_access_fake import Datadog, ago, rel, rel_one, run

SHORT = "users_roles"
USERS, ROLES = ("GET", "/api/v2/users"), ("GET", "/api/v2/roles")
PERMISSIONS, MAPPINGS = ("GET", "/api/v2/permissions"), ("GET", "/api/v2/authn_mappings")


def user(ident, *roles, status="Active", service=False, mfa=False, login=1.0, email=None):
    return {"type": "users", "id": ident, "attributes": {
        "name": f"Name {ident}", "email": email or f"{ident}@example.com", "handle": f"{ident}-handle",
        "status": status, "disabled": status == "Disabled", "service_account": service, "mfa_enabled": mfa,
        "verified": True, "created_at": ago(300), "modified_at": ago(100),
        "last_login_time": ago(login) if login else None}, "relationships": {"roles": rel("roles", *roles)}}


def role(ident, name, *permissions, modified=200.0):
    return {"type": "roles", "id": ident, "attributes": {
        "name": name, "user_count": 1, "created_at": ago(500), "modified_at": ago(modified)},
        "relationships": {"permissions": rel("permissions", *permissions)}}


def permission(ident, name, *aliases):
    return {"type": "permissions", "id": ident, "attributes": {"name": name, "name_aliases": list(aliases)}}


def mapping(ident, role_id):
    return {"type": "authn_mappings", "id": ident, "attributes": {
        "attribute_key": "member-of", "attribute_value": f"group-{ident}", "created_at": ago(60),
        "modified_at": ago(4)}, "relationships": {"role": rel_one("roles", role_id)}}


def routes(over=None):
    return {
        USERS: [user("ada", "admin", mfa=True), user("ben", "standard", login=120), user("cat", "quiet"),
                user("dan", "admin", status="Disabled"), user("eve", "standard", status="Pending", login=None),
                user("bot", "keys", service=True, login=None), user("fay", "standard", login=None)],
        ROLES: [role("admin", "Datadog Admin Role", "p1", "p2", "p3"), role("standard", "Datadog Standard Role", "p3"),
                role("quiet", "Read helpers", "p1", modified=3), role("keys", "Admin-sounding name", "p3"),
                role("empty", "Nobody", "p3")],
        PERMISSIONS: {"data": [permission("p1", "org_management"), permission("p2", "user_access_manage"),
                               permission("p3", "dashboards_read")]},
        MAPPINGS: [mapping("m1", "admin"), mapping("m2", "standard")],
        **(over or {}),
    }


@pytest.fixture
def collect(monkeypatch, tmp_path):
    return lambda over=None, **env: run(monkeypatch, tmp_path, SHORT, Datadog(routes(over)), **env)


def users_of(evidence):
    return {u["id"]: u for u in evidence["data"]["users"]}


def test_a_full_read(collect, assert_summary_documented):
    code, evidence, status = collect()
    summary = evidence["summary"]

    assert (code, status, evidence["status"]) == (0, None, "success")
    assert summary["users_by_state"] == {"active": 4, "pending": 1, "disabled": 1}
    assert summary["service_accounts_enabled"] == 1
    assert (summary["active_users_inactive"], summary["active_users_never_signed_in"]) == (2, 1)
    assert (summary["active_users_with_mfa"], summary["active_users_without_mfa"]) == (1, 3)
    assert (summary["roles_total"], summary["custom_roles"], summary["roles_without_members"]) == (5, 3, ["Nobody"])
    assert summary["roles_changed_recently"] == 1
    assert (summary["saml_role_mappings"], summary["saml_mappings_to_privileged_roles"]) == (2, 1)
    assert_summary_documented("datadog/users_roles", summary)


def test_privilege_follows_permissions_not_role_names(collect):
    _, evidence, _ = collect()
    assert evidence["summary"]["privileged_roles"] == ["Datadog Admin Role", "Read helpers"]
    assert {k for k, u in users_of(evidence).items() if u["privileged"]} == {"ada", "cat", "dan"}
    assert evidence["summary"]["privileged_users"] == 2  # dan is disabled
    assert users_of(evidence)["cat"]["privileged_permissions"] == ["org_management"]


def test_a_permission_alias_counts(collect):
    names = {"data": [permission("p1", "renamed", "org_management"), permission("p2", "x"), permission("p3", "y")]}
    assert collect({PERMISSIONS: names})[1]["summary"]["privileged_roles"] == ["Datadog Admin Role", "Read helpers"]


def test_the_rule_can_be_replaced(collect):
    _, evidence, _ = collect(DATADOG_PRIVILEGED_PERMISSIONS="dashboards_read, not_a_permission")
    assert evidence["summary"]["privileged_permission_rule"] == ["dashboards_read", "not_a_permission"]
    assert evidence["summary"]["privileged_permissions_not_in_datadog"] == ["not_a_permission"]
    assert "Read helpers" not in evidence["summary"]["privileged_roles"]


def test_without_an_approved_list_nobody_is_judged(collect):
    _, evidence, _ = collect()
    assert evidence["summary"]["privileged_not_approved"] is None
    assert {u["on_approved_list"] for u in evidence["data"]["users"]} == {None}


def test_an_approved_list_names_who_is_not_on_it(collect):
    _, evidence, _ = collect(DATADOG_APPROVED_PRIVILEGED_USERS="ADA@example.com, gone@example.com")
    assert evidence["summary"]["privileged_not_approved"] == ["cat@example.com"]
    assert evidence["summary"]["approved_users_not_found"] == ["gone@example.com"]


def test_a_service_account_is_not_approved_by_a_shared_email(collect):
    people = [user("ada", "admin"), user("bot", "admin", service=True, email="ada@example.com")]
    _, evidence, _ = collect({USERS: people}, DATADOG_APPROVED_PRIVILEGED_USERS="ada@example.com")
    assert evidence["summary"]["privileged_not_approved"] == ["bot-handle"]
    assert evidence["data"]["roles"][0]["members"] == ["ada@example.com", "bot-handle"]
    people[1]["attributes"]["handle"] = "ada@example.com"  # a handle that is the shared email names nobody
    _, evidence, _ = collect({USERS: people}, DATADOG_APPROVED_PRIVILEGED_USERS="cat@example.com")
    assert evidence["summary"]["privileged_not_approved"] == ["ada@example.com", "bot"]
    _, evidence, _ = collect({USERS: people}, DATADOG_APPROVED_PRIVILEGED_USERS="ada@example.com,bot")
    assert evidence["summary"]["privileged_not_approved"] == []


def test_a_permission_with_no_name_leaves_the_role_unknown(collect):
    _, evidence, _ = collect({PERMISSIONS: {"data": [permission("p1", "org_management")]}})
    roles = {r["id"]: r for r in evidence["data"]["roles"]}
    assert (roles["admin"]["privileged"], roles["standard"]["privileged"]) == (True, None)
    assert (roles["standard"]["permissions_unnamed"], roles["standard"]["privileged_permissions"]) == (1, None)
    assert (evidence["summary"]["privileged_roles"], evidence["summary"]["privileged_users"]) == (None, None)


PRIVILEGE = ["privileged_roles", "privileged_users", "privileged_service_accounts", "privileged_not_approved",
             "saml_mappings_to_privileged_roles"]


@pytest.mark.parametrize("route, nulls", [
    (PERMISSIONS, [*PRIVILEGE, "privileged_permissions_not_in_datadog"]),
    (ROLES, [*PRIVILEGE, "roles_total", "custom_roles", "roles_without_members", "admin_role_members",
             "roles_changed_recently"]),
    (USERS, ["users_by_state", "service_accounts_enabled", "active_users_inactive", "active_users_never_signed_in",
             "active_users_with_mfa", "active_users_without_mfa", "roles_without_members", "privileged_users",
             "privileged_service_accounts", "privileged_not_approved", "admin_role_members",
             "approved_users_not_found"]),
    (MAPPINGS, ["saml_role_mappings", "saml_mappings_to_privileged_roles", "saml_mappings_changed_recently"]),
])
@pytest.mark.parametrize("answer", [403, {"data": None}])
def test_a_failed_read_nulls_what_depends_on_it(collect, route, nulls, answer):
    code, evidence, status = collect({route: answer}, DATADOG_APPROVED_PRIVILEGED_USERS="ada@example.com")
    assert (code, status["code"], evidence["status"]) == (1, "partial_failure", "partial_failure")
    assert {k for k, v in evidence["summary"].items() if v is None} == set(nulls)


def test_a_user_list_cut_short_gives_no_counts(collect):
    people = [user(f"u{i}", "standard") for i in range(100)]
    code, evidence, _ = collect({USERS: lambda c: {"data": people} if c["params"]["page[number]"] == 0 else 500})
    assert (code, evidence["summary"]["privileged_users"], evidence["summary"]["roles_without_members"]) == (1, None, None)
    assert len(evidence["data"]["users"]) == 100


def test_an_account_without_its_role_list_is_a_failed_read(collect):
    broken = user("zed")
    del broken["relationships"]
    code, evidence, _ = collect({USERS: [user("ada", "admin"), broken]})
    assert (code, evidence["summary"]["privileged_users"], evidence["summary"]["admin_role_members"]) == (1, None, None)
    assert users_of(evidence)["zed"]["privileged"] is None


def test_a_role_without_its_permission_list_is_a_failed_read(collect):
    broken = role("odd", "Odd")
    del broken["relationships"]
    code, evidence, _ = collect({ROLES: [role("admin", "Datadog Admin Role", "p1"), broken]})
    assert (code, evidence["summary"]["privileged_roles"]) == (1, None)


def test_a_missing_mfa_flag_is_unknown_not_off(collect):
    quiet = user("ada", "admin")
    del quiet["attributes"]["mfa_enabled"]
    summary = collect({USERS: [quiet]})[1]["summary"]
    assert (summary["active_users_with_mfa"], summary["active_users_without_mfa"]) == (None, None)


def without(items, *fields):
    for item in items:
        for field in fields:
            item["attributes"].pop(field, None)
    return items


@pytest.mark.parametrize("field, nulls", [
    ("last_login_time", ["active_users_inactive", "active_users_never_signed_in"]),
    ("service_account", ["users_by_state", "service_accounts_enabled", "active_users_inactive",
                         "active_users_never_signed_in", "active_users_with_mfa", "active_users_without_mfa",
                         "privileged_users", "privileged_service_accounts"]),
])
def test_a_missing_field_is_unknown_not_never(collect, field, nulls):
    code, evidence, _ = collect({USERS: without(routes()[USERS], field)},
                                DATADOG_APPROVED_PRIVILEGED_USERS="ada@example.com")
    assert code == 0
    assert {k for k, v in evidence["summary"].items() if v is None} == set(nulls)


@pytest.mark.parametrize("field", ["created_at", "modified_at"])
def test_a_missing_date_is_not_read_as_unchanged(collect, field):
    roles = without([role("admin", "Datadog Admin Role", "p1")], field)
    mappings = [mapping("m1", "admin")]
    mappings[0]["attributes"].update(created_at=ago(60), modified_at=ago(60))
    _, evidence, _ = collect({ROLES: roles, MAPPINGS: without(mappings, field)})
    assert (evidence["summary"]["roles_changed_recently"], evidence["summary"]["saml_mappings_changed_recently"]) == (
        None, None)


def test_a_null_last_sign_in_means_never(collect):
    [fay] = [u for u in collect()[1]["data"]["users"] if u["id"] == "fay"]
    assert (fay["never_signed_in"], fay["inactive"]) == (True, True)


def test_a_user_without_a_state_is_a_failed_read(collect):
    people = [user("ada", "admin"), *without([user("ben", "standard")], "status", "disabled")]
    code, evidence, _ = collect({USERS: people})
    assert (code, users_of(evidence)["ben"]["state"]) == (1, None)
    assert (evidence["summary"]["users_by_state"], evidence["summary"]["admin_role_members"]) == (None, None)


def test_a_role_without_a_name_is_a_failed_read(collect):
    code, evidence, _ = collect({ROLES: [*routes()[ROLES], role("odd", None, "p3")]})
    assert (code, evidence["summary"]["custom_roles"], evidence["summary"]["roles_total"]) == (1, None, 6)


def test_no_admin_role_in_the_list_is_not_read_as_no_admins(collect):
    assert collect({ROLES: routes()[ROLES][1:]})[1]["summary"]["admin_role_members"] is None


@pytest.mark.parametrize("route", [ROLES, PERMISSIONS])
def test_unknown_privilege_is_not_an_empty_list(collect, route):
    _, evidence, _ = collect({route: 403})
    unknown = [r for r in [*evidence["data"]["users"], *(evidence["data"]["roles"] or [])] if r["privileged"] is None]
    assert unknown and {str(r["privileged_permissions"]) for r in unknown} == {"None"}


@pytest.mark.parametrize("route", [USERS, ROLES, PERMISSIONS, MAPPINGS])
def test_a_refused_read_names_its_permission(collect, route):
    status = collect({route: 403})[2]
    assert status["error"].startswith("Datadog refused (403) reads that need user_access_read: check the role")


def test_a_page_refused_later_names_its_permission_too(collect):
    first = {"data": PEOPLE[:100], "meta": {}}
    _, evidence, status = collect({USERS: lambda call: 403 if call["params"]["page[number]"] else first})
    assert evidence["metadata"]["api_failures"][0]["pages_completed"] == 1
    assert "reads that need user_access_read" in status["error"]


def test_disabled_accounts_are_not_role_members(collect):
    _, evidence, _ = collect()
    assert evidence["data"]["roles"][0]["members"] == ["ada@example.com"]  # dan has the role and is disabled
    assert evidence["summary"]["admin_role_members"] == 1


PEOPLE = [user(f"u{i}", "standard") for i in range(250)]


def pages(*found, **meta):
    return lambda call: {"data": found[call["params"]["page[number]"]], "meta": meta}


@pytest.mark.parametrize("meta", [{}, {"page": {"total_filtered_count": 250}}])
def test_a_page_that_repeats_records_leaves_the_list_incomplete(collect, meta):
    code, evidence, _ = collect({USERS: pages(PEOPLE[:100], [*PEOPLE[:50], *PEOPLE[150:200]], PEOPLE[200:], **meta)})
    assert (code, evidence["summary"]["users_by_state"], len(evidence["data"]["users"])) == (1, None, 200)


def test_a_server_that_ignores_the_page_number_is_asked_twice(monkeypatch, tmp_path):
    fake = Datadog(routes({USERS: lambda call: {"data": PEOPLE[:100], "meta": {}}}))
    code, evidence, _ = run(monkeypatch, tmp_path, SHORT, fake)
    assert (code, evidence["summary"]["users_by_state"]) == (1, None)
    assert len([c for c in fake.calls if c["path"] == "/api/v2/users"]) == 2


def test_a_record_on_two_pages_counts_once_when_the_total_fits(collect):
    found = pages(PEOPLE[:100], [PEOPLE[99], *PEOPLE[100:149]], page={"total_filtered_count": 149})
    code, evidence, _ = collect({USERS: found})
    assert (code, evidence["summary"]["users_by_state"]["active"]) == (0, 149)
    assert len(evidence["data"]["users"]) == 149


@pytest.mark.parametrize("route", [USERS, ROLES])
def test_a_list_that_is_never_empty_is_a_failed_read_when_it_is(collect, route):
    code, evidence, _ = collect({route: []})
    assert (code, evidence["summary"]["privileged_users"]) == (1, None)


@pytest.mark.parametrize("name, privileged", [
    ("rum_delete_data", True), ("logs_write_archives", True), ("governance_console_write", True),
    ("workload_identity_federation_write", True), ("security_monitoring_filters_write", True),
    ("error_tracking_settings_write", True), ("error_tracking_exclusion_filters_write", True),
    # Datadog's Standard Role has these.
    ("api_keys_read", False), ("logs_modify_indexes", False), ("logs_write_exclusion_filters", False),
    ("rum_retention_filters_write", False), ("security_monitoring_rules_write", False),
    ("security_monitoring_suppressions_write", False), ("security_monitoring_cws_agent_rules_write", False),
])
def test_what_the_default_rule_covers_and_the_setting_can_add(collect, name, privileged):
    over = {ROLES: [role("r", "Custom", name)], PERMISSIONS: {"data": [permission(name, name)]}}
    assert collect(over)[1]["summary"]["privileged_roles"] == (["Custom"] if privileged else [])
    named = collect(over, DATADOG_PRIVILEGED_PERMISSIONS=f"org_management, {name}")[1]["summary"]
    assert (named["privileged_roles"], named["privileged_permission_rule"]) == (["Custom"], ["org_management", name])


def test_a_role_with_no_id_on_an_account_is_not_dropped(collect):
    ada = user("ada", "standard")
    ada["relationships"]["roles"]["data"].append({"type": "roles"})
    code, evidence, _ = collect({USERS: [ada]})
    assert (code, evidence["summary"]["privileged_users"]) == (1, None)


def test_a_record_with_no_id_is_a_failed_page(collect):
    nameless = user("x", "standard")
    del nameless["id"]
    code, evidence, _ = collect({USERS: [user("ada", "admin"), nameless]})
    assert (code, evidence["data"]["users"]) == (1, None)
    assert "not an object with an id" in evidence["message"]
