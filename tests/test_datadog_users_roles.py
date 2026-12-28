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
    assert evidence["summary"]["privileged_not_approved"] == ["ada@example.com"]
    _, evidence, _ = collect({USERS: people}, DATADOG_APPROVED_PRIVILEGED_USERS="ada@example.com,bot")
    assert evidence["summary"]["privileged_not_approved"] == []


def test_a_permission_with_no_name_leaves_the_role_unknown(collect):
    _, evidence, _ = collect({PERMISSIONS: {"data": [permission("p1", "org_management")]}})
    roles = {r["id"]: r for r in evidence["data"]["roles"]}
    assert (roles["admin"]["privileged"], roles["standard"]["privileged"]) == (True, None)
    assert roles["standard"]["permissions_unnamed"] == 1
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
