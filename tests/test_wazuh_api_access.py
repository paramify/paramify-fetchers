"""wazuh_api_access: users joined with roles and policies, built-in accounts, and both permission modes."""

import pytest

from tests.wazuh_fake import RIGHTS, FakeWazuh, Harness, error


def policy(i, *actions, effect="allow"):
    return {"id": i, "name": f"p{i}", "policy": {"actions": list(actions), "resources": ["*:*:*"], "effect": effect}, "roles": []}


def role(i, name, policies, users=(), rules=()):
    return {"id": i, "name": name, "policies": policies, "users": list(users), "rules": list(rules)}


def user(i, name, *roles, run_as=False):
    return {"id": i, "username": name, "allow_run_as": run_as, "roles": list(roles)}


ROUTES = {
    "/security/config": {"auth_token_exp_timeout": 900, "rbac_mode": "white"},
    "/security/policies": [policy(1, "agent:read", "security:update"), policy(2, "agent:read", "cluster:status", "manager:read_api_config"),
                           policy(100, "agent:delete"), policy(101, "agent:delete", effect="deny")],
    "/security/roles": [role(1, "administrator", [1], [1, 2, 100], [1, 100]), role(2, "readonly", [2], [101]), role(100, "remover", [100], [102]),
                        role(101, "denied", [2, 101], [103])],
    "/security/users": [user(1, "wazuh", 1), user(2, "wazuh-wui", 1, run_as=True), user(100, "second-admin", 1), user(101, "reader", 2),
                        user(102, "remover", 100), user(103, "denied", 101), user(104, "no-role")],
    "/security/rules": [{"id": 1, "name": "wui", "rule": {"FIND": {"username": "PERSON"}}, "roles": [1]},
                        {"id": 100, "name": "soc", "rule": {"FIND": {"backend_roles": "PERSON"}}, "roles": [1]},
                        {"id": 101, "name": "read", "rule": {}, "roles": [2]}]}


@pytest.fixture
def harness(monkeypatch, tmp_path):
    return Harness(monkeypatch, tmp_path, "api_access")


@pytest.mark.parametrize("version", ["4.14.12", "5.0.0"])
def test_counts(harness, assert_summary_documented, version):
    code, evidence = harness.run(FakeWazuh(ROUTES, version=version))
    assert code == 0
    assert_summary_documented("wazuh/api_access", evidence["summary"])
    assert evidence["summary"] == {
        "denied_unless_allowed": True, "sign_in_lasts_seconds": 900, "users": 7, "administrators": 3, "users_that_can_manage_access": 3,
        "users_that_can_change_something": 4, "users_that_only_read": 2, "users_without_role": 1, "users_that_may_act_for_others": 1,
        "built_in_users": ["wazuh", "wazuh-wui"], "built_in_administrators": 2, "custom_roles": 2, "custom_roles_that_can_change_something": 1,
        "sign_in_rules_that_give_administrator": 2, "custom_sign_in_rules_that_can_manage_access": 1}
    assert "PERSON" not in harness.text


def with_run_as(**changed):
    return {**ROUTES, "/security/users": [*ROUTES["/security/users"], user(105, "acts-for-others", 2, run_as=True)], **changed}


def test_a_user_that_may_act_for_others_gets_the_roles_of_custom_rules(harness):
    code, evidence = harness.run(FakeWazuh(with_run_as()))
    summary = evidence["summary"]
    assert (summary["users_that_only_read"], summary["users_that_can_change_something"], summary["users_that_can_manage_access"]) == (2, 5, 4)
    found = next(u for u in evidence["results"]["users"] if u["id"] == 105)
    assert found["roles_through_sign_in_rules"] == ["administrator"] and found["administrator"] is False


def test_built_in_rules_apply_only_to_the_dashboard_user(harness):
    built_in = [r for r in ROUTES["/security/rules"] if r["id"] < 100]
    evidence = harness.run(FakeWazuh(with_run_as(**{"/security/rules": built_in})))[1]
    assert evidence["summary"]["users_that_only_read"] == 3


@pytest.mark.parametrize("action, counted", [("security:update", 1), ("security:create_user", 1), ("agent:delete", 0), ("security:read", 0)])
def test_a_custom_rule_is_judged_by_what_its_role_can_do(harness, action, counted):
    routes = {**ROUTES, "/security/policies": [*ROUTES["/security/policies"], policy(110, action)],
              "/security/roles": [*ROUTES["/security/roles"], role(110, "soc-lead", [110], [], [100])],
              "/security/rules": [ROUTES["/security/rules"][0], {"id": 100, "name": "soc", "rule": {}, "roles": [110]}]}
    assert harness.run(FakeWazuh(routes))[1]["summary"]["custom_sign_in_rules_that_can_manage_access"] == counted


def test_black_mode_counts_every_user(harness):
    server = FakeWazuh({**ROUTES, "/security/config": {"auth_token_exp_timeout": 900, "rbac_mode": "black"}}, rights={"rbac_mode": "black"})
    summary = harness.run(server)[1]["summary"]
    assert (summary["denied_unless_allowed"], summary["users_that_can_change_something"], summary["users_that_only_read"]) == (False, 7, 0)


@pytest.mark.parametrize("what", ["user", "role", "policy", "rule"])
def test_a_user_that_sees_some_of_a_list_fails(harness, what):
    rights = {**RIGHTS, "security:read": {**RIGHTS["security:read"], f"{what}:id:*": None, f"{what}:id:1": "allow"}}
    code, evidence = harness.run(FakeWazuh(ROUTES, rights=rights))
    assert code == 1 and evidence["summary"]["users"] is None and harness.status()["code"] == "not_authorized"


@pytest.mark.parametrize("path, answer", [
    ("/security/users", error(403, 4000, "Permission denied")), ("/security/roles", ROUTES["/security/roles"][1:]),
    ("/security/policies", ROUTES["/security/policies"][1:]), ("/security/users", ROUTES["/security/users"][3:])])
def test_lists_that_do_not_fit_together_fail(harness, path, answer):
    code, evidence = harness.run(FakeWazuh({**ROUTES, path: answer}))
    assert code == 1 and evidence["summary"]["administrators"] is None and evidence["summary"]["built_in_users"] is None
    assert evidence["summary"]["denied_unless_allowed"] is True


@pytest.mark.parametrize("answer", [error(403, 4000, "Permission denied"), {"rbac_mode": "grey", "auth_token_exp_timeout": 900}])
def test_unreadable_access_settings(harness, answer):
    code, evidence = harness.run(FakeWazuh({**ROUTES, "/security/config": answer}))
    assert code == 1 and evidence["summary"]["denied_unless_allowed"] is None and evidence["summary"]["users"] == 7


def test_a_sign_in_rule_with_an_unknown_role_fails(harness):
    rules = [*ROUTES["/security/rules"], {"id": 105, "name": "lost", "rule": {}, "roles": [999]}]
    code, evidence = harness.run(FakeWazuh({**ROUTES, "/security/rules": rules}))
    assert code == 1 and evidence["summary"]["custom_sign_in_rules_that_can_manage_access"] is None
