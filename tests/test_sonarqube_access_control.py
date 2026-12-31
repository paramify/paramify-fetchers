"""sonarqube_access_control, against tests/fixtures/sonarqube/fake_sonarqube.py."""

import importlib.util
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location(
    "fake_sonarqube", Path(__file__).parent / "fixtures" / "sonarqube" / "fake_sonarqube.py")
fake = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fake)


def ago(days):
    return (datetime.now(timezone.utc) - timedelta(days=days, hours=1)).strftime("%Y-%m-%dT%H:%M:%S+0000")


def user(login, seen, ide=None, local=True):
    return {"id": f"id-{login}", "login": login, "name": "Real Name", "email": f"{login}@example.com", "active": True, "local": local,
            "managed": False, "externalProvider": "sonarqube" if local else "saml",
            "sonarQubeLastConnectionDate": seen, "sonarLintLastConnectionDate": ide}


USERS = [user("group-admin", ago(3)), user("direct-admin", ago(200)), user("gate-owner", ago(200), ide=ago(1), local=False),
         user("never", None), *[user(f"dev-{i:03d}", ago(1)) for i in range(100)]]
GROUPS = [{"id": "g1", "name": "sonar-administrators", "managed": False, "default": False},
          {"id": "g2", "name": "sonar-users", "managed": False, "default": True},
          {"id": "g3", "name": "gate-owners", "managed": False, "default": False},
          {"id": "g4", "name": "no-permission", "managed": False, "default": False}]
MEMBERS = {"g1": ["group-admin"], "g2": [u["login"] for u in USERS], "g3": ["gate-owner"]}
TOKENS = {
    "group-admin": [{"name": "secret-project-name", "type": "USER_TOKEN", "createdAt": ago(400)},
                    {"name": "ci", "type": "GLOBAL_ANALYSIS_TOKEN", "createdAt": ago(400)}],
    "direct-admin": [{"name": "a", "type": "USER_TOKEN", "createdAt": ago(5), "expirationDate": ago(-30), "isExpired": False}],
    "gate-owner": [{"name": "b", "type": "USER_TOKEN", "createdAt": ago(90), "expirationDate": ago(30), "isExpired": True}],
}


def routes(**changes):
    return {
        "/api/settings/values": {"settings": [{"key": "sonar.forceAuthentication", "value": "true"},
                                              {"key": "sonar.auth.saml.enabled", "value": "true"},
                                              {"key": "sonar.auth.github.enabled", "value": "false"}]},
        "/api/permissions/groups": fake.Paged("groups", [
            {"id": "g1", "name": "sonar-administrators", "permissions": ["gateadmin", "admin"]},
            {"id": "g2", "name": "sonar-users", "permissions": ["scan", "provisioning"]},
            {"id": "g3", "name": "gate-owners", "permissions": ["gateadmin"]},
            {"name": "Anyone", "permissions": ["scan"]}]),
        "/api/permissions/users": fake.Paged("users", [{"login": "direct-admin", "permissions": ["admin"]},
                                                       {"login": "never", "permissions": []}]),
        "/api/v2/authorizations/groups": fake.Paged("groups", GROUPS),
        "/api/v2/authorizations/group-memberships": lambda p: fake.Paged(
            "groupMemberships", [{"id": f"m-{u}", "groupId": p["groupId"], "userId": f"id-{u}"} for u in MEMBERS[p["groupId"]]]),
        "/api/v2/users-management/users": fake.Paged("users", USERS),
        "/api/user_tokens/search": lambda p: {"login": p["login"], "userTokens": TOKENS.get(p["login"], [])},
        **changes,
    }


@pytest.fixture
def harness(monkeypatch, tmp_path):
    return fake.Harness(monkeypatch, tmp_path, "access_control")


def test_counts_administrators_accounts_and_tokens(harness, monkeypatch, assert_summary_documented):
    monkeypatch.setenv("SONARQUBE_USER_INACTIVE_DAYS", "90")
    code, ev = harness.run(fake.FakeSonarQube(routes(), permissions=["admin"]))
    s = ev["summary"]
    assert code == 0
    assert (s["force_authentication"], s["sign_in_providers_enabled"]) == (True, ["saml"])
    assert (s["users_active"], s["users_local"], s["users_from_identity_provider"]) == (104, 103, 1)
    assert (s["administrators"], s["administrators_local"], s["gate_administrators"]) == (2, 2, 2)
    assert s["users_with_direct_global_permission"] == 1
    assert s["every_account_global_permissions"] == ["provisioning", "scan"] and s["anyone_global_permissions"] == ["scan"]
    # gate-owner connected from an IDE yesterday; `never` is counted apart.
    assert (s["users_never_connected"], s["users_inactive"], s["administrators_inactive"]) == (1, 1, 1)
    assert (s["tokens_usable"], s["tokens_usable_without_expiry"], s["administrator_tokens_without_expiry"], s["tokens_expired"]) == (3, 2, 1, 1)
    assert_summary_documented("sonarqube/access_control", s)


def test_records_say_where_a_permission_comes_from_and_hold_no_personal_data(harness):
    _, ev = harness.run(fake.FakeSonarQube(routes(), permissions=["admin"]))
    users = {u["login"]: u for u in ev["results"]["users"]}
    assert users["group-admin"]["global_permissions"]["admin"] == ["group sonar-administrators"]
    assert users["direct-admin"]["global_permissions"]["admin"] == ["direct grant"]
    assert [g["name"] for g in ev["results"]["groups"]] == ["sonar-administrators", "sonar-users", "gate-owners", "Anyone"]
    assert ev["summary"]["users_inactive"] is None  # no setting
    for private in ("Real Name", "@example.com", "secret-project-name"):
        assert private not in harness.text


def test_a_plain_token_fails_and_reads_no_users(harness):
    server = fake.FakeSonarQube(routes())
    code, ev = harness.run(server)
    s = ev["summary"]
    assert code == 1 and harness.status()["code"] == "not_authorized" and "Administer System" in harness.status()["error"]
    assert s.pop("force_authentication") is True and s.pop("sign_in_providers_enabled") == ["saml"]
    assert set(s.values()) == {None} and "/api/v2/users-management/users" not in server.paths()


@pytest.mark.parametrize("path, unknown, known", [
    ("/api/permissions/groups", ["administrators", "gate_administrators", "every_account_global_permissions"], "users_active"),
    ("/api/permissions/users", ["administrators", "users_with_direct_global_permission"], "every_account_global_permissions"),
    ("/api/v2/authorizations/group-memberships", ["administrators", "administrator_tokens_without_expiry"], "tokens_usable"),
    ("/api/v2/users-management/users", ["users_active", "administrators", "tokens_usable"], "every_account_global_permissions"),
    ("/api/user_tokens/search", ["users_active", "tokens_usable", "tokens_expired"], "every_account_global_permissions"),
    ("/api/settings/values", ["force_authentication", "sign_in_providers_enabled"], "administrators"),
])
def test_a_refused_read_nulls_what_depends_on_it(harness, path, unknown, known):
    code, ev = harness.run(fake.FakeSonarQube(routes(**{path: fake.refused()}), permissions=["admin"]))
    assert code == 1 and all(ev["summary"][f] is None for f in unknown) and ev["summary"][known] is not None


def test_a_user_list_without_connection_dates_is_not_read_as_never_connected(harness):
    bare = [{k: v for k, v in u.items() if k != "sonarQubeLastConnectionDate"} for u in USERS]
    code, ev = harness.run(fake.FakeSonarQube(routes(**{"/api/v2/users-management/users": fake.Paged("users", bare)}),
                                              permissions=["admin"]))
    assert code == 1 and ev["summary"]["users_never_connected"] is None


def test_a_missing_sign_in_setting_is_unknown(harness):
    code, ev = harness.run(fake.FakeSonarQube(routes(**{"/api/settings/values": {"settings": []}}), permissions=["admin"]))
    assert code == 1 and ev["summary"]["force_authentication"] is None


@pytest.mark.parametrize("group, words", [
    ({"id": "g1", "name": "renamed", "permissions": ["admin"]}, "renamed"),
    ({"id": "g1", "name": "sonar-administrators", "rights": ["admin"]}, "no administrator was found"),
])
def test_permissions_that_do_not_fit_together_are_not_read_as_no_administrators(harness, group, words):
    code, ev = harness.run(fake.FakeSonarQube(routes(**{
        "/api/permissions/groups": fake.Paged("groups", [group]), "/api/permissions/users": fake.Paged("users", [])}), permissions=["admin"]))
    assert code == 1 and ev["summary"]["administrators"] is None and ev["summary"]["gate_administrators"] is None
    assert words in harness.status()["error"]


@pytest.mark.parametrize("groups", [
    [{k: v for k, v in g.items() if k != "default"} for g in GROUPS], [{**g, "default": True} for g in GROUPS]])
def test_a_list_without_exactly_one_default_group_fails(harness, groups):
    code, ev = harness.run(fake.FakeSonarQube(routes(**{"/api/v2/authorizations/groups": fake.Paged("groups", groups)}), permissions=["admin"]))
    assert code == 1 and ev["summary"]["every_account_global_permissions"] is None and ev["summary"]["anyone_global_permissions"] is None
    assert "default group" in harness.status()["error"]


def test_a_token_without_a_type_fails(harness):
    code, ev = harness.run(fake.FakeSonarQube(routes(**{
        "/api/user_tokens/search": lambda p: {"userTokens": [{"createdAt": ago(5)}] if p["login"] == "group-admin" else []}}), permissions=["admin"]))
    assert code == 1 and ev["summary"]["administrator_tokens_without_expiry"] is None and ev["summary"]["tokens_usable"] is None
    assert "no type" in harness.status()["error"]


def test_a_permission_of_anyone_counts_for_every_account(harness):
    code, ev = harness.run(fake.FakeSonarQube(routes(**{"/api/permissions/groups": fake.Paged("groups", [
        {"name": "sonar-administrators", "permissions": ["admin"]}, {"name": "Anyone", "permissions": ["gateadmin"]}])}), permissions=["admin"]))
    assert code == 0 and ev["summary"]["gate_administrators"] == len(USERS)


@pytest.mark.parametrize("age, inactive", [(timedelta(days=90, hours=23), 1), (timedelta(days=90, minutes=-1), 0), (timedelta(days=-2), None)])
def test_inactivity_is_judged_by_exact_time(harness, monkeypatch, age, inactive):
    monkeypatch.setenv("SONARQUBE_USER_INACTIVE_DAYS", "90")
    seen = (datetime.now(timezone.utc) - age).strftime("%Y-%m-%dT%H:%M:%S+0000")
    code, ev = harness.run(fake.FakeSonarQube(routes(**{
        "/api/v2/users-management/users": fake.Paged("users", [user("group-admin", seen), user("never", None)])}), permissions=["admin"]))
    assert code == 0 and ev["summary"]["administrators_inactive"] == inactive and ev["summary"]["users_inactive"] == inactive
