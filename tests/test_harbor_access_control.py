"""harbor_access_control, against tests/fixtures/harbor/fake_harbor.py."""

import importlib.util
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location(
    "fake_harbor", Path(__file__).parent / "fixtures" / "harbor" / "fake_harbor.py")
fake = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fake)

PROJECTS = [fake.project(1, "team-a"), fake.project(2, "team-b")]


def user(number, name, admin=False):
    return {"user_id": number, "username": name, "email": f"{name}@example.com", "realname": "Real Name", "sysadmin_flag": admin,
            "creation_time": "2026-12-01T00:00:00.000Z"}


def member(number, name, role, kind="u"):
    return {"id": number, "entity_name": name, "entity_type": kind, "role_name": role}


USERS = [user(3, "second-admin", True), *[user(i, f"dev-{i}") for i in range(10, 111)]]  # Harbor leaves user 1 out
TEAM_A = [member(1, "admin", "projectAdmin"), member(2, "dev-10", "projectAdmin"), member(3, "builders", "projectAdmin", "g")]
TEAM_B = [member(4, "admin", "projectAdmin"), member(5, "dev-11", "release-manager"), member(6, "dev-12", "guest")]


def routes(**changes):
    return {"/users": fake.Paged(USERS), "/users/1": user(1, "admin", True), "/projects/1/members": fake.Paged(TEAM_A),
            "/projects/2/members": fake.Paged(TEAM_B), **changes}


def system(**changes):
    return {"/systeminfo": {"harbor_version": "v2.16.0", "auth_mode": "db_auth", "self_registration": True,
                            "project_creation_restriction": "everyone", **changes}}


@pytest.fixture
def harness(monkeypatch, tmp_path):
    return fake.Harness(monkeypatch, tmp_path, "access_control")


def test_counts_administrators_and_roles(harness, assert_summary_documented):
    code, ev = harness.run(fake.FakeHarbor(PROJECTS, routes(**system())))
    s = ev["summary"]
    assert code == 0 and (s["sign_in_mode"], s["self_registration"], s["who_can_create_projects"]) == ("db_auth", True, "everyone")
    assert (s["users"], s["administrators"], s["administrators_besides_built_in"]) == (103, 2, 1)
    assert s["administrator_list_complete"] is True
    assert s["memberships_by_role"] == {"guest": 1, "projectAdmin": 4, "release-manager": 1}
    assert (s["project_memberships"], s["memberships_of_users"], s["memberships_of_groups"]) == (6, 5, 1)
    assert (s["users_who_administer_a_project"], s["groups_that_administer_a_project"]) == (2, 1)
    assert "Real Name" not in harness.text and "@example.com" not in harness.text
    assert_summary_documented("harbor/access_control", s)


@pytest.mark.parametrize("mode", ["oidc_auth", "ldap_auth"])
def test_with_an_identity_provider_the_administrator_list_is_not_called_complete(harness, mode):
    code, ev = harness.run(fake.FakeHarbor(PROJECTS, routes(**system(auth_mode=mode))))
    assert code == 0 and ev["summary"]["administrators"] == 2 and ev["summary"]["administrator_list_complete"] is None
    assert "find administrators from a group" in ev["metadata"]["unavailable"]


@pytest.mark.parametrize("path, answer, unknown, known", [
    ("/users", fake.refused(), ["users", "administrators", "administrator_list_complete"], "project_memberships"),
    ("/users", fake.Paged([{"user_id": 3, "username": "x"}]), ["administrators"], "project_memberships"),
    ("/users/1", fake.refused(), ["users", "administrators"], "project_memberships"),
    ("/projects/2/members", fake.refused(), ["project_memberships", "memberships_by_role", "users_who_administer_a_project"], "administrators"),
])
def test_a_refused_read_nulls_what_depends_on_it(harness, path, answer, unknown, known):
    code, ev = harness.run(fake.FakeHarbor(PROJECTS, routes(**{path: answer})))
    assert code == 1 and all(ev["summary"][f] is None for f in unknown) and ev["summary"][known] is not None


def test_a_missing_sign_in_setting_is_unknown(harness):
    code, ev = harness.run(fake.FakeHarbor(PROJECTS, routes(**system(self_registration=None))))
    assert code == 1 and ev["summary"]["self_registration"] is None
