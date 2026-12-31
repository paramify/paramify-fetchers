"""harbor_robot_accounts, against tests/fixtures/harbor/fake_harbor.py."""

import importlib.util
import time
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location(
    "fake_harbor", Path(__file__).parent / "fixtures" / "harbor" / "fake_harbor.py")
fake = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fake)

NOW = int(time.time())
PROJECTS = [fake.project(1, "team-a"), fake.project(2, "team-b")]


def robot(number, name, level="project", days=30, left=10, disable=False, where="team-a", access=(("repository", "pull"),), kind="project"):
    return {"id": number, "name": f"robot${name}", "level": level, "duration": days, "disable": disable, "description": "private words",
            "expires_at": -1 if days == -1 else NOW + left * 86400, "creation_time": "2026-12-01T00:00:00.000Z",
            "permissions": [{"kind": kind, "namespace": where, "access": [{"resource": r, "action": a} for r, a in access]}]}


PUSH = (("repository", "pull"), ("repository", "push"))
SYSTEM = [robot(1, "everywhere", "system", days=-1, where="*", access=PUSH),
          robot(2, "maker", "system", days=365, where="/", kind="system", access=(("robot", "create"),)),
          robot(3, "reader", "system", days=30, where="*", access=(("artifact", "list"), ("user", "read")))]
TEAM_A = [robot(10, "team-a+ci", access=PUSH), robot(11, "team-a+off", days=-1, disable=True, access=PUSH), robot(12, "team-a+old", left=-3)]
TEAM_B = [robot(100 + i, f"team-b+{i}", where="team-b") for i in range(101)]


def routes(system=None, a=None, b=None):
    lists = {None: fake.Paged(SYSTEM) if system is None else system, "Level=project,ProjectID=1": fake.Paged(TEAM_A) if a is None else a,
             "Level=project,ProjectID=2": fake.Paged(TEAM_B) if b is None else b}
    return {"/robots": lambda params: lists[params.get("q")]}


@pytest.fixture
def harness(monkeypatch, tmp_path):
    return fake.Harness(monkeypatch, tmp_path, "robot_accounts")


def test_counts_life_and_reach(harness, monkeypatch, assert_summary_documented):
    monkeypatch.setenv("HARBOR_MAX_ROBOT_LIFETIME_DAYS", "90")
    code, ev = harness.run(fake.FakeHarbor(PROJECTS, routes()))
    s = ev["summary"]
    assert code == 0 and (s["robots"], s["robots_system"], s["robots_project"]) == (107, 3, 104)
    assert (s["robots_active"], s["robots_disabled"], s["robots_expired"]) == (105, 1, 1)
    # A robot that is off and never expires is not counted: it cannot sign in.
    assert (s["active_without_expiry"], s["active_over_max_lifetime"], s["longest_active_lifetime_days"]) == (1, 2, 365)
    assert (s["active_on_every_project"], s["active_can_push"], s["active_can_push_to_every_project"]) == (2, 2, 1)
    assert (s["active_read_only"], s["active_can_manage_accounts"]) == (102, 1)
    assert "private words" not in harness.text
    assert_summary_documented("harbor/robot_accounts", s)


def test_without_a_setting_life_is_shown_and_not_judged(harness):
    _, ev = harness.run(fake.FakeHarbor(PROJECTS, routes()))
    assert ev["summary"]["active_over_max_lifetime"] is None and ev["results"]["robots"][0]["over_max_lifetime"] is None


@pytest.mark.parametrize("changes", [{"system": fake.refused()}, {"b": fake.refused()}, {"a": fake.Paged(TEAM_A, total=9)},
                                     {"a": fake.Paged([{k: v for k, v in TEAM_A[0].items() if k != "expires_at"}])}])
def test_a_list_that_is_not_whole_counts_nothing(harness, changes):
    code, ev = harness.run(fake.FakeHarbor(PROJECTS, routes(**changes)))
    assert code == 1 and ev["summary"]["robots"] is None and ev["summary"]["active_without_expiry"] is None
    assert ev["summary"]["projects_visible"] == 2


def test_a_missing_lifetime_is_not_judged(harness, monkeypatch):
    monkeypatch.setenv("HARBOR_MAX_ROBOT_LIFETIME_DAYS", "90")
    bare = {k: v for k, v in TEAM_A[0].items() if k != "duration"}
    _, ev = harness.run(fake.FakeHarbor(PROJECTS, routes(a=fake.Paged([bare]))))
    assert ev["summary"]["active_over_max_lifetime"] is None and ev["summary"]["active_without_expiry"] == 1
