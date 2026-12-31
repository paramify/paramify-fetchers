"""harbor_project_policy, against tests/fixtures/harbor/fake_harbor.py."""

import importlib.util
from pathlib import Path

import pytest
import requests

spec = importlib.util.spec_from_file_location(
    "fake_harbor", Path(__file__).parent / "fixtures" / "harbor" / "fake_harbor.py")
fake = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fake)

EVERYTHING = {"tag_selectors": [{"kind": "doublestar", "decoration": "matches", "pattern": "**"}],
              "scope_selectors": {"repository": [{"kind": "doublestar", "decoration": "repoMatches", "pattern": "**"}]}}
RELEASES = {**EVERYTHING, "tag_selectors": [{"kind": "doublestar", "decoration": "matches", "pattern": "v*"}]}
LOCKED = fake.project(1, "locked", metadata={
    "auto_scan": "true", "auto_sbom_generation": "true", "prevent_vul": "true", "severity": "high", "enable_content_trust_cosign": "true",
    "reuse_sys_cve_allowlist": "false", "retention_id": "7"}, cve_allowlist={"items": [{"cve_id": "CVE-2020-0001"}], "expires_at": 1924992000})
OPEN = fake.project(2, "open", public=True, metadata={"retention_id": "8", "prevent_vul": "false", "severity": "low"})
FILLER = [fake.project(i, f"team-{i}", registry_id=1 if i == 200 else None) for i in range(100, 201)]
PROJECTS = [LOCKED, OPEN, *FILLER]


def routes(**changes):
    none = {f"/projects/{p['project_id']}/immutabletagrules": fake.Paged([]) for p in PROJECTS}
    return {**none, "/projects/1/immutabletagrules": fake.Paged([{"id": 1, **EVERYTHING}]),
            "/projects/2/immutabletagrules": fake.Paged([{"id": 2, "disabled": True, **EVERYTHING}]),
            "/projects/100/immutabletagrules": fake.Paged([{"id": 3, **RELEASES}]),
            "/retentions/7": {"rules": [{"template": "latestPushedK"}], "trigger": {"kind": "Schedule", "settings": {"cron": "0 0 0 * * *"}}},
            "/retentions/8": {"rules": [{"template": "latestPushedK"}], "trigger": {"kind": "Schedule", "settings": {"cron": ""}}},
            "/system/CVEAllowlist": {"items": [{"cve_id": "CVE-2021-0002"}]}, **changes}


@pytest.fixture
def harness(monkeypatch, tmp_path):
    return fake.Harness(monkeypatch, tmp_path, "project_policy")


def test_counts_every_project_and_what_it_lets_through(harness, assert_summary_documented):
    code, ev = harness.run(fake.FakeHarbor(PROJECTS, routes()))
    s = ev["summary"]
    assert code == 0 and ev["metadata"]["unavailable"] == {}
    assert (s["projects_visible"], s["project_list_complete"], s["projects_hidden"]) == (103, True, 0)
    assert (s["projects_public"], s["projects_proxy_cache"], s["projects_without_scan_on_push"]) == (1, 1, 102)
    assert (s["projects_not_blocking_vulnerable_images"], s["projects_not_requiring_signature"]) == (102, 102)
    assert (s["projects_by_blocking_severity"]["high"], s["projects_by_blocking_severity"]["not_blocking"]) == (1, 102)
    # A rule that is off protects nothing; one on v* protects some tags.
    assert (s["projects_without_immutable_tag_rule"], s["projects_with_every_tag_immutable"]) == (101, 1)
    assert s["projects_with_scheduled_tag_retention"] == 1
    # The system list has no end date, the project's own one has.
    assert (s["system_cve_allowlist_entries"], s["projects_with_own_cve_allowlist"], s["cve_allowlists_without_expiry"]) == (1, 1, 1)
    assert ev["results"]["projects"][0]["cve_allowlist"] == {"cves": ["CVE-2020-0001"], "expires": "2031-01-01T00:00:00Z"}
    assert_summary_documented("harbor/project_policy", s)


@pytest.mark.parametrize("value, level", [("critical", "critical"), ("", "unknown"), ("severe", "unknown")])
def test_a_severity_that_is_not_known_is_counted_apart(harness, value, level):
    server = fake.FakeHarbor([fake.project(1, "a", metadata={"prevent_vul": "true", "severity": value})], routes())
    assert harness.run(server)[1]["summary"]["projects_by_blocking_severity"][level] == 1


@pytest.mark.parametrize("change", [
    {"tag_selectors": [{"decoration": "excludes", "pattern": "**"}]}, {"tag_selectors": []},
    {"scope_selectors": {"repository": [{"decoration": "repoExcludes", "pattern": "**"}]}}])
def test_a_rule_that_covers_nothing_is_not_an_immutable_tag_rule(harness, change):
    rule = fake.Paged([{"id": 1, **EVERYTHING, **change}])
    _, ev = harness.run(fake.FakeHarbor([LOCKED], routes(**{"/projects/1/immutabletagrules": rule})))
    assert ev["summary"]["projects_without_immutable_tag_rule"] == 1


@pytest.mark.parametrize("paused, scheduled", [({"paused": True}, 0), ({"paused": False}, 1), (fake.refused(), None), ({}, None)])
def test_retention_does_not_run_while_the_scheduler_is_paused(harness, paused, scheduled):
    _, ev = harness.run(fake.FakeHarbor([LOCKED, OPEN], routes(**{"/schedules/all/paused": paused})))
    assert ev["summary"]["projects_with_scheduled_tag_retention"] == scheduled


def test_a_retention_rule_that_keeps_everything_is_shown_by_name(harness):
    keep = {"rules": [{"template": "always"}, {"template": "latestPushedK", "disabled": True}], "trigger": {"settings": {"cron": "0 0 0 * * *"}}}
    _, ev = harness.run(fake.FakeHarbor([LOCKED], routes(**{"/retentions/7": keep})))
    assert ev["results"]["projects"][0]["tag_retention_rules"] == ["always"]


def test_projects_hidden_from_the_account_are_found(harness):
    quotas = fake.quotas(*(p["project_id"] for p in PROJECTS), *range(900, 907))
    code, ev = harness.run(fake.FakeHarbor(PROJECTS, routes(**{"/quotas": quotas})))
    assert code == 0 and (ev["summary"]["project_list_complete"], ev["summary"]["projects_hidden"]) == (False, 7)


def test_a_hidden_project_is_not_balanced_by_a_visible_one_without_a_quota(harness):
    # Project 1 was made while quotas were off; project 99 is hidden.
    server = fake.FakeHarbor([fake.project(1, "a"), fake.project(2, "b")], routes(**{"/quotas": fake.quotas(2, 99)}))
    code, ev = harness.run(server)
    assert code == 0 and (ev["summary"]["project_list_complete"], ev["summary"]["projects_hidden"]) == (False, None)


@pytest.mark.parametrize("quotas", [fake.refused(), fake.quotas(1, 2), fake.quotas(), fake.Paged([{"id": 5, "ref": {}}])])
def test_a_project_list_that_cannot_be_checked_is_not_called_complete(harness, quotas):
    code, ev = harness.run(fake.FakeHarbor(PROJECTS, routes(**{"/quotas": quotas})))
    assert code == 0 and ev["summary"]["project_list_complete"] is None and ev["summary"]["projects_hidden"] is None
    assert "check that no project is missing" in ev["metadata"]["unavailable"]


def test_a_wrong_secret_is_not_read_as_a_registry_with_two_public_projects(harness):
    # Harbor answers /projects with 200 and the public projects when the secret is wrong.
    server = fake.FakeHarbor([OPEN], routes(**{"/statistics": fake.unauthorized()}))
    code, ev = harness.run(server)
    assert code == 1 and harness.status()["code"] == "auth_failed" and set(ev["summary"].values()) == {None}
    assert "/projects" not in server.paths()


@pytest.mark.parametrize("path, unknown, known", [
    ("/projects/2/immutabletagrules", ["projects_without_immutable_tag_rule", "projects_with_every_tag_immutable"], "projects_public"),
    ("/retentions/7", ["projects_with_scheduled_tag_retention"], "projects_without_immutable_tag_rule"),
    ("/system/CVEAllowlist", ["system_cve_allowlist_entries", "cve_allowlists_without_expiry"], "projects_public"),
])
def test_a_refused_read_nulls_what_depends_on_it(harness, path, unknown, known):
    code, ev = harness.run(fake.FakeHarbor(PROJECTS, routes(**{path: fake.refused()})))
    assert code == 1 and harness.status()["code"] == "not_authorized"
    assert all(ev["summary"][f] is None for f in unknown) and ev["summary"][known] is not None


@pytest.mark.parametrize("projects", [
    fake.Paged(PROJECTS[:100], total=103), fake.Response(200, PROJECTS[:3]), fake.Paged([{**OPEN, "metadata": {}}]),
    fake.Response(200, {"projects": []}, {"X-Total-Count": "0"}), requests.ConnectionError("https://harbor.example.com refused"),
    fake.Response(302, headers={"Location": "https://elsewhere.example.com"})])
def test_a_project_list_that_is_short_or_strange_fails_and_counts_nothing(harness, projects):
    code, ev = harness.run(fake.FakeHarbor(PROJECTS, routes(**{"/projects": projects})))
    assert code == 1 and ev["summary"]["projects_visible"] is None and ev["summary"]["projects_public"] is None
    assert "example.com" not in harness.status()["error"]


def test_many_refusals_stop_the_run_and_count_nothing(harness):
    refusing = {f"/projects/{p['project_id']}/immutabletagrules": fake.refused() for p in PROJECTS}
    server = fake.FakeHarbor(PROJECTS, routes(**refusing))
    code, ev = harness.run(server)
    assert code == 1 and ev["results"]["projects"] is None and ev["summary"]["projects_public"] is None and len(server.calls) < 30


@pytest.mark.parametrize("status", [429, 502])
def test_a_busy_server_is_asked_again(harness, status):
    answers = iter([fake.Response(status, headers={"Retry-After": "1"}), {"items": []}])
    code, ev = harness.run(fake.FakeHarbor(PROJECTS, routes(**{"/system/CVEAllowlist": lambda p: next(answers)})))
    assert code == 0 and ev["summary"]["system_cve_allowlist_entries"] == 0


@pytest.mark.parametrize("name, value", [("HARBOR_URL", ""), ("HARBOR_URL", "https://user:pw@harbor.example.com"),
                                         ("HARBOR_URL", "https://user:pw/1@harbor.example.com"), ("HARBOR_URL", "https://user:pw#1@harbor.example.com"),
                                         ("HARBOR_URL", "harbor.example.com"), ("HARBOR_CA_BUNDLE", "/missing.pem"), ("HARBOR_SECRET", " ")])
def test_a_bad_setting_is_named(harness, monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    code, ev = harness.run(fake.FakeHarbor(PROJECTS, routes()))
    assert code == 1 and harness.status()["code"] == "bad_config" and name in harness.status()["error"] and "pw" not in harness.text
