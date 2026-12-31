"""sonarqube_scan_coverage, against tests/fixtures/sonarqube/fake_sonarqube.py."""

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


AGES = {"edge": 89, "fresh": 2, "stale": 91, **{f"never-{i:03d}": None for i in range(120)}}
CI = {"edge": "Gitlab CI", "fresh": "undetected", "stale": "undetected"}


def component(key, days, field):
    return {"key": key, "qualifier": "TRK", "visibility": "public", **({field: ago(days)} if days is not None else {})}


def routes(**changes):
    seen = [component(k, d, "analysisDate") for k, d in AGES.items()] + [{"key": "app", "qualifier": "APP"}]
    everything = [component(k, d, "lastAnalysisDate") for k, d in AGES.items()] + [
        {"key": "private-app", "qualifier": "TRK", "visibility": "private"}]
    return {
        "/api/components/search_projects": fake.Paged("components", seen),
        "/api/projects/search": fake.Paged("components", everything),
        "/api/project_analyses/search": lambda p: {
            "paging": {"total": 7}, "analyses": [{"projectVersion": "1.2", "detectedCI": CI[p["project"]]}]},
        **changes,
    }


@pytest.fixture
def harness(monkeypatch, tmp_path):
    return fake.Harness(monkeypatch, tmp_path, "scan_coverage")


def test_a_plain_token_judges_age_but_not_completeness(harness, monkeypatch, assert_summary_documented):
    monkeypatch.setenv("SONARQUBE_MAX_SCAN_AGE_DAYS", "90")
    server = fake.FakeSonarQube(routes())
    code, ev = harness.run(server)
    s = ev["summary"]
    assert code == 0 and "/api/projects/search" not in server.paths()
    assert (s["projects_visible"], s["projects_analysed"], s["projects_never_analysed"]) == (123, 3, 120)  # not the application
    assert (s["projects_analysed_within_max_age"], s["projects_analysed_before_max_age"]) == (2, 1)
    assert (s["newest_analysis_age_days"], s["oldest_last_analysis_age_days"], s["projects_last_analysed_by_ci"]) == (2, 91, 1)
    assert s["projects_on_server"] is None and s["project_list_complete"] is None
    assert "Administer System" in s["project_list_complete_reason"]
    assert_summary_documented("sonarqube/scan_coverage", s)


def test_an_administrator_token_shows_the_hidden_project(harness):
    code, ev = harness.run(fake.FakeSonarQube(routes(), permissions=["admin"]))
    s = ev["summary"]
    assert code == 0 and (s["projects_on_server"], s["projects_hidden_from_token"], s["project_list_complete"]) == (124, 1, False)
    assert ev["results"]["projects_hidden_from_token"] == [{"key": "private-app", "visibility": "private", "last_analysis": None}]
    # No setting, so nothing is judged.
    assert (s["max_scan_age_days"], s["projects_analysed_within_max_age"], s["projects_analysed_before_max_age"]) == (None, None, None)


def test_a_failed_administrator_list_is_a_failure_not_a_complete_list(harness):
    code, ev = harness.run(fake.FakeSonarQube(routes(**{"/api/projects/search": fake.Response(500)}), permissions=["admin"]))
    assert code == 1 and ev["summary"]["project_list_complete"] is None and ev["summary"]["projects_visible"] == 123


def test_unread_analyses_leave_only_their_fields_unknown(harness):
    code, ev = harness.run(fake.FakeSonarQube(routes(**{"/api/project_analyses/search": fake.refused()})))
    s = ev["summary"]
    assert code == 1 and s["projects_last_analysed_by_ci"] is None and s["projects_never_analysed"] == 120
    assert ev["results"]["projects"][1]["analyses_kept"] is None


def test_an_unreadable_project_list_is_null_not_zero(harness, monkeypatch):
    monkeypatch.setenv("SONARQUBE_MAX_SCAN_AGE_DAYS", "90")
    code, ev = harness.run(fake.FakeSonarQube(routes(**{"/api/components/search_projects": fake.refused()}), permissions=["admin"]))
    s = ev["summary"]
    assert code == 1 and s["projects_never_analysed"] is None and s["projects_analysed_before_max_age"] is None
    assert s["project_list_complete"] is None and s["projects_on_server"] is None


@pytest.mark.parametrize("value", ["0", "-1", "ninety"])
def test_a_bad_age_setting_fails_before_any_call(harness, monkeypatch, value):
    monkeypatch.setenv("SONARQUBE_MAX_SCAN_AGE_DAYS", value)
    server = fake.FakeSonarQube(routes())
    code, _ = harness.run(server)
    assert code == 1 and not server.calls and harness.status()["code"] == "bad_config"


@pytest.mark.parametrize("age, within, before, future, oldest", [
    (timedelta(days=90, hours=23), 0, 1, 0, 90),
    (timedelta(days=90, minutes=-1), 1, 0, 0, 89),
    (timedelta(minutes=-1), 1, 0, 0, 0),  # the two clocks differ a little
    (timedelta(days=-730), None, None, 1, None),
])
def test_age_is_judged_by_exact_time_and_a_future_date_is_never_recent(harness, monkeypatch, age, within, before, future, oldest):
    monkeypatch.setenv("SONARQUBE_MAX_SCAN_AGE_DAYS", "90")
    date = (datetime.now(timezone.utc) - age).strftime("%Y-%m-%dT%H:%M:%S+0000")
    code, ev = harness.run(fake.FakeSonarQube(routes(**{
        "/api/components/search_projects": fake.Paged("components", [{"key": "edge", "analysisDate": date}])})))
    s = ev["summary"]
    assert code == 0 and (s["projects_analysed_within_max_age"], s["projects_analysed_before_max_age"]) == (within, before)
    assert (s["projects_with_future_analysis_date"], s["oldest_last_analysis_age_days"]) == (future, oldest)
