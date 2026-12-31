"""sonarqube_security_findings, against tests/fixtures/sonarqube/fake_sonarqube.py."""

import importlib.util
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location(
    "fake_sonarqube", Path(__file__).parent / "fixtures" / "sonarqube" / "fake_sonarqube.py")
fake = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fake)

# project, severity, status, days old, how many: more than SonarQube's 10,000-result limit in all
ISSUES = [("big", "HIGH", "OPEN", 10, 12000), ("big", "LOW", "CONFIRMED", 100, 3), ("small", "BLOCKER", "OPEN", 200, 1),
          ("small", "HIGH", "ACCEPTED", 200, 2), ("small", "HIGH", "FALSE_POSITIVE", 5, 4)]


def issue_search(params, skip=lambda issue: False):
    assert params["ps"] == 1 and params["impactSoftwareQualities"] == "SECURITY"
    cutoff = params.get("createdBefore")
    age = (datetime.now(timezone.utc) - datetime.strptime(cutoff, "%Y-%m-%dT%H:%M:%S%z")) if cutoff else timedelta(0)
    total = sum(n for project, severity, status, days, n in ISSUES
                if status in params["issueStatuses"].split(",") and params.get("components", project) == project
                and params.get("impactSeverities", severity) == severity and timedelta(days=days) > age
                and not skip((project, params)))
    return {"paging": {"pageIndex": 1, "pageSize": 1, "total": total}, "issues": []}


def routes(**changes):
    return {
        "/api/components/search_projects": fake.Paged("components", [
            {"key": "big", "analysisDate": "2026-12-01T10:00:00+0000"}, {"key": "small", "analysisDate": "2026-12-01T10:00:00+0000"},
            {"key": "clean", "analysisDate": "2026-12-01T10:00:00+0000"}, {"key": "never"}]),
        "/api/issues/search": issue_search,
        "/api/rules/search": {"paging": {"total": 0}},
        **changes,
    }


@pytest.fixture
def harness(monkeypatch, tmp_path):
    return fake.Harness(monkeypatch, tmp_path, "security_findings")


def test_counts_past_the_result_limit_by_severity_age_and_status(harness, monkeypatch, assert_summary_documented):
    monkeypatch.setenv("SONARQUBE_MAX_OPEN_DAYS", "120")
    code, ev = harness.run(fake.FakeSonarQube(routes()))
    s = ev["summary"]
    assert code == 0 and s["open_security_issues"] == 12004
    assert (s["open_blocker"], s["open_high"], s["open_medium"], s["open_low"], s["open_info"]) == (1, 12000, 0, 3, 0)
    assert (s["open_more_than_30_days"], s["open_more_than_90_days"], s["open_more_than_180_days"]) == (4, 4, 1)
    assert (s["max_open_days"], s["open_more_than_max_days"]) == (120, 1)
    assert (s["accepted_security_issues"], s["false_positive_security_issues"]) == (2, 4)
    assert (s["projects_visible"], s["projects_analysed"], s["projects_with_open_security_issues"]) == (4, 3, 2)
    assert {p["key"]: p["open_security_issues"] for p in ev["results"]["projects"]} == {
        "big": 12003, "small": 1, "clean": 0, "never": None}
    assert_summary_documented("sonarqube/security_findings", s)


def test_no_setting_judges_nothing(harness):
    code, ev = harness.run(fake.FakeSonarQube(routes()))
    assert code == 0 and ev["summary"]["max_open_days"] is None and ev["summary"]["open_more_than_max_days"] is None


def test_a_refused_search_is_null_not_zero(harness):
    code, ev = harness.run(fake.FakeSonarQube(routes(**{"/api/issues/search": fake.refused()})))
    s = ev["summary"]
    assert code == 1 and s["open_security_issues"] is None and s["open_blocker"] is None and s["projects_with_open_security_issues"] is None


@pytest.mark.parametrize("part, skip", [
    ("severities", lambda i: "impactSeverities" in i[1] and i[0] == "small"),
    ("projects", lambda i: "components" in i[1] and i[0] == "small"),
])
def test_counts_that_do_not_add_up_fail(harness, part, skip):
    code, ev = harness.run(fake.FakeSonarQube(routes(**{"/api/issues/search": lambda p: issue_search(p, skip)})))
    assert code == 1 and ev["summary"]["open_security_issues"] is None and ev["summary"]["open_blocker"] is None
    assert part in harness.status()["error"]


def test_a_server_too_old_for_the_status_filter_is_refused(harness):
    server = fake.FakeSonarQube(routes(**{"/api/system/status": {"status": "UP", "version": "9.9.8.100196"}}))
    code, _ = harness.run(server)
    assert code == 1 and harness.status()["code"] == "bad_config" and "/api/issues/search" not in server.paths()
