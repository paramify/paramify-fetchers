"""sonarqube_quality_gates and the shared SonarQube client, against tests/fixtures/sonarqube/fake_sonarqube.py."""

import importlib.util
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location(
    "fake_sonarqube", Path(__file__).parent / "fixtures" / "sonarqube" / "fake_sonarqube.py")
fake = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fake)

GATES = {
    "Sonar way": [("new_violations", "GT", "0"), ("new_coverage", "LT", "80")],
    "strict": [("security_rating", "GT", "1"), ("bugs", "GT", "0")],
    "coverage only": [("coverage", "LT", "80")],
    "empty": [],
}
ANALYSED = "2026-12-01T10:00:00+0000"


def condition(metric, op, threshold, actual, status):
    return {"metricKey": metric, "comparator": op, "errorThreshold": threshold, "actualValue": actual, "status": status}


# key: (gate, status, conditions checked)
PROJECTS = {
    "good": ("strict", "OK", [condition("security_rating", "GT", "1", "1", "OK")]),
    "failing": ("strict", "ERROR", [condition("security_rating", "GT", "1", "4", "ERROR"), condition("bugs", "GT", "0", "0", "OK")]),
    "nothing-checked": ("Sonar way", "OK", []),
    "nothing-measured": ("Sonar way", "OK", [{"metricKey": "new_violations", "comparator": "GT", "errorThreshold": "0", "status": "OK"}]),
    "old-threshold": ("coverage only", "OK", [condition("coverage", "LT", "50", "60", "OK")]),
    **{f"never-{i:03d}": ("Sonar way", "NONE", []) for i in range(130)},
}


def routes(**changes):
    components = [{"key": k, "qualifier": "TRK", "visibility": "public", **({"analysisDate": ANALYSED} if v[1] != "NONE" else {})}
                  for k, v in PROJECTS.items()]
    return {
        "/api/qualitygates/list": {"qualitygates": [
            {"name": n, "isDefault": n == "Sonar way", "isBuiltIn": n == "Sonar way"} for n in GATES]},
        "/api/qualitygates/show": lambda p: {"conditions": [{"metric": m, "op": o, "error": e} for m, o, e in GATES[p["name"]]]},
        "/api/components/search_projects": fake.Paged("components", components),
        "/api/qualitygates/get_by_project": lambda p: {"qualityGate": {
            "name": PROJECTS[p["project"]][0], "default": PROJECTS[p["project"]][0] == "Sonar way"}},
        "/api/qualitygates/project_status": lambda p: {"projectStatus": {
            "status": PROJECTS[p["projectKey"]][1], "conditions": PROJECTS[p["projectKey"]][2]}},
        **changes,
    }


@pytest.fixture
def harness(monkeypatch, tmp_path):
    return fake.Harness(monkeypatch, tmp_path, "quality_gates")


def test_counts_gates_and_results_over_every_page(harness, assert_summary_documented):
    server = fake.FakeSonarQube(routes())
    code, ev = harness.run(server)
    s = ev["summary"]
    assert code == 0 and ev["status"] == "success"
    assert server.paths().count("/api/components/search_projects") == 2
    assert (s["gates_total"], s["gates_without_conditions"], s["gates_without_security_condition"]) == (4, 1, 2)
    assert s["gates_in_use_without_security_condition"] == 1  # `empty` has no project
    assert (s["default_gate"], s["default_gate_has_security_condition"]) == ("Sonar way", True)
    assert (s["projects_visible"], s["projects_analysed"], s["projects_on_default_gate"]) == (135, 5, 132)
    assert (s["projects_status_ok"], s["projects_status_error"], s["projects_status_none"], s["projects_status_other"]) == (4, 1, 130, 0)
    assert s["projects_on_gate_without_security_condition"] == 1
    assert (s["projects_ok_with_no_condition_checked"], s["projects_checked_against_an_older_gate"]) == (2, 1)
    assert_summary_documented("sonarqube/quality_gates", s)


def test_a_failing_project_names_only_the_failed_conditions(harness):
    _, ev = harness.run(fake.FakeSonarQube(routes()))
    failing = next(p for p in ev["results"]["projects"] if p["key"] == "failing")
    assert failing["failing_conditions"] == [{"metric": "security_rating", "fails_when": "GT", "threshold": "1", "actual": "4"}]


def test_one_unreadable_result_leaves_its_counts_unknown(harness):
    base = routes()["/api/qualitygates/project_status"]
    server = fake.FakeSonarQube(routes(**{"/api/qualitygates/project_status":
                                          lambda p: fake.refused() if p["projectKey"] == "failing" else base(p)}))
    code, ev = harness.run(server)
    s = ev["summary"]
    assert code == 1 and ev["metadata"]["partial_failure"] is True
    assert s["projects_status_error"] is None and s["projects_status_ok"] is None and s["projects_status_other"] is None
    assert (s["projects_visible"], s["projects_on_default_gate"]) == (135, 132)
    assert harness.status()["code"] == "not_authorized" and "Browse on the project" in harness.status()["error"]


@pytest.mark.parametrize("path, unknown", [
    ("/api/qualitygates/list", ["gates_total", "default_gate", "projects_on_gate_without_security_condition"]),
    ("/api/qualitygates/show", ["gates_total", "gates_without_conditions"]),
    ("/api/components/search_projects", ["projects_visible", "projects_status_ok", "gates_in_use_without_security_condition"]),
])
def test_an_answer_without_its_list_is_unknown_not_empty(harness, path, unknown):
    code, ev = harness.run(fake.FakeSonarQube(routes(**{path: {"renamed": []}})))
    assert code == 1 and all(ev["summary"][f] is None for f in unknown)


def test_reading_stops_after_many_failures(harness):
    server = fake.FakeSonarQube(routes(**{"/api/qualitygates/project_status": fake.refused()}))
    code, ev = harness.run(server)
    assert code == 1 and server.paths().count("/api/qualitygates/project_status") == 10
    assert ev["summary"]["projects_visible"] is None and ev["metadata"]["api_failures"][-1]["type"] == "Stopped"


@pytest.mark.parametrize("permissions, complete, hidden, reason", [
    ([], None, None, "projects can be missing"), (["admin"], False, 1, "administrator sees")])
def test_the_evidence_says_whether_projects_are_missing(harness, permissions, complete, hidden, reason):
    listed = routes()["/api/components/search_projects"].rows
    server = fake.FakeSonarQube(routes(**{"/api/projects/search": fake.Paged("components", [*listed, {"key": "private-app"}])}),
                                permissions=permissions)
    code, ev = harness.run(server)
    s = ev["summary"]
    assert code == 0 and (s["project_list_complete"], s["projects_hidden_from_token"]) == (complete, hidden)
    assert reason in s["project_list_complete_reason"] and "project_list_complete" in ev["metadata"]["limits"]


@pytest.mark.parametrize("metric, expected", [
    ("new_security_hotspots_reviewed", False), ("security_review_rating", False), ("coverage", False),
    ("new_security_rating", True), ("software_quality_security_issues", True), ("vulnerabilities", True), ("new_violations", True)])
def test_a_condition_on_hotspot_review_is_not_a_security_condition(harness, metric, expected):
    code, ev = harness.run(fake.FakeSonarQube(routes(**{"/api/qualitygates/show": {"conditions": [{"metric": metric, "op": "LT", "error": "1"}]}})))
    assert code == 0 and ev["summary"]["default_gate_has_security_condition"] is expected


# --- the shared client ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("change, code, words", [
    ({"/api/system/status": {"status": "STARTING"}}, "target_unreachable", "STARTING"),
    ({"/api/system/status": fake.unreachable()}, "target_unreachable", "no answer"),
    ({"/api/users/current": fake.Response(401)}, "auth_failed", "refused the token"),
    ({"/api/users/current": {"isLoggedIn": False}}, "auth_failed", "did not sign the token in"),
    ({"/api/system/status": fake.Response(302, headers={"Location": "https://other.example.com"})}, "partial_failure", "redirect"),
    ({"/api/system/status": fake.Response(503)}, "partial_failure", "HTTP 503"),
])
def test_a_server_that_cannot_be_read_gives_nulls_and_a_reason(harness, change, code, words):
    server = fake.FakeSonarQube(routes(**change))
    exit_code, ev = harness.run(server)
    assert exit_code == 1 and set(ev["summary"].values()) == {None}
    assert harness.status()["code"] == code and words in harness.status()["error"]
    assert "/api/components/search_projects" not in server.paths()


@pytest.mark.parametrize("env, value", [
    ("SONARQUBE_URL", ""), ("SONARQUBE_URL", "https://sonarcloud.io"), ("SONARQUBE_URL", "https://user:pw-value@sonarqube.example.com"),
    ("SONARQUBE_URL", "https://user:1/pw-value@sonarqube.example.com"), ("SONARQUBE_URL", "https://user:1#pw-value@sonarqube.example.com"),
    ("SONARQUBE_URL", "sonarqube.example.com"), ("SONARQUBE_TOKEN", "two words"), ("SONARQUBE_CA_BUNDLE", "/no/such/file.pem"),
])
def test_a_bad_setting_makes_no_call(harness, monkeypatch, env, value):
    monkeypatch.setenv(env, value)
    server = fake.FakeSonarQube(routes())
    code, _ = harness.run(server)
    assert code == 1 and not server.calls and harness.status()["code"] == "bad_config" and "pw-value" not in harness.text


def test_a_short_wait_is_retried(harness):
    answers = [fake.Response(429, headers={"Retry-After": "1"}), {"version": "1", "status": "UP"}]
    code, _ = harness.run(fake.FakeSonarQube(routes(**{"/api/system/status": lambda p: answers.pop(0)})))
    assert code == 0


@pytest.mark.parametrize("total, words", [(10001, "only the first 10000"), (136, "read 135 of the 136")])
def test_a_list_that_is_cut_short_fails(harness, total, words):
    listed = routes()["/api/components/search_projects"]
    listed.total = total
    code, ev = harness.run(fake.FakeSonarQube(routes(**{"/api/components/search_projects": listed})))
    assert code == 1 and ev["summary"]["projects_visible"] is None and words in harness.status()["error"]


def test_the_token_is_sent_as_a_bearer_header_and_netrc_cannot_replace_it(harness):
    client = harness.client.SonarQubeClient("https://sonarqube.example.com", fake.TOKEN)
    request = harness.client.requests.Request("GET", "https://sonarqube.example.com/api", auth=client.session.auth)
    assert client.session.prepare_request(request).headers["Authorization"] == f"Bearer {fake.TOKEN}"
    assert client.session.verify is True
