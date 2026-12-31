"""wazuh_endpoint_checks: settings of running agents, old results, scan dates and scores."""

from datetime import datetime, timedelta, timezone

import pytest

from tests.wazuh_fake import RIGHTS, FakeWazuh, Harness, error, items, partial

HASH = ["check_sha256sum", "check_perm"]
OLD, NEW, FUTURE = "2020-01-01T00:00:00+00:00", datetime.now(timezone.utc).isoformat(), "2999-01-01T00:00:00+00:00"


def fim(disabled="no", *paths):
    return {"syscheck": {"disabled": disabled, "frequency": 43200, "directories": [{"dir": d, "opts": o} for d, o in paths]}}


def sca(enabled="yes"):
    return {"wmodules": [{"osquery": {}}, {"sca": {"enabled": enabled, "interval": 43200}}]}


def result(policy, score, good, bad, end=NEW):
    return {"policy_id": policy, "name": policy, "score": score, "pass": good, "fail": bad, "invalid": 2, "end_scan": end}


def routes(aid, monitoring, scan, assessment, results):
    return {f"/agents/{aid}/config/syscheck/syscheck": monitoring, f"/syscheck/{aid}/last_scan": items(dict(zip(("start", "end"), scan))),
            f"/agents/{aid}/config/wmodules/wmodules": assessment, f"/sca/{aid}": results}


def agents(*statuses):
    return [{"id": f"{i:03}", "name": f"a{i}", "status": s} for i, s in enumerate(("active", *statuses))]


ROUTES = {
    "/agents": agents("active", "active", "active", "never_connected"),
    **routes("001", fim("no", ("/etc", HASH), ("/bin", [*HASH, "realtime"])), (NEW, NEW), sca(), [result("cis", 90, 9, 1)]),
    **routes("002", fim("yes", ("/etc", HASH)), (OLD, OLD), sca("no"), [result("cis", 10, 1, 9)]),
    **routes("003", fim("no", ("/etc", ["check_md5sum"])), (OLD, OLD), sca(), [result("cis", 50, 5, 5, OLD), result("none", 0, 0, 0)]),
}


@pytest.fixture
def harness(monkeypatch, tmp_path):
    return Harness(monkeypatch, tmp_path, "endpoint_checks")


def test_counts(harness, monkeypatch, assert_summary_documented):
    monkeypatch.setenv("WAZUH_MAX_SCAN_AGE_HOURS", "24")
    monkeypatch.setenv("WAZUH_MIN_SCA_SCORE", "80")
    code, evidence = harness.run(FakeWazuh(ROUTES))
    assert code == 0
    assert_summary_documented("wazuh/endpoint_checks", evidence["summary"])
    assert evidence["summary"] == {
        "agents_active": 3, "agents_not_active": 1, "file_integrity_on": 2, "file_integrity_off": 1, "file_integrity_on_without_paths": 0,
        "file_integrity_on_without_sha256": 1, "file_integrity_on_never_scanned": 0, "configuration_assessment_on": 2,
        "configuration_assessment_off": 1, "configuration_assessment_on_without_results": 0, "assessment_results": 3, "checks_passed": 14,
        "checks_failed": 6, "checks_not_applicable": 6, "results_without_score": 1, "lowest_score": 50, "min_score": 80, "results_not_meeting_min_score": 2,
        "max_scan_age_hours": 24, "file_integrity_scans_not_in_time": 1, "assessment_results_not_in_time": 1}
    first = evidence["results"]["agents"][0]["file_integrity"]
    assert (first["paths"], first["paths_watched_in_real_time"]) == (["/etc", "/bin"], 1)


def test_nothing_is_judged_without_settings(harness):
    summary = harness.run(FakeWazuh(ROUTES))[1]["summary"]
    assert [summary[k] for k in ("results_not_meeting_min_score", "file_integrity_scans_not_in_time", "assessment_results_not_in_time")] == [None] * 3


def test_a_scan_that_never_ends_becomes_too_old(harness, monkeypatch):
    monkeypatch.setenv("WAZUH_MAX_SCAN_AGE_HOURS", "24")
    server = FakeWazuh({"/agents": agents("active"), **routes("001", fim("no", ("/etc", HASH)), (OLD, None), sca(), [result("cis", 90, 9, 1)])})
    assert harness.run(server)[1]["summary"]["file_integrity_scans_not_in_time"] == 1


def ago(**age):
    return (datetime.now(timezone.utc) - timedelta(**age)).isoformat()


@pytest.mark.parametrize("scan, late", [
    ((None, None), 1), ((FUTURE, FUTURE), 1), ((ago(hours=25), ago(hours=24, seconds=30)), 1), ((ago(hours=24), ago(hours=23, minutes=59)), 0),
    ((ago(minutes=1), None), 0), ((ago(minutes=-2), ago(minutes=-2)), 0)])
def test_only_a_known_recent_date_is_in_time(harness, monkeypatch, scan, late):
    monkeypatch.setenv("WAZUH_MAX_SCAN_AGE_HOURS", "24")
    server = FakeWazuh({"/agents": agents("active"), **routes("001", fim("no", ("/etc", HASH)), scan, sca(), [result("cis", 90, 9, 1, scan[1] or scan[0])])})
    code, evidence = harness.run(server)
    assert code == 0
    assert (evidence["summary"]["file_integrity_scans_not_in_time"], evidence["summary"]["assessment_results_not_in_time"]) == (late, late)


def test_a_result_with_no_check_that_applied_does_not_meet_the_score(harness, monkeypatch):
    monkeypatch.setenv("WAZUH_MIN_SCA_SCORE", "80")
    server = FakeWazuh({"/agents": agents("active"), **routes("001", fim("no"), (NEW, NEW), sca(), [result("a", 90, 9, 1), result("b", 0, 0, 0)])})
    summary = harness.run(server)[1]["summary"]
    assert (summary["lowest_score"], summary["results_without_score"], summary["results_not_meeting_min_score"]) == (90, 1, 1)


def test_on_but_empty(harness):
    code, evidence = harness.run(FakeWazuh({"/agents": agents("active"), **routes("001", fim("no"), (None, None), sca(), [])}))
    summary = evidence["summary"]
    assert code == 0 and summary["lowest_score"] is None
    assert [summary[k] for k in ("file_integrity_on_without_paths", "file_integrity_on_never_scanned",
                                 "configuration_assessment_on_without_results")] == [1, 1, 1]


def test_an_agent_without_the_assessment_module_is_off(harness):
    server = FakeWazuh({"/agents": agents("active"), **routes("001", fim("no"), (NEW, NEW), {"wmodules": [{"osquery": {}}]}, [])})
    assert harness.run(server)[1]["summary"]["configuration_assessment_off"] == 1


@pytest.mark.parametrize("part", ["syscheck/syscheck", "wmodules/wmodules"])
def test_an_agent_that_stops_during_the_run_is_not_a_failure(harness, part):
    gone = error(400, 1740, "Action only available for active agents")
    code, evidence = harness.run(FakeWazuh({**ROUTES, f"/agents/001/config/{part}": gone}))
    assert code == 0 and (evidence["summary"]["agents_active"], evidence["summary"]["agents_not_active"]) == (2, 2)
    assert evidence["results"]["agents"][0]["status"] == "stopped during the run"


@pytest.mark.parametrize("path, answer, lost, kept", [
    ("/agents/001/config/syscheck/syscheck", {"syscheck": {}}, "file_integrity_off", "checks_failed"),
    ("/agents/001/config/syscheck/syscheck", {}, "file_integrity_on", "checks_failed"),
    ("/syscheck/001/last_scan", partial(2007, "no database"), "file_integrity_on_never_scanned", "checks_failed"),
    ("/agents/001/config/wmodules/wmodules", {"wmodules": []}, "configuration_assessment_off", "file_integrity_on"),
    ("/sca/001", error(400, 2007, "There is no database for agent 001"), "checks_failed", "file_integrity_on"),
    ("/sca/001", [{"policy_id": "x", "end_scan": NEW}], "assessment_results", "file_integrity_on")])
def test_a_failed_read_gives_null(harness, path, answer, lost, kept):
    code, evidence = harness.run(FakeWazuh({**ROUTES, path: answer}))
    assert code == 1 and evidence["summary"][lost] is None and evidence["summary"][kept] is not None
    assert evidence["metadata"]["api_failures"]


@pytest.mark.parametrize("right", ["agent:read", "syscheck:read", "sca:read"])
def test_a_missing_right_fails_once(harness, right):
    code, evidence = harness.run(FakeWazuh(ROUTES, rights={k: v for k, v in RIGHTS.items() if k != right}))
    assert code == 1 and len(evidence["metadata"]["api_failures"]) == 1 and harness.status()["code"] == "not_authorized"
    assert evidence["summary"]["agents_active"] is None


def test_stops_after_many_failures(harness):
    server = FakeWazuh({"/agents": agents(*["active"] * 50)})
    code, evidence = harness.run(server)
    assert code == 1 and evidence["results"]["agents"] is None and len(server.calls) < 30


def test_wazuh_5_is_refused(harness):
    code, evidence = harness.run(FakeWazuh(ROUTES, version="5.0.0"))
    assert code == 1 and "5.0.0" in harness.status()["error"] and set(evidence["summary"].values()) == {None}
