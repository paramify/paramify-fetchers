"""harbor_scan_coverage, against tests/fixtures/harbor/fake_harbor.py."""

import importlib.util
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location(
    "fake_harbor", Path(__file__).parent / "fixtures" / "harbor" / "fake_harbor.py")
fake = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fake)

REPORT = "application/vnd.security.vulnerability.report; version=1.1"


def ago(days):
    return (datetime.now(timezone.utc) - timedelta(days=days, hours=1)).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def artifact(number, scan=None, kind="IMAGE", signed=None):
    return {"id": number, "type": kind, "repository_name": "team-a/app", "digest": f"sha256:{number}", "push_time": ago(9),
            "tags": [{"name": f"v{number}"}] if number % 2 else None, "scan_overview": {REPORT: scan} if scan else None,
            "accessories": [{"type": signed}] if signed else None}


def scan(days=1, status="Success", percent=100, severity="None"):
    body = {"scan_status": status, "start_time": ago(days), "end_time": ago(days)}
    done = {"complete_percent": percent, "severity": severity, "scanner": {"name": "Trivy", "version": "v0.76.1"}}
    return {**body, **(done if status == "Success" else {})}


FIRST = [artifact(1, scan(1), signed="signature.cosign"), artifact(2, scan(200, severity="Critical"), signed="sbom.harbor"),
         artifact(3), artifact(4, scan(status="Error")), artifact(5, scan(status="Running")), artifact(6, scan(percent=85, severity="High")),
         artifact(7, kind="CHART"), artifact(8, scan(status="Stopped"))]
MANY = [artifact(i) for i in range(100, 205)]
PROJECTS = [fake.project(1, "team-a"), fake.project(2, "team-b"), fake.project(3, "empty", repo_count=0)]
SCANNER = {"uuid": "u1", "name": "Trivy", "is_default": True}


def routes(**changes):
    return {"/projects/1/artifacts": fake.Paged(FIRST), "/projects/2/artifacts": fake.Paged(MANY), "/projects/3/artifacts": fake.Paged([]),
            "/scanners": fake.Paged([SCANNER, {"uuid": "u2", "name": "Old", "disabled": True}]),
            "/scanners/u1/metadata": {"scanner": {"name": "Trivy", "version": "v0.76.1"},
                                      "properties": {"harbor.scanner-adapter/vulnerability-database-updated-at": ago(3).replace(".000Z", ".123456789Z")}},
            "/system/scanAll/schedule": fake.empty(), **changes}


@pytest.fixture
def harness(monkeypatch, tmp_path):
    return fake.Harness(monkeypatch, tmp_path, "scan_coverage")


def test_counts_each_scan_state_apart(harness, monkeypatch, assert_summary_documented):
    monkeypatch.setenv("HARBOR_MAX_SCAN_AGE_DAYS", "30")
    code, ev = harness.run(fake.FakeHarbor(PROJECTS, routes()))
    s = ev["summary"]
    assert code == 0 and (s["images"], s["other_artifacts"]) == (112, 1)
    states = [s[f"images_{k}"] for k in ("scanned", "never_scanned", "scan_failed", "scan_incomplete", "scan_running")]
    assert states == [2, 106, 2, 1, 1] and sum(states) == s["images"]
    assert (s["images_scanned_before_max_age"], s["oldest_scan_days"]) == (1, 200)
    assert {k: v for k, v in s["images_by_severity"].items() if v} == {"critical": 1, "none": 1}
    assert (s["scanners_enabled"], s["default_scanner"], s["days_since_database_update"], s["scheduled_rescan"]) == (1, "Trivy v0.76.1", 3, False)
    # An SBOM is an accessory too, but not a signature.
    assert (s["images_with_signature"], s["images_without_signature"]) == (1, 111)
    assert_summary_documented("harbor/scan_coverage", s)


def test_without_a_setting_age_is_shown_and_not_judged(harness):
    _, ev = harness.run(fake.FakeHarbor(PROJECTS, routes()))
    assert ev["summary"]["images_scanned_before_max_age"] is None and ev["summary"]["oldest_scan_days"] == 200


def test_the_newest_of_two_reports_is_used(harness):
    both = {**artifact(1), "scan_overview": {"old": scan(9), REPORT: scan(1, status="Error")}}
    _, ev = harness.run(fake.FakeHarbor(PROJECTS[:1], routes(**{"/projects/1/artifacts": fake.Paged([both])})))
    assert ev["results"]["artifacts"][0]["scan_state"] == "failed"


def test_a_success_without_a_percentage_is_not_called_scanned(harness):
    # Harbor leaves a percentage of 0 out of the answer.
    bare = {k: v for k, v in scan().items() if k != "complete_percent"}
    _, ev = harness.run(fake.FakeHarbor(PROJECTS[:1], routes(**{"/projects/1/artifacts": fake.Paged([artifact(1, bare)])})))
    assert ev["summary"]["images_scan_incomplete"] == 1 and ev["summary"]["images_scanned"] == 0


def test_a_rescan_schedule_is_read(harness):
    schedule = {"schedule": {"type": "Daily", "cron": "0 0 0 * * *"}, "status": "Running"}
    assert harness.run(fake.FakeHarbor(PROJECTS, routes(**{"/system/scanAll/schedule": schedule})))[1]["summary"]["scheduled_rescan"] is True


@pytest.mark.parametrize("paused, scheduled", [({"paused": True}, False), (fake.refused(), None)])
def test_a_schedule_does_not_count_while_the_scheduler_is_paused(harness, paused, scheduled):
    changes = {"/system/scanAll/schedule": {"schedule": {"type": "Daily", "cron": "0 0 0 * * *"}}, "/schedules/all/paused": paused}
    code, ev = harness.run(fake.FakeHarbor(PROJECTS, routes(**changes)))
    assert code == 0 and ev["summary"]["scheduled_rescan"] is scheduled


@pytest.mark.parametrize("scanners", [[], [{"uuid": "t", "name": "Trivy", "is_default": True, "disabled": True}]])
def test_a_schedule_does_not_count_without_a_default_scanner(harness, scanners):
    schedule = {"schedule": {"type": "Daily", "cron": "0 0 0 * * *"}}
    code, ev = harness.run(fake.FakeHarbor(PROJECTS, routes(**{"/system/scanAll/schedule": schedule, "/scanners": fake.Paged(scanners)})))
    assert code == 0 and (ev["summary"]["scanners_enabled"], ev["summary"]["scheduled_rescan"]) == (0, False)


@pytest.mark.parametrize("scans, old, oldest", [
    ([scan(30)], 1, 30),  # 30 days and 1 hour
    ([scan(29)], 0, 29),
    ([{**scan(1), "start_time": ago(200)}], 1, 200),  # one platform of two was scanned 200 days ago
    ([{**scan(1), "start_time": "0001-01-01T00:00:00.000Z"}, scan(1)], None, None),
    ([scan(-400), scan(1)], None, None),  # a date in the future is no age
    ([None], 0, None)])
def test_age_is_exact_and_the_oldest_platform_counts(harness, monkeypatch, scans, old, oldest):
    monkeypatch.setenv("HARBOR_MAX_SCAN_AGE_DAYS", "30")
    images = fake.Paged([artifact(i, s) for i, s in enumerate(scans, 1)])
    _, ev = harness.run(fake.FakeHarbor(PROJECTS[:1], routes(**{"/projects/1/artifacts": images})))
    assert (ev["summary"]["images_scanned_before_max_age"], ev["summary"]["oldest_scan_days"]) == (old, oldest)


@pytest.mark.parametrize("date, days", [
    (ago(3).replace(".000Z", "+0000"), 3), ("1767000000", None), ("last week", None), (1767000000, None), (ago(-3), None)],
    ids=["other_format", "seconds_as_text", "words", "seconds", "future"])  # a time in the name differs between test workers
def test_a_strange_database_date_does_not_lose_the_evidence(harness, date, days):
    metadata = {"scanner": {"version": "1"}, "properties": {"harbor.scanner-adapter/vulnerability-database-updated-at": date}}
    code, ev = harness.run(fake.FakeHarbor(PROJECTS, routes(**{"/scanners/u1/metadata": metadata})))
    assert code == 0 and ev["summary"]["days_since_database_update"] == days and ev["summary"]["images"] == 112


def test_a_scanner_with_no_database_date_is_unknown_not_zero(harness):
    bare = {"scanner": {"name": "Trivy", "version": "v0.76.1"}, "properties": {}}
    code, ev = harness.run(fake.FakeHarbor(PROJECTS, routes(**{"/scanners/u1/metadata": bare})))
    assert code == 0 and ev["summary"]["days_since_database_update"] is None and "read the database date of Trivy" in ev["metadata"]["unavailable"]


@pytest.mark.parametrize("path, unknown, known", [
    ("/projects/2/artifacts", ["images", "images_never_scanned", "images_by_severity", "oldest_scan_days"], "scanners_enabled"),
    ("/scanners", ["scanners_enabled", "default_scanner", "days_since_database_update"], "images"),
    ("/system/scanAll/schedule", ["scheduled_rescan"], "images"),
])
def test_a_refused_read_nulls_what_depends_on_it(harness, path, unknown, known):
    code, ev = harness.run(fake.FakeHarbor(PROJECTS, routes(**{path: fake.refused()})))
    assert code == 1 and all(ev["summary"][f] is None for f in unknown) and ev["summary"][known] is not None


def test_a_bad_setting_fails(harness, monkeypatch):
    monkeypatch.setenv("HARBOR_MAX_SCAN_AGE_DAYS", "0")
    assert harness.run(fake.FakeHarbor(PROJECTS, routes()))[0] == 1 and harness.status()["code"] == "bad_config"
