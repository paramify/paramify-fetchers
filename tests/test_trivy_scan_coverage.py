"""trivy_scan_coverage, and the shared matching of reports to running containers."""

import json

import pytest

from tests.trivy_fake import (
    D1,
    D2,
    HUB,
    NOW,
    OLD,
    audit,
    cronjob,
    finding,
    load,
    owner,
    pod,
    reader,
    trivy,
    vuln_report,
    web_pod,
)

coverage = load("scan_coverage")


def cover(limit=None, **data):
    return coverage.collect(reader(**data), {"kube-system"}, limit, NOW)


@pytest.mark.parametrize("ref, want", [
    ("nginx", ("docker.io/library/nginx", "latest", None)),
    ("org/app:2", ("docker.io/org/app", "2", None)),
    ("index.docker.io/library/app:1", (HUB, "1", None)),
    ("localhost:5000/team/app:3", ("localhost:5000/team/app", "3", None)),
    (f"registry.example.com/app@{D1}", ("registry.example.com/app", None, D1)),
])
def test_parse_image(ref, want):
    assert trivy.parse_image(ref) == want


def test_a_report_for_the_image_before_an_update_is_not_coverage():
    s = cover(pods=[web_pod(image_id=f"{HUB}@{D2}")], vulnerabilityreports=[vuln_report("rs1", "web", D1)])["summary"]
    assert (s["containers_scanned"], s["containers_report_for_other_image"], s["containers_without_report"]) == (0, 1, 0)
    assert s["workloads_not_fully_scanned"] == ["team-a/Deployment/web"]
    assert s["vulnerabilities_by_severity"]["high"] is None and s["oldest_report_age_hours"] is None


@pytest.mark.parametrize("image_id, digest, tag, scanned", [
    ("", D1, "1.0", 1),                          # the pod has no digest yet: the tag decides
    (f"sha256:{'9' * 64}", D1, "1.0", 1),        # a local config hash is not a registry digest
    (f"{HUB}@{D1}", None, "1.0", 1),             # the report has no digest
    (f"{HUB}@{D1}", None, "0.9", 0),
    ("", D1, "0.9", 0),
])
def test_tag_match_only_without_a_digest(image_id, digest, tag, scanned):
    s = cover(pods=[web_pod(image_id=image_id)], vulnerabilityreports=[vuln_report("rs1", "web", digest, tag)])["summary"]
    assert (s["containers_scanned"], s["containers_matched_by_tag_only"]) == (scanned, scanned)


def test_reports_of_a_cronjob_and_a_custom_controller_pod_are_found():
    pods = [pod("nightly-1-x", owner("Job", "nightly-1", "job1"), [("work", "app:1.0", f"{HUB}@{D1}")]),
            pod("custom-0", owner("PodSet", "custom", "ps1"), [("db", "app:1.0", f"{HUB}@{D1}")])]
    jobs = [{"metadata": {"uid": "job1", "ownerReferences": owner("CronJob", "nightly", "cron1")}}]
    out = cover(pods=pods, jobs=jobs, vulnerabilityreports=[vuln_report("cron1", "work"), vuln_report("uid-custom-0", "db")])
    assert [w["workload"] for w in out["results"]["workloads"]] == ["CronJob/nightly", "Pod/custom-0"]
    assert out["summary"]["containers_scanned"] == 2


def test_a_cronjob_counts_the_same_during_and_between_its_runs():
    ran = pod("nightly-1-x", owner("Job", "nightly-1", "job1"), [("work", "app:1.0", f"{HUB}@{D1}")])
    data = {"jobs": [{"metadata": {"uid": "job1", "ownerReferences": owner("CronJob", "nightly", "cron1")}}],
            "cronjobs": [cronjob("nightly", "cron1", [("work", "app:1.0")]),
                         cronjob("system", "cron2", [("work", "app:1.0")], namespace="kube-system")],
            "vulnerabilityreports": [vuln_report("cron1", "work", findings=[finding()])]}
    during, between = cover(pods=[ran], **data), cover(pods=[], **data)
    for out, pods, by_tag in ((during, 1, 0), (between, 0, 1)):
        s, container = out["summary"], out["results"]["workloads"][0]["containers"][0]
        assert (s["workloads"], s["containers"], s["containers_scanned"], container["pods"]) == (1, 1, 1, pods)
        assert (s["vulnerabilities_by_severity"]["high"], s["containers_matched_by_tag_only"]) == (1, by_tag)
    s = cover(pods=[], **{**data, "vulnerabilityreports": [vuln_report("cron1", "work", tag="0.9")]})["summary"]
    assert (s["containers_scanned"], s["containers_report_for_other_image"]) == (0, 1)


def full_cluster():
    return {
        "pods": [
            web_pod(), web_pod("web-2"),
            pod("multi", None, [("main", "app:1.0", f"{HUB}@{D1}"), ("side", "app:2.0", f"{HUB}@{D2}")],
                init=[("setup", "app:1.0", f"{HUB}@{D1}")],
                ephemeral=[("debug", "app:9", f"{HUB}@{D2}"), ("ended", "app:9", "")]),
            pod("lost", None, [("app", "app:1.0", f"{HUB}@{D1}")], namespace="unscanned"),
            pod("done", None, [("app", "app:1.0", "")], phase="Succeeded"),
            pod("dns", None, [("dns", "app:1.0", "")], namespace="kube-system"),
            pod("scan", owner("Job", "scan-vulnerabilityreport-1", "j"), [("web", "trivy:1", "")], namespace="trivy-system",
                labels={"app.kubernetes.io/managed-by": "trivy-operator"}),
            pod("node", owner("Job", "node-collector-1", "n"), [("nc", "node-collector:1", "")], namespace="trivy-system",
                labels={"app": "node-collector"})],
        "vulnerabilityreports": [
            vuln_report("rs1", "web", findings=[finding(), finding("CVE-2026-0002")]),
            vuln_report("uid-multi", "main", updated=OLD, os={"family": "alpine", "name": "3.10", "eosl": True}),
            vuln_report("uid-multi", "side", D2, "2.0", os={"family": ""}), vuln_report("uid-multi", "setup"),
            vuln_report("gone", "web")],
        "configauditreports": [audit("rs1"), audit("uid-multi", OLD)]}


def test_coverage_counts_every_running_container(assert_summary_documented):
    out = cover(limit=48, **full_cluster())
    s = out["summary"]
    assert_summary_documented("trivy/scan_coverage", s)
    assert (s["namespaces"], s["workloads"], s["containers"], s["trivy_scan_pods_left_out"]) == (2, 3, 6, 2)
    assert (s["containers_scanned"], s["containers_without_report"], s["containers_scanned_percentage"]) == (4, 2, 66.66)
    assert s["workloads_not_fully_scanned"] == ["team-a/Pod/multi", "unscanned/Pod/lost"]
    assert s["namespaces_without_reports"] == ["unscanned"]
    assert (s["oldest_report_age_hours"], s["containers_report_older_than_max"]) == (240.0, 1)
    assert s["vulnerabilities_by_severity"] == {"critical": 0, "high": 2, "medium": 0, "low": 0, "unknown": 0}
    assert (s["containers_on_unsupported_os"], s["containers_no_os_and_no_findings"]) == (1, 1)
    assert (s["workloads_with_config_audit"], s["workloads_without_config_audit"]) == (2, ["unscanned/Pod/lost"])
    assert (s["oldest_config_audit_age_hours"], s["failed_config_checks_by_severity"]["low"]) == (240.0, 4)
    assert out["results"]["workloads"][0]["containers"][0]["pods"] == 2  # replicas are one container record
    assert out["status"] == "success" and out["metadata"]["api_failures"] == []


def test_without_an_age_limit_the_comparisons_are_null():
    s = cover(**full_cluster())["summary"]
    assert (s["max_report_age_hours"], s["containers_report_older_than_max"]) == (None, None)


def test_a_report_without_a_time_leaves_the_oldest_age_unknown():
    s = cover(limit=48, pods=[web_pod()], vulnerabilityreports=[vuln_report("rs1", "web", updated=None)])["summary"]
    assert (s["containers_scanned"], s["oldest_report_age_hours"], s["containers_report_older_than_max"]) == (1, None, None)


@pytest.mark.parametrize("updated, age, over", [
    ("2026-12-28T12:00:00Z", 48.0, 0),
    ("2026-12-28T11:58:00Z", 48.1, 1),           # two minutes over the limit
    ("2026-12-30T12:04:00Z", 0.0, 0),            # the cluster's clock is a little ahead
    ("2030-01-01T00:00:00Z", None, None),
])
def test_an_age_is_never_rounded_to_the_limit(updated, age, over):
    s = cover(limit=48, pods=[web_pod()], vulnerabilityreports=[vuln_report("rs1", "web", updated=updated)])["summary"]
    assert (s["oldest_report_age_hours"], s["containers_report_older_than_max"]) == (age, over)


def test_with_nothing_scanned_no_report_is_within_the_limit():
    s = cover(limit=48, pods=[web_pod()])["summary"]
    assert (s["containers_scanned"], s["containers_report_older_than_max"]) == (0, None)


def test_every_page_is_read():
    pods = [pod(f"p{i}", None, [("app", "app:1.0", f"{HUB}@{D1}")]) for i in range(7)]
    r = reader(page=3, pods=pods, vulnerabilityreports=[vuln_report(f"uid-p{i}", "app") for i in range(7)])
    assert coverage.collect(r, set(), None, NOW)["summary"]["containers_scanned"] == 7
    assert [c for c in r.core.calls if c[0] == "pods"] == [("pods", None), ("pods", "3"), ("pods", "6")]


@pytest.mark.parametrize("refused, known, unknown", [
    ("pods", [], ["containers", "containers_scanned", "workloads_with_config_audit"]),
    ("vulnerabilityreports", ["containers", "workloads_with_config_audit"],
     ["containers_scanned", "containers_without_report", "workloads_not_fully_scanned", "vulnerabilities_by_severity"]),
    ("configauditreports", ["containers", "containers_scanned"],
     ["workloads_with_config_audit", "workloads_without_config_audit", "failed_config_checks_by_severity"]),
])
def test_a_refused_read_nulls_what_depends_on_it(refused, known, unknown):
    out = cover(**{**full_cluster(), refused: 403})
    assert all(out["summary"][k] is not None for k in known)
    assert all(out["summary"][k] is None for k in unknown)
    assert (out["status"], out["error_code"]) == ("error", "not_authorized")
    assert out["metadata"]["partial_failure"] and "needs: list" in out["metadata"]["api_failures"][0]["message"]


def test_refused_cronjobs_leave_the_workloads_unknown():
    out = cover(pods=[web_pod()], cronjobs=403)
    assert out["summary"]["containers"] is None and "cronjobs.batch" in out["message"]


def test_refused_jobs_leave_the_workloads_unknown():
    out = cover(pods=[pod("j", owner("Job", "n", "j1"), [("w", "app:1.0", "")])], jobs=403)
    assert out["summary"]["containers"] is None and out["error_code"] == "not_authorized"


def test_a_cluster_without_the_operator_is_a_failed_run():
    out = cover(pods=[web_pod()], vulnerabilityreports=404, configauditreports=404)
    assert out["error_code"] == "bad_config" and "is Trivy Operator installed" in out["message"]


def test_run_writes_nulls_and_the_reason_without_a_kubeconfig(monkeypatch, tmp_path):
    def no_config():
        r = trivy.ClusterReader(None, None, None)
        r.record("kubernetes config", RuntimeError("no file"))
        return r
    monkeypatch.setattr(coverage.trivy, "connect", no_config)
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status"))
    assert coverage.run_fetcher("out.json", coverage.run, coverage.logger) == 1
    assert json.loads((tmp_path / "out.json").read_text())["summary"]["containers"] is None
    assert json.loads((tmp_path / "status").read_text())["code"] == "bad_config"


def test_a_bad_age_limit_is_a_failure(monkeypatch):
    monkeypatch.setenv("TRIVY_MAX_REPORT_AGE_HOURS", "2 days")
    r = reader()
    assert trivy.max_age_hours(r) is None and r.failure()["error_code"] == "bad_config"
