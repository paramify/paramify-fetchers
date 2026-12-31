"""trivy_cluster_compliance, over both report types Trivy Operator writes."""

import pytest

from tests.trivy_fake import FRESH, NOW, OLD, audit, load, pod, reader

compliance = load("cluster_compliance")


def benchmark(name="nsa", updated=FRESH, status=None):
    controls = [("1", "KSV-0012", "MEDIUM"), ("2", "AVD-KCV-0001", "HIGH"), ("3", None, "CRITICAL"), ("4", "KSV-0017", "ODD")]
    return {"metadata": {"name": name},
            "spec": {"cron": "0 */6 * * *", "compliance": {"id": name, "title": name, "version": "1.0", "controls": [
                {"id": i, "name": f"control {i}", "severity": s, **({"checks": [{"id": c}]} if c else {})}
                for i, c, s in controls]}},
            "status": status if status is not None else {
                "updateTimestamp": updated, "summary": {"passCount": 2, "failCount": 2}, "summaryReport": {"controlCheck": [
                    {"id": "1", "totalFail": 9}, {"id": "2", "totalFail": 0}, {"id": "3"}, {"id": "4", "totalFail": 1}]}}}


def comply(limit=None, **data):
    return compliance.collect(reader(**{"configauditreports": [audit("rs1")], **data}), limit, NOW)


def test_manual_controls_are_not_passes(assert_summary_documented):
    out = comply(limit=48, clustercompliancereports=[benchmark(), benchmark("cis", OLD)], clusterinfraassessmentreports=[{"metadata": {"creationTimestamp": OLD}}],
                 configauditreports=[audit("rs1"), audit("rs2", OLD)],
                 pods=[{**pod(f"p{i}", None, []), "spec": {"nodeName": n}} for i, n in enumerate(("n1", "n2", "n2", None))])
    s = out["summary"]
    assert_summary_documented("trivy/cluster_compliance", s)
    assert (s["reports"], s["controls"], s["controls_failed"], s["controls_without_failures"], s["controls_manual"]) == \
        (2, 8, 4, 2, 2)
    assert s["controls_failed_by_severity"] == {"critical": 0, "high": 0, "medium": 2, "low": 0, "unknown": 2}
    assert (s["infrastructure_controls_without_failures"], s["control_plane_assessments"], s["node_assessments"]) == (2, 0, 1)
    assert (s["oldest_report_age_hours"], s["reports_older_than_max"]) == (240.0, 1)
    assert (s["oldest_node_assessment_age_hours"], s["nodes_with_pods"]) == (240.0, 2)
    assert (s["config_audits"], s["oldest_config_audit_age_hours"]) == (2, 240.0)
    record = out["results"]["reports"][1]
    assert (record["trivy_pass_count"], record["controls_without_failures"]) == (2, 1)
    assert [c["id"] for c in record["manual_controls"]] == ["3"]
    assert record["failed_controls"][0]["failed_checks"] == 9


def test_the_detailed_report_type_gives_the_same_result():
    passed = {"checkID": "", "severity": "", "success": True}
    status = {"updateTimestamp": FRESH, "summaryReport": None, "detailReport": {"results": [
        {"id": "1", "checks": [{"success": False}] * 9}, {"id": "2", "checks": [passed]}, {"id": "3", "checks": [passed]},
        {"id": "4", "checks": [{"success": False}]}]}}
    detailed, short = (comply(clustercompliancereports=[b])["summary"] for b in (benchmark(status=status), benchmark()))
    assert detailed == short


def test_a_report_that_never_ran_has_no_result():
    s = comply(limit=48, clustercompliancereports=[benchmark(), benchmark("new", status={})])["summary"]
    assert (s["reports_never_run"], s["controls_not_evaluated"], s["controls_manual"]) == (["new"], 3, 2)
    assert (s["controls_failed"], s["controls_failed_by_severity"], s["oldest_report_age_hours"],
            s["reports_older_than_max"]) == (None,) * 4


FAILURES = ("controls_failed", "controls_failed_by_severity", "reports_with_failed_controls", "controls_without_failures",
            "infrastructure_controls_without_failures")


def counted(**totals):
    return {"updateTimestamp": FRESH, "summaryReport": {"controlCheck": [
        {"id": i, "totalFail": totals.get(f"c{i}", 0)} for i in "1234"]}}


@pytest.mark.parametrize("audits, count", [([], 0), (403, None)])
def test_zero_failures_without_a_config_audit_are_not_a_result(audits, count):
    out = comply(limit=48, clustercompliancereports=[benchmark(status=counted(c1=2))], configauditreports=audits)
    s = out["summary"]
    assert [s[k] for k in FAILURES] == [None] * 5
    assert (s["config_audits"], s["controls_not_evaluated"]) == (count, 2)
    assert [c["id"] for c in out["results"]["reports"][0]["failed_controls"]] == ["1"]


def test_no_compliance_report_is_not_a_clean_result():
    s = comply(limit=48, clustercompliancereports=[])["summary"]
    assert (s["reports"], s["reports_older_than_max"]) == (0, None) and [s[k] for k in FAILURES] == [None] * 5


def test_a_severity_with_a_control_not_evaluated_has_no_count():
    status = {"updateTimestamp": FRESH, "summaryReport": {"controlCheck": [{"id": "1", "totalFail": 9}, {"id": "4", "totalFail": 0}]}}
    s = comply(clustercompliancereports=[benchmark(status=status)])["summary"]
    assert s["controls_failed_by_severity"] == {"critical": 0, "high": None, "medium": 1, "low": 0, "unknown": 0}
    assert (s["controls_failed"], s["reports_with_failed_controls"], s["controls_not_evaluated"]) == (None, None, 1)


def test_a_control_named_manual_is_manual_although_it_has_a_check():
    report = benchmark()  # Trivy gives no count for it, as for 3.1.1 of its EKS benchmark
    report["spec"]["compliance"]["controls"][1]["name"] += " (Manual)"
    report["status"]["summaryReport"]["controlCheck"][1].pop("totalFail")
    s = comply(clustercompliancereports=[report])["summary"]
    assert (s["controls_manual"], s["controls_not_evaluated"], s["controls_failed_by_severity"]["high"]) == (2, 0, 0)


def test_a_report_from_the_future_has_no_age_but_did_run():
    s = comply(limit=48, clustercompliancereports=[benchmark(updated="2030-01-01T00:00:00Z")])["summary"]
    assert (s["reports_never_run"], s["oldest_report_age_hours"], s["reports_older_than_max"]) == ([], None, None)
    assert s["controls_failed"] == 2


def test_refused_compliance_reads_are_null():
    s = comply(clustercompliancereports=403, clusterinfraassessmentreports=403)["summary"]
    assert (s["reports"], s["controls"], s["controls_failed"], s["node_assessments"]) == (None,) * 4
    assert s["control_plane_assessments"] == 0
