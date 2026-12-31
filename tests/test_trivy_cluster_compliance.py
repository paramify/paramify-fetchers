"""trivy_cluster_compliance, over both report types Trivy Operator writes."""

from tests.trivy_fake import FRESH, NOW, OLD, load, reader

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
    return compliance.collect(reader(**data), limit, NOW)


def test_manual_controls_are_not_passes(assert_summary_documented):
    out = comply(limit=48, clustercompliancereports=[benchmark(), benchmark("cis", OLD)], clusterinfraassessmentreports=[{}])
    s = out["summary"]
    assert_summary_documented("trivy/cluster_compliance", s)
    assert (s["reports"], s["controls"], s["controls_failed"], s["controls_without_failures"], s["controls_manual"]) == \
        (2, 8, 4, 2, 2)
    assert s["controls_failed_by_severity"] == {"critical": 0, "high": 0, "medium": 2, "low": 0, "unknown": 2}
    assert (s["infrastructure_controls_without_failures"], s["control_plane_assessments"], s["node_assessments"]) == (2, 0, 1)
    assert (s["oldest_report_age_hours"], s["reports_older_than_max"]) == (240.0, 1)
    record = out["results"]["reports"][1]
    assert (record["trivy_pass_count"], record["controls_without_failures"]) == (2, 1)
    assert [c["id"] for c in record["manual_controls"]] == ["3"]
    assert record["failed_controls"][0]["failed_resources"] == 9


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


def test_refused_compliance_reads_are_null():
    s = comply(clustercompliancereports=403, clusterinfraassessmentreports=403)["summary"]
    assert (s["reports"], s["controls"], s["controls_failed"], s["node_assessments"]) == (None,) * 4
    assert s["control_plane_assessments"] == 0
