"""aws_eks_cluster_version_support measures each cluster against the AWS support calendar.

eks:DescribeClusterVersions is not in every partition, so the fetcher can fall
back to a configured calendar — and the test holds it to recording which source
it used, because dates from a hand-maintained map and dates from AWS are not the
same evidence. It also holds the fetcher to never calling a cluster "current"
when no calendar lists its version, and to treating "ends sooner than the
required margin" as past_threshold even while the version is still supported.
"""
from __future__ import annotations

import json
from datetime import timedelta

from tests import aws_parity
from tests.aws_fake import on

FETCHER = "eks_cluster_version_support"
UNAVAILABLE = on("eks", "describe_cluster_versions", error="UnknownOperationException",
                 message="the operation is not available in this partition")


def _fetch(tmp_path, rules, **env):
    run = aws_parity.run_python(FETCHER, aws_parity.case(*rules, env=env), tmp_path)
    assert run["unexpected"] == []
    # A run that stops before it collects anything writes no evidence.
    return run | {"evidence": next(iter(run["files"].values()), None)}


def _in_days(days: int) -> str:
    return (aws_parity.NOW + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def _ago(days: int) -> str:
    return (aws_parity.NOW - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def _calendar_entry(version, *, status="STANDARD_SUPPORT", eos_in=300, released_ago=120):
    return {"clusterVersion": version, "status": status.lower().replace("_", "-"), "versionStatus": status,
            "endOfStandardSupportDate": _in_days(eos_in),
            "endOfExtendedSupportDate": _in_days(eos_in + 365),
            "releaseDate": _ago(released_ago)}


def _run(tmp_path, clusters: dict, *, calendar=(), calendar_error=None, describe_errors=(), **env):
    rules = [on("eks", "list_clusters", {"clusters": list(clusters)}), *describe_errors]
    for name, version in clusters.items():
        rules.append(on("eks", "describe_cluster", {"cluster": {"name": name, "version": version,
                                                                "platformVersion": "eks.12", "status": "ACTIVE"}},
                        when={"name": name}))
    rules.append(calendar_error or on("eks", "describe_cluster_versions", {"clusterVersions": list(calendar)}))
    return _fetch(tmp_path, rules, **env)


def test_the_newest_supported_version_is_current(tmp_path):
    run = _run(tmp_path, {"platform-prod": "1.32"},
               calendar=[_calendar_entry("1.31", eos_in=200), _calendar_entry("1.32", eos_in=500)])
    assert run["exit"] == 0, run["stderr"]
    (row,) = run["evidence"]["results"]
    assert row["status"] == "current"
    assert row["observed"] == "1.32" and row["latest_available"] == "1.32"
    assert row["support_status"] == "STANDARD_SUPPORT"
    assert row["reference_source"] == "api"
    assert row["days_behind"] is None, "a cluster on the newest version is not behind by any days"
    assert row["platform_version"] == "eks.12"
    assert run["evidence"]["summary"]["current"] == 1 and run["evidence"]["summary"]["latest_available_version"] == "1.32"


def test_an_older_but_still_supported_version_is_behind_not_past_threshold(tmp_path):
    run = _run(tmp_path, {"platform-prod": "1.31"},
               calendar=[_calendar_entry("1.31", eos_in=200), _calendar_entry("1.32", eos_in=500, released_ago=90)])
    assert run["exit"] == 0, run["stderr"]
    (row,) = run["evidence"]["results"]
    assert row["status"] == "behind"
    assert row["latest_available"] == "1.32"
    assert row["available_since"] is not None and row["days_behind"] == 90
    assert run["evidence"]["summary"]["behind"] == 1 and run["evidence"]["summary"]["past_threshold"] == 0


def test_too_little_standard_support_left_is_past_threshold_while_still_supported(tmp_path):
    run = _run(tmp_path, {"platform-prod": "1.31"}, calendar=[_calendar_entry("1.31", eos_in=10)])
    assert run["exit"] == 0, run["stderr"]
    (row,) = run["evidence"]["results"]
    assert row["support_status"] == "STANDARD_SUPPORT"
    # floor() of a window set 10 days out and read a moment later: 9 or 10, never 11.
    assert row["days_until_end_of_standard_support"] in {9, 10}
    assert row["status"] == "past_threshold"
    assert run["evidence"]["summary"]["clusters_past_threshold"] == ["platform-prod"]


def test_the_required_margin_is_configurable(tmp_path):
    run = _run(tmp_path, {"platform-prod": "1.31"}, calendar=[_calendar_entry("1.31", eos_in=10)],
               EKS_MIN_DAYS_BEFORE_EOS="5")
    assert run["exit"] == 0, run["stderr"]
    assert run["evidence"]["results"][0]["status"] == "current"
    assert run["evidence"]["summary"]["min_days_before_end_of_standard_support"] == 5


def test_extended_support_is_past_threshold_however_many_days_are_left(tmp_path):
    run = _run(tmp_path, {"platform-prod": "1.28"},
               calendar=[_calendar_entry("1.28", status="EXTENDED_SUPPORT", eos_in=-30),
                         _calendar_entry("1.32", eos_in=500)])
    assert run["exit"] == 0, run["stderr"]
    (row,) = run["evidence"]["results"]
    assert row["support_status"] == "EXTENDED_SUPPORT" and row["status"] == "past_threshold"
    assert row["days_until_end_of_standard_support"] in {-31, -30}


def test_a_version_in_no_calendar_is_unavailable_not_current(tmp_path):
    run = _run(tmp_path, {"platform-prod": "1.99"}, calendar=[_calendar_entry("1.32")])
    assert run["exit"] == 0, run["stderr"]
    (row,) = run["evidence"]["results"]
    assert row["status"] == "unavailable"
    assert row["support_status"] is None and row["days_until_end_of_standard_support"] is None
    assert run["evidence"]["summary"]["unavailable"] == 1 and run["evidence"]["summary"]["current"] == 0


def test_the_configured_calendar_takes_over_where_the_api_is_unavailable(tmp_path):
    calendar = json.dumps({
        "1.31": {"status": "STANDARD_SUPPORT", "end_of_standard_support": _in_days(300)},
        "1.32": {"status": "STANDARD_SUPPORT", "end_of_standard_support": _in_days(600),
                 "release_date": _ago(45)},
    })
    run = _run(tmp_path, {"platform-prod": "1.31"}, calendar_error=UNAVAILABLE,
               EKS_SUPPORT_CALENDAR=calendar)
    assert run["exit"] == 0, run["stderr"]
    (row,) = run["evidence"]["results"]
    assert row["reference_source"] == "config", "the evidence must say the dates are not AWS's"
    assert row["status"] == "behind" and row["latest_available"] == "1.32"
    assert run["evidence"]["summary"]["reference_source"] == "config"
    assert run["evidence"]["metadata"]["support_calendar_versions"] == 2


def test_a_configured_calendar_takes_either_form_of_the_status(tmp_path):
    """AWS writes one status two ways, and a calendar copied from its `status` field has the lower-case one."""
    calendar = json.dumps({"1.31": {"status": "standard-support", "end_of_standard_support": _in_days(300)},
                           "1.28": {"status": "extended-support", "end_of_standard_support": _in_days(-30)}})
    run = _run(tmp_path, {"new": "1.31", "old": "1.28"}, calendar_error=UNAVAILABLE, EKS_SUPPORT_CALENDAR=calendar)
    assert [(r["support_status"], r["status"]) for r in run["evidence"]["results"]] == [
        ("STANDARD_SUPPORT", "current"), ("EXTENDED_SUPPORT", "past_threshold")]


def test_an_unavailable_api_with_no_configured_calendar_fails_rather_than_passing(tmp_path):
    run = _run(tmp_path, {"platform-prod": "1.31"}, calendar_error=UNAVAILABLE)
    assert run["exit"] == 1
    (row,) = run["evidence"]["results"]
    assert row["status"] == "unavailable" and row["reference_source"] == "none"
    assert run["evidence"]["summary"]["reference_source"] == "none"
    assert run["evidence"]["metadata"]["api_failures"][0]["operation"] == "eks:DescribeClusterVersions"
    assert "no support_calendar is configured" in run["failure"]["error"]


def test_a_failed_describe_keeps_the_cluster_and_fails_the_run(tmp_path):
    denied = on("eks", "describe_cluster", when={"name": "denied"}, error="AccessDeniedException",
                message="not authorized to perform: eks:DescribeCluster")
    run = _run(tmp_path, {"good": "1.32", "denied": "1.32"},
               calendar=[_calendar_entry("1.32")], describe_errors=[denied])
    assert run["exit"] == 1
    rows = {r["resource"]: r for r in run["evidence"]["results"]}
    assert rows["denied"]["observed"] is None and rows["denied"]["status"] == "unavailable"
    assert rows["good"]["status"] == "current"
    assert run["failure"]["code"] == "not_authorized"


def test_a_region_with_no_clusters_is_empty_not_failed(tmp_path):
    run = _run(tmp_path, {}, calendar=[_calendar_entry("1.32")])
    assert run["exit"] == 0, run["stderr"]
    assert run["evidence"]["results"] == [] and run["evidence"]["summary"]["clusters"] == 0
    assert not [r for r in run["requests"] if r[1] == "describe_cluster"]


def test_a_malformed_calendar_is_bad_config(tmp_path):
    run = _fetch(tmp_path, [],
                      EKS_SUPPORT_CALENDAR="1.31,1.32")
    assert run["exit"] == 1
    assert run["failure"]["code"] == "bad_config"
    assert "EKS_SUPPORT_CALENDAR" in run["failure"]["error"]


def test_a_calendar_entry_that_is_not_an_object_is_bad_config(tmp_path):
    """The bash wrote no evidence here either, but blamed the fetcher (internal_error)."""
    run = _run(tmp_path, {"platform-prod": "1.31"}, calendar_error=UNAVAILABLE, EKS_SUPPORT_CALENDAR='{"1.31": "2027-01-01"}')
    assert run["exit"] == 1 and run["evidence"] is None
    assert run["failure"]["code"] == "bad_config"
    assert "EKS_SUPPORT_CALENDAR" in run["failure"]["error"]


def test_versions_sort_by_number_so_one_nine_is_not_newer_than_one_thirty_two(tmp_path):
    run = _run(tmp_path, {"platform-prod": "1.32"},
               calendar=[_calendar_entry("1.9"), _calendar_entry("1.32"), _calendar_entry("1.31")])
    assert run["exit"] == 0, run["stderr"]
    assert run["evidence"]["summary"]["latest_available_version"] == "1.32"
    assert run["evidence"]["results"][0]["status"] == "current"


def test_summary_fields_match_the_instructions(tmp_path, assert_summary_documented):
    run = _run(tmp_path, {"a": "1.31", "b": "1.99"},
               calendar=[_calendar_entry("1.31", eos_in=10), _calendar_entry("1.32")])
    assert_summary_documented("aws/eks_cluster_version_support", run["evidence"]["summary"])
