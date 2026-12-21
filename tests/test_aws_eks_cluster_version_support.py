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
import shutil
from datetime import datetime, timedelta, timezone

import pytest

from tests.aws_cli_fake import IDENTITY_RULE, run_fetcher

pytestmark = [pytest.mark.shell_only, pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("jq")), reason="requires bash and jq"
)]

FETCHER = "eks_cluster_version_support"
UNAVAILABLE = ("An error occurred (UnknownOperationException) when calling the "
               "DescribeClusterVersions operation: the operation is not available in this partition")


def _in_days(days: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def _ago(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def _calendar_entry(version, *, status="STANDARD_SUPPORT", eos_in=300, released_ago=120):
    return {"clusterVersion": version, "status": status,
            "endOfStandardSupportDate": _in_days(eos_in),
            "endOfExtendedSupportDate": _in_days(eos_in + 365),
            "releaseDate": _ago(released_ago)}


def _run(tmp_path, clusters: dict, *, calendar=(), calendar_error=None, env=None, describe_errors=()):
    rules = [IDENTITY_RULE, {"match": ["eks list-clusters"], "body": {"clusters": list(clusters)}}]
    failing = dict(describe_errors)
    for name, version in clusters.items():
        if name in failing:
            rules.append({"match": [f"eks describe-cluster --name {name}"], "error": failing[name]})
        else:
            rules.append({"match": [f"eks describe-cluster --name {name}"],
                          "body": {"cluster": {"name": name, "version": version,
                                               "platformVersion": "eks.12", "status": "ACTIVE"}}})
    if calendar_error:
        rules.append({"match": ["eks describe-cluster-versions"], "error": calendar_error})
    else:
        rules.append({"match": ["eks describe-cluster-versions"], "body": {"clusterVersions": list(calendar)}})
    return run_fetcher(FETCHER, tmp_path, rules, env=env)


def test_the_newest_supported_version_is_current(tmp_path):
    run = _run(tmp_path, {"platform-prod": "1.32"},
               calendar=[_calendar_entry("1.31", eos_in=200), _calendar_entry("1.32", eos_in=500)])
    assert run.proc.returncode == 0, run.proc.stderr
    (row,) = run.evidence["results"]
    assert row["status"] == "current"
    assert row["observed"] == "1.32" and row["latest_available"] == "1.32"
    assert row["support_status"] == "STANDARD_SUPPORT"
    assert row["reference_source"] == "api"
    assert row["days_behind"] is None, "a cluster on the newest version is not behind by any days"
    assert row["platform_version"] == "eks.12"
    assert run.summary["current"] == 1 and run.summary["latest_available_version"] == "1.32"


def test_an_older_but_still_supported_version_is_behind_not_past_threshold(tmp_path):
    run = _run(tmp_path, {"platform-prod": "1.31"},
               calendar=[_calendar_entry("1.31", eos_in=200), _calendar_entry("1.32", eos_in=500, released_ago=90)])
    assert run.proc.returncode == 0, run.proc.stderr
    (row,) = run.evidence["results"]
    assert row["status"] == "behind"
    assert row["latest_available"] == "1.32"
    assert row["available_since"] is not None and row["days_behind"] == 90
    assert run.summary["behind"] == 1 and run.summary["past_threshold"] == 0


def test_too_little_standard_support_left_is_past_threshold_while_still_supported(tmp_path):
    run = _run(tmp_path, {"platform-prod": "1.31"}, calendar=[_calendar_entry("1.31", eos_in=10)])
    assert run.proc.returncode == 0, run.proc.stderr
    (row,) = run.evidence["results"]
    assert row["support_status"] == "STANDARD_SUPPORT"
    # floor() of a window set 10 days out and read a moment later: 9 or 10, never 11.
    assert row["days_until_end_of_standard_support"] in {9, 10}
    assert row["status"] == "past_threshold"
    assert run.summary["clusters_past_threshold"] == ["platform-prod"]


def test_the_required_margin_is_configurable(tmp_path):
    run = _run(tmp_path, {"platform-prod": "1.31"}, calendar=[_calendar_entry("1.31", eos_in=10)],
               env={"EKS_MIN_DAYS_BEFORE_EOS": "5"})
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.evidence["results"][0]["status"] == "current"
    assert run.summary["min_days_before_end_of_standard_support"] == 5


def test_extended_support_is_past_threshold_however_many_days_are_left(tmp_path):
    run = _run(tmp_path, {"platform-prod": "1.28"},
               calendar=[_calendar_entry("1.28", status="EXTENDED_SUPPORT", eos_in=-30),
                         _calendar_entry("1.32", eos_in=500)])
    assert run.proc.returncode == 0, run.proc.stderr
    (row,) = run.evidence["results"]
    assert row["support_status"] == "EXTENDED_SUPPORT" and row["status"] == "past_threshold"
    assert row["days_until_end_of_standard_support"] in {-31, -30}


def test_a_version_in_no_calendar_is_unavailable_not_current(tmp_path):
    run = _run(tmp_path, {"platform-prod": "1.99"}, calendar=[_calendar_entry("1.32")])
    assert run.proc.returncode == 0, run.proc.stderr
    (row,) = run.evidence["results"]
    assert row["status"] == "unavailable"
    assert row["support_status"] is None and row["days_until_end_of_standard_support"] is None
    assert run.summary["unavailable"] == 1 and run.summary["current"] == 0


def test_the_configured_calendar_takes_over_where_the_api_is_unavailable(tmp_path):
    calendar = json.dumps({
        "1.31": {"status": "STANDARD_SUPPORT", "end_of_standard_support": _in_days(300)},
        "1.32": {"status": "STANDARD_SUPPORT", "end_of_standard_support": _in_days(600),
                 "release_date": _ago(45)},
    })
    run = _run(tmp_path, {"platform-prod": "1.31"}, calendar_error=UNAVAILABLE,
               env={"EKS_SUPPORT_CALENDAR": calendar})
    assert run.proc.returncode == 0, run.proc.stderr
    (row,) = run.evidence["results"]
    assert row["reference_source"] == "config", "the evidence must say the dates are not AWS's"
    assert row["status"] == "behind" and row["latest_available"] == "1.32"
    assert run.summary["reference_source"] == "config"
    assert run.metadata["support_calendar_versions"] == 2


def test_an_unavailable_api_with_no_configured_calendar_fails_rather_than_passing(tmp_path):
    run = _run(tmp_path, {"platform-prod": "1.31"}, calendar_error=UNAVAILABLE)
    assert run.proc.returncode == 1
    (row,) = run.evidence["results"]
    assert row["status"] == "unavailable" and row["reference_source"] == "none"
    assert run.summary["reference_source"] == "none"
    assert run.metadata["api_failures"][0]["operation"] == "eks:DescribeClusterVersions"
    assert "no support_calendar is configured" in run.status["error"]


def test_a_failed_describe_keeps_the_cluster_and_fails_the_run(tmp_path):
    denied = ("An error occurred (AccessDeniedException) when calling the DescribeCluster operation: "
              "not authorized to perform: eks:DescribeCluster")
    run = _run(tmp_path, {"good": "1.32", "denied": "1.32"},
               calendar=[_calendar_entry("1.32")], describe_errors=[("denied", denied)])
    assert run.proc.returncode == 1
    rows = {r["resource"]: r for r in run.evidence["results"]}
    assert rows["denied"]["observed"] is None and rows["denied"]["status"] == "unavailable"
    assert rows["good"]["status"] == "current"
    assert run.status["code"] == "not_authorized"


def test_a_region_with_no_clusters_is_empty_not_failed(tmp_path):
    run = _run(tmp_path, {}, calendar=[_calendar_entry("1.32")])
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.evidence["results"] == [] and run.summary["clusters"] == 0
    assert not run.called("eks describe-cluster --name")


def test_a_malformed_calendar_is_bad_config(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, [IDENTITY_RULE],
                      env={"EKS_SUPPORT_CALENDAR": "1.31,1.32"}, expect_evidence=False)
    assert run.proc.returncode == 1
    assert run.status["code"] == "bad_config"
    assert "EKS_SUPPORT_CALENDAR" in run.status["error"]


def test_versions_sort_by_number_so_one_nine_is_not_newer_than_one_thirty_two(tmp_path):
    run = _run(tmp_path, {"platform-prod": "1.32"},
               calendar=[_calendar_entry("1.9"), _calendar_entry("1.32"), _calendar_entry("1.31")])
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.summary["latest_available_version"] == "1.32"
    assert run.evidence["results"][0]["status"] == "current"


def test_summary_fields_match_the_instructions(tmp_path, assert_summary_documented):
    run = _run(tmp_path, {"a": "1.31", "b": "1.99"},
               calendar=[_calendar_entry("1.31", eos_in=10), _calendar_entry("1.32")])
    assert_summary_documented("aws/eks_cluster_version_support", run.summary)
