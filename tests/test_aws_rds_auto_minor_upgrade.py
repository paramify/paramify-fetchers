"""aws_rds_auto_minor_upgrade reports the auto-minor-upgrade setting on every RDS resource.

What the test holds the fetcher to: an absent AutoMinorVersionUpgrade field is
null and not false, so a missing field cannot read as a correct setting; an
excluded identifier keeps its row but leaves every count; an empty maintenance
window is "missing" just as an absent one is; and a failed list call fails the
run with a classified code rather than reporting an empty, healthy account.
"""
from __future__ import annotations

import shutil

import pytest

from tests.aws_cli_fake import IDENTITY_RULE, run_fetcher

pytestmark = [pytest.mark.shell_only, pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("jq")), reason="requires bash and jq"
)]

FETCHER = "rds_auto_minor_upgrade"
DENIED = ("An error occurred (AccessDeniedException) when calling the DescribeDBClusters "
          "operation: not authorized to perform: rds:DescribeDBClusters")


def _instance(name, *, auto=True, window="sun:05:00-sun:06:00", cluster=None, version="16.4"):
    row = {
        "DBInstanceIdentifier": name,
        "Engine": "postgres",
        "EngineVersion": version,
        "PreferredMaintenanceWindow": window,
    }
    if auto is not None:
        row["AutoMinorVersionUpgrade"] = auto
    if cluster is not None:
        row["DBClusterIdentifier"] = cluster
    return row


def _cluster(name, *, auto=True, window="mon:03:00-mon:04:00", version="15.5"):
    row = {
        "DBClusterIdentifier": name,
        "Engine": "aurora-postgresql",
        "EngineVersion": version,
        "PreferredMaintenanceWindow": window,
    }
    if auto is not None:
        row["AutoMinorVersionUpgrade"] = auto
    return row


def _rules(instances=(), clusters=()):
    return [
        IDENTITY_RULE,
        {"match": ["rds describe-db-instances"], "body": {"DBInstances": list(instances)}},
        {"match": ["rds describe-db-clusters"], "body": {"DBClusters": list(clusters)}},
    ]


def test_every_instance_and_cluster_gets_a_row(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules([_instance("db-one")], [_cluster("cluster-one")]))
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.metadata["account_id"] == "111122223333"
    assert run.metadata["partial_failure"] is False and run.metadata["api_failures"] == []
    assert run.evidence["results"] == [
        {
            "identifier": "db-one", "kind": "instance", "engine": "postgres",
            "engine_version": "16.4", "auto_minor_version_upgrade": True,
            "preferred_maintenance_window": "sun:05:00-sun:06:00",
            "cluster_identifier": None, "excluded": False,
        },
        {
            "identifier": "cluster-one", "kind": "cluster", "engine": "aurora-postgresql",
            "engine_version": "15.5", "auto_minor_version_upgrade": True,
            "preferred_maintenance_window": "mon:03:00-mon:04:00",
            "cluster_identifier": None, "excluded": False,
        },
    ]
    assert run.summary["total"] == 2 and run.summary["auto_minor_upgrade_enabled"] == 2
    assert run.summary["missing_auto_minor_upgrade"] == []


def test_a_disabled_setting_is_named_in_the_summary(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules(
        [_instance("db-on"), _instance("db-off", auto=False)], [_cluster("cluster-off", auto=False)]))
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.summary["missing_auto_minor_upgrade"] == ["db-off", "cluster-off"]
    assert run.summary["auto_minor_upgrade_enabled"] == 1
    assert run.summary["auto_minor_upgrade_unknown"] == []


def test_an_absent_flag_is_unknown_not_disabled(tmp_path):
    """A cluster whose engine returns no AutoMinorVersionUpgrade must not read as false."""
    run = run_fetcher(FETCHER, tmp_path, _rules([], [_cluster("cluster-silent", auto=None)]))
    assert run.proc.returncode == 0, run.proc.stderr
    (row,) = run.evidence["results"]
    assert row["auto_minor_version_upgrade"] is None
    assert run.summary["auto_minor_upgrade_unknown"] == ["cluster-silent"]
    assert run.summary["missing_auto_minor_upgrade"] == []
    assert run.summary["auto_minor_upgrade_enabled"] == 0


def test_an_empty_maintenance_window_counts_as_missing(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules(
        [_instance("db-windowed"), _instance("db-blank", window=""), _instance("db-absent", window=None)]))
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.summary["missing_maintenance_window"] == ["db-blank", "db-absent"]


def test_an_excluded_identifier_keeps_its_row_but_leaves_the_counts(tmp_path):
    run = run_fetcher(
        FETCHER, tmp_path,
        _rules([_instance("db-kept"), _instance("db-legacy", auto=False)]),
        env={"RDS_EXCLUDE_IDENTIFIERS": " db-legacy , "},
    )
    assert run.proc.returncode == 0, run.proc.stderr
    rows = {r["identifier"]: r for r in run.evidence["results"]}
    assert rows["db-legacy"]["excluded"] is True and rows["db-kept"]["excluded"] is False
    assert run.summary["total"] == 1
    assert run.summary["missing_auto_minor_upgrade"] == []
    assert run.summary["excluded"] == ["db-legacy"]


def test_an_aurora_member_instance_names_its_cluster(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules(
        [_instance("cluster-one-az1", cluster="cluster-one")], [_cluster("cluster-one")]))
    assert run.proc.returncode == 0, run.proc.stderr
    member = run.evidence["results"][0]
    assert member["kind"] == "instance" and member["cluster_identifier"] == "cluster-one"
    assert run.evidence["results"][1]["cluster_identifier"] is None


def test_a_denied_cluster_call_fails_the_run_and_is_not_an_empty_account(tmp_path):
    rules = [
        IDENTITY_RULE,
        {"match": ["rds describe-db-instances"], "body": {"DBInstances": [_instance("db-one")]}},
        {"match": ["rds describe-db-clusters"], "error": DENIED},
    ]
    run = run_fetcher(FETCHER, tmp_path, rules)
    assert run.proc.returncode == 1
    assert [r["identifier"] for r in run.evidence["results"]] == ["db-one"]
    assert run.metadata["partial_failure"] is True
    (failure,) = run.metadata["api_failures"]
    assert failure["operation"] == "rds:DescribeDBClusters"
    assert failure["type"] == "not_authorized"
    assert run.status["code"] == "not_authorized"
    assert "describe-db-clusters failed" in run.status["error"]


def test_expired_credentials_are_reported_as_auth_failed(tmp_path):
    expired = ("An error occurred (ExpiredToken) when calling the DescribeDBInstances operation: "
               "The security token included in the request is expired")
    rules = [
        IDENTITY_RULE,
        {"match": ["rds describe-db-instances"], "error": expired},
        {"match": ["rds describe-db-clusters"], "error": expired},
    ]
    run = run_fetcher(FETCHER, tmp_path, rules)
    assert run.proc.returncode == 1
    assert run.evidence["results"] == []
    assert run.status["code"] == "auth_failed"


def test_summary_fields_match_the_instructions(tmp_path, assert_summary_documented):
    run = run_fetcher(FETCHER, tmp_path, _rules(
        [_instance("db-off", auto=False, window=""), _instance("db-silent", auto=None)],
        [_cluster("cluster-one")]))
    assert_summary_documented("aws/rds_auto_minor_upgrade", run.summary)
