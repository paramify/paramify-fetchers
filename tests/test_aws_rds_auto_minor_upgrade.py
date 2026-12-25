"""aws_rds_auto_minor_upgrade reports the auto-minor-upgrade setting on every RDS resource.

What the test holds the fetcher to: an absent AutoMinorVersionUpgrade field is
null and not false, so a missing field cannot read as a correct setting; an
excluded identifier keeps its row but leaves every count; an empty maintenance
window is "missing" just as an absent one is; and a failed list call fails the
run with a classified code rather than reporting an empty, healthy account.
"""
from __future__ import annotations

import pytest

pytest.importorskip("boto3")

from tests import aws_parity  # noqa: E402
from tests.aws_fake import on  # noqa: E402

FETCHER = "rds_auto_minor_upgrade"


def _run(tmp_path, rules, **env):
    tmp_path.mkdir(exist_ok=True)
    run = aws_parity.run_python(FETCHER, aws_parity.case(*rules, env=env), tmp_path)
    assert run["unexpected"] == []
    # A run that stops before it collects anything writes no evidence.
    return run | {"evidence": next(iter(run["files"].values()), None)}


def _instance(name, *, auto=True, window="sun:05:00-sun:06:00", cluster=None, version="16.4"):
    row = {
        "DBInstanceIdentifier": name,
        "Engine": "postgres",
        "EngineVersion": version,
    }
    if window is not None:
        row["PreferredMaintenanceWindow"] = window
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
        on("rds", "describe_db_instances", {"DBInstances": list(instances)}),
        on("rds", "describe_db_clusters", {"DBClusters": list(clusters)}),
    ]


def test_every_instance_and_cluster_gets_a_row(tmp_path):
    run = _run(tmp_path, _rules([_instance("db-one")], [_cluster("cluster-one")]))
    assert run["exit"] == 0, run["stderr"]
    assert run["evidence"]["metadata"]["account_id"] == "111122223333"
    assert run["evidence"]["metadata"]["partial_failure"] is False and run["evidence"]["metadata"]["api_failures"] == []
    assert run["evidence"]["results"] == [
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
    assert run["evidence"]["summary"]["total"] == 2 and run["evidence"]["summary"]["auto_minor_upgrade_enabled"] == 2
    assert run["evidence"]["summary"]["missing_auto_minor_upgrade"] == []


def test_a_disabled_setting_is_named_in_the_summary(tmp_path):
    run = _run(tmp_path, _rules(
        [_instance("db-on"), _instance("db-off", auto=False)], [_cluster("cluster-off", auto=False)]))
    assert run["exit"] == 0, run["stderr"]
    assert run["evidence"]["summary"]["missing_auto_minor_upgrade"] == ["db-off", "cluster-off"]
    assert run["evidence"]["summary"]["auto_minor_upgrade_enabled"] == 1
    assert run["evidence"]["summary"]["auto_minor_upgrade_unknown"] == []


def test_an_absent_flag_is_unknown_not_disabled(tmp_path):
    """A cluster whose engine returns no AutoMinorVersionUpgrade must not read as false."""
    run = _run(tmp_path, _rules([], [_cluster("cluster-silent", auto=None)]))
    assert run["exit"] == 0, run["stderr"]
    (row,) = run["evidence"]["results"]
    assert row["auto_minor_version_upgrade"] is None
    assert run["evidence"]["summary"]["auto_minor_upgrade_unknown"] == ["cluster-silent"]
    assert run["evidence"]["summary"]["missing_auto_minor_upgrade"] == []
    assert run["evidence"]["summary"]["auto_minor_upgrade_enabled"] == 0


def test_an_empty_maintenance_window_counts_as_missing(tmp_path):
    run = _run(tmp_path, _rules(
        [_instance("db-windowed"), _instance("db-blank", window=""), _instance("db-absent", window=None)]))
    assert run["exit"] == 0, run["stderr"]
    assert run["evidence"]["summary"]["missing_maintenance_window"] == ["db-blank", "db-absent"]


def test_an_excluded_identifier_keeps_its_row_but_leaves_the_counts(tmp_path):
    run = _run(
        tmp_path,
        _rules([_instance("db-kept"), _instance("db-legacy", auto=False)]),
        RDS_EXCLUDE_IDENTIFIERS=" db-legacy , ",
    )
    assert run["exit"] == 0, run["stderr"]
    rows = {r["identifier"]: r for r in run["evidence"]["results"]}
    assert rows["db-legacy"]["excluded"] is True and rows["db-kept"]["excluded"] is False
    assert run["evidence"]["summary"]["total"] == 1
    assert run["evidence"]["summary"]["missing_auto_minor_upgrade"] == []
    assert run["evidence"]["summary"]["excluded"] == ["db-legacy"]


def test_an_aurora_member_instance_names_its_cluster(tmp_path):
    run = _run(tmp_path, _rules(
        [_instance("cluster-one-az1", cluster="cluster-one")], [_cluster("cluster-one")]))
    assert run["exit"] == 0, run["stderr"]
    member = run["evidence"]["results"][0]
    assert member["kind"] == "instance" and member["cluster_identifier"] == "cluster-one"
    assert run["evidence"]["results"][1]["cluster_identifier"] is None


def test_a_denied_cluster_call_fails_the_run_and_is_not_an_empty_account(tmp_path):
    rules = [
        on("rds", "describe_db_instances", {"DBInstances": [_instance("db-one")]}),
        on("rds", "describe_db_clusters", error="AccessDeniedException",
           message="not authorized to perform: rds:DescribeDBClusters"),
    ]
    run = _run(tmp_path, rules)
    assert run["exit"] == 1
    assert [r["identifier"] for r in run["evidence"]["results"]] == ["db-one"]
    assert run["evidence"]["metadata"]["partial_failure"] is True
    (failure,) = run["evidence"]["metadata"]["api_failures"]
    assert failure["operation"] == "rds:DescribeDBClusters"
    assert failure["type"] == "not_authorized"
    assert run["failure"]["code"] == "not_authorized"
    assert "describe-db-clusters failed" in run["failure"]["error"]


def test_expired_credentials_are_reported_as_auth_failed(tmp_path):
    expired = {"error": "ExpiredToken", "message": "The security token included in the request is expired"}
    rules = [
        on("rds", "describe_db_instances", **expired),
        on("rds", "describe_db_clusters", **expired),
    ]
    run = _run(tmp_path, rules)
    assert run["exit"] == 1
    assert run["evidence"]["results"] == []
    assert run["failure"]["code"] == "auth_failed"


def test_summary_fields_match_the_instructions(tmp_path, assert_summary_documented):
    run = _run(tmp_path, _rules(
        [_instance("db-off", auto=False, window=""), _instance("db-silent", auto=None)],
        [_cluster("cluster-one")]))
    assert_summary_documented("aws/rds_auto_minor_upgrade", run["evidence"]["summary"])
