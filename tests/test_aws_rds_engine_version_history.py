"""aws_rds_engine_version_history rebuilds a version timeline from snapshot metadata.

RDS keeps its own event log for 14 days, so upgrade history has to be
reconstructed. The test holds the fetcher to what makes that reconstruction
usable: a timeline entry per version CHANGE rather than per snapshot (a daily
automated snapshot would otherwise give hundreds of identical rows), snapshots
ordered by creation time whatever order the API returned them in, the lookback
window enforced, and no snapshot identifier anywhere in the output — their names
carry internal naming and the repo is public.
"""
from __future__ import annotations

import shutil
from datetime import datetime, timedelta, timezone

import pytest

from tests.aws_cli_fake import IDENTITY_RULE, run_fetcher

pytestmark = [pytest.mark.shell_only, pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("jq")), reason="requires bash and jq"
)]

FETCHER = "rds_engine_version_history"


# Frozen once: _ago() is called both when building a snapshot and when asserting
# on it, and a run that straddles a second would otherwise disagree with itself.
_NOW = datetime.now(timezone.utc)


def _ago(days: int) -> str:
    return (_NOW - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def _snap(source, version, days_ago, *, cluster=False, name=None):
    key = "DBClusterIdentifier" if cluster else "DBInstanceIdentifier"
    id_key = "DBClusterSnapshotIdentifier" if cluster else "DBSnapshotIdentifier"
    return {key: source, id_key: name or f"rds:{source}-{days_ago}",
            "EngineVersion": version, "SnapshotCreateTime": _ago(days_ago)}


def _rules(*, automated=(), manual=(), awsbackup=(),
           cluster_automated=(), cluster_manual=(), cluster_awsbackup=(), errors=()):
    rules = [IDENTITY_RULE, *errors]
    for kind, lists in (("db-snapshots", {"automated": automated, "manual": manual, "awsbackup": awsbackup}),
                        ("db-cluster-snapshots", {"automated": cluster_automated, "manual": cluster_manual,
                                                  "awsbackup": cluster_awsbackup})):
        key = "DBClusterSnapshots" if "cluster" in kind else "DBSnapshots"
        for snapshot_type, rows in lists.items():
            rules.append({
                "match": [f"rds describe-{kind} --snapshot-type {snapshot_type}"],
                "body": {key: list(rows)},
            })
    return rules


def test_a_version_change_is_one_entry_not_one_per_snapshot(tmp_path):
    automated = [_snap("db-one", "16.1", d) for d in (30, 29, 28)] + \
                [_snap("db-one", "16.4", d) for d in (10, 9, 8)]
    run = run_fetcher(FETCHER, tmp_path, _rules(automated=automated))
    assert run.proc.returncode == 0, run.proc.stderr
    (row,) = run.evidence["results"]
    assert row["identifier"] == "db-one" and row["kind"] == "instance"
    assert row["snapshots_read"] == 6
    assert [e["version"] for e in row["timeline"]] == ["16.1", "16.4"]
    assert row["timeline"][0]["first_seen_at"] == _ago(30)
    assert row["timeline"][1]["first_seen_at"] == _ago(10)
    assert row["current_version"] == "16.4" and row["last_change_at"] == _ago(10)
    assert run.summary["version_changes"] == 1 and run.summary["resources"] == 1


def test_snapshots_are_ordered_by_time_not_by_api_order(tmp_path):
    """The API returns no guaranteed order, and an unsorted read inverts the timeline."""
    automated = [_snap("db-one", "16.4", 5), _snap("db-one", "16.1", 50), _snap("db-one", "16.2", 20)]
    run = run_fetcher(FETCHER, tmp_path, _rules(automated=automated))
    assert run.proc.returncode == 0, run.proc.stderr
    (row,) = run.evidence["results"]
    assert [e["version"] for e in row["timeline"]] == ["16.1", "16.2", "16.4"]
    assert row["current_version"] == "16.4"


def test_a_resource_whose_version_never_changed_has_one_entry_and_no_change_date(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules(
        automated=[_snap("db-steady", "16.4", d) for d in (40, 20, 1)]))
    assert run.proc.returncode == 0, run.proc.stderr
    (row,) = run.evidence["results"]
    assert len(row["timeline"]) == 1 and row["last_change_at"] is None
    assert run.summary["version_changes"] == 0
    assert run.summary["resources_with_one_version"] == 1


def test_every_snapshot_type_feeds_one_timeline(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules(
        awsbackup=[_snap("db-one", "15.5", 380)],
        manual=[_snap("db-one", "16.1", 200)],
        automated=[_snap("db-one", "16.4", 3)]))
    assert run.proc.returncode == 0, run.proc.stderr
    (row,) = run.evidence["results"]
    assert [(e["version"], e["snapshot_type"]) for e in row["timeline"]] == [
        ("15.5", "awsbackup"), ("16.1", "manual"), ("16.4", "automated")]


def test_snapshots_outside_the_lookback_window_are_dropped(tmp_path):
    rules = _rules(manual=[_snap("db-one", "14.9", 500), _snap("db-one", "16.4", 10)])
    run = run_fetcher(FETCHER, tmp_path, rules)
    assert run.proc.returncode == 0, run.proc.stderr
    (row,) = run.evidence["results"]
    assert [e["version"] for e in row["timeline"]] == ["16.4"]
    assert row["snapshots_read"] == 1

    run = run_fetcher(FETCHER, tmp_path / "wide", rules, env={"RDS_HISTORY_LOOKBACK_DAYS": "600"})
    assert run.proc.returncode == 0, run.proc.stderr
    assert [e["version"] for e in run.evidence["results"][0]["timeline"]] == ["14.9", "16.4"]
    assert run.summary["lookback_days"] == 600


def test_clusters_and_instances_both_get_timelines(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules(
        automated=[_snap("db-one", "16.4", 5)],
        cluster_automated=[_snap("c1", "15.4", 60, cluster=True), _snap("c1", "15.5", 5, cluster=True)]))
    assert run.proc.returncode == 0, run.proc.stderr
    rows = {r["identifier"]: r for r in run.evidence["results"]}
    assert rows["c1"]["kind"] == "cluster" and len(rows["c1"]["timeline"]) == 2
    assert rows["db-one"]["kind"] == "instance"
    assert run.summary["resources"] == 2


def test_no_snapshot_identifier_reaches_the_output(tmp_path):
    """Snapshot names carry internal naming; the claim needs only version and time."""
    run = run_fetcher(FETCHER, tmp_path, _rules(
        manual=[_snap("db-one", "16.4", 5, name="prod-eu-tenant-acme-pre-upgrade")]))
    assert run.proc.returncode == 0, run.proc.stderr
    import json
    assert "prod-eu-tenant-acme" not in json.dumps(run.evidence)


def test_a_denied_snapshot_call_fails_the_run_and_is_marked_partial(tmp_path):
    denied = ("An error occurred (AccessDeniedException) when calling the DescribeDBSnapshots "
              "operation: not authorized to perform: rds:DescribeDBSnapshots")
    rules = _rules(cluster_automated=[_snap("c1", "15.5", 5, cluster=True)],
                   errors=[{"match": ["rds describe-db-snapshots --snapshot-type manual"], "error": denied}])
    run = run_fetcher(FETCHER, tmp_path, rules)
    assert run.proc.returncode == 1
    assert run.metadata["partial_failure"] is True
    assert run.metadata["api_failures"][0]["operation"] == "rds:DescribeDBSnapshots"
    assert run.status["code"] == "not_authorized"
    assert [r["identifier"] for r in run.evidence["results"]] == ["c1"]


def test_an_account_with_no_snapshots_is_empty_not_failed(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules())
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.evidence["results"] == []
    assert run.summary == {"lookback_days": 400, "resources": 0, "snapshots_read": 0,
                           "version_changes": 0, "resources_with_one_version": 0}


def test_a_non_numeric_lookback_is_bad_config(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, [IDENTITY_RULE],
                      env={"RDS_HISTORY_LOOKBACK_DAYS": "a year"}, expect_evidence=False)
    assert run.proc.returncode == 1
    assert run.status["code"] == "bad_config"
    assert "RDS_HISTORY_LOOKBACK_DAYS" in run.status["error"]


def test_summary_fields_match_the_instructions(tmp_path, assert_summary_documented):
    run = run_fetcher(FETCHER, tmp_path, _rules(
        automated=[_snap("db-one", "16.1", 30), _snap("db-one", "16.4", 5), _snap("db-two", "16.4", 5)]))
    assert_summary_documented("aws/rds_engine_version_history", run.summary)
