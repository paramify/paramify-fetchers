"""aws_rds_pending_maintenance measures minor-version lag and reads pending maintenance.

The audit this came from had automatic minor upgrade switched on while production
sat three minors behind, because none of the newer versions was an AWS
auto-upgrade target. So the test holds the fetcher to the distinctions that made
that invisible: an unrecognized engine version is "unavailable", never "current";
a resource that is behind with no AutoUpgrade target is named on its own; and
the engine-version lookup runs once per distinct engine/version pair rather than
once per resource, so an Aurora cluster and its members cost one call.
"""
from __future__ import annotations

import shutil

import pytest

from tests.aws_cli_fake import IDENTITY_RULE, run_fetcher

pytestmark = [pytest.mark.shell_only, pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("jq")), reason="requires bash and jq"
)]

FETCHER = "rds_pending_maintenance"
ACCOUNT = "111122223333"


def _arn(kind: str, name: str) -> str:
    return f"arn:aws:rds:us-gov-west-1:{ACCOUNT}:{kind}:{name}"


def _instance(name, *, engine="postgres", version="16.1", cluster=None):
    row = {
        "DBInstanceIdentifier": name,
        "DBInstanceArn": _arn("db", name),
        "Engine": engine,
        "EngineVersion": version,
    }
    if cluster:
        row["DBClusterIdentifier"] = cluster
    return row


def _cluster(name, *, engine="aurora-postgresql", version="15.4"):
    return {
        "DBClusterIdentifier": name,
        "DBClusterArn": _arn("cluster", name),
        "Engine": engine,
        "EngineVersion": version,
    }


def _target(version, *, auto=False, major=False):
    return {"EngineVersion": version, "AutoUpgrade": auto, "IsMajorVersionUpgrade": major}


def _versions_rule(engine, version, targets, *, recognized=True):
    body = {"DBEngineVersions": [{"Engine": engine, "EngineVersion": version,
                                  "ValidUpgradeTarget": list(targets)}]} if recognized else {"DBEngineVersions": []}
    return {"match": [f"rds describe-db-engine-versions --engine {engine} --engine-version {version}"], "body": body}


def _rules(instances=(), clusters=(), version_rules=(), pending=()):
    return [
        IDENTITY_RULE,
        {"match": ["rds describe-db-instances"], "body": {"DBInstances": list(instances)}},
        {"match": ["rds describe-db-clusters"], "body": {"DBClusters": list(clusters)}},
        *version_rules,
        {"match": ["rds describe-pending-maintenance-actions"],
         "body": {"PendingMaintenanceActions": list(pending)}},
    ]


def test_a_current_engine_has_no_lag_and_no_pending_work(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules(
        [_instance("db-one", version="16.4")],
        version_rules=[_versions_rule("postgres", "16.4", [])]))
    assert run.proc.returncode == 0, run.proc.stderr
    (row,) = run.evidence["results"]
    assert row["status"] == "current"
    assert row["minor_versions_behind"] == 0 and row["latest_available"] is None
    assert row["available_since"] is None and row["days_behind"] is None
    assert row["reference_source"] == "rds:DescribeDBEngineVersions"
    assert row["pending_actions"] == []
    assert run.summary["current"] == 1 and run.summary["past_threshold"] == 0


def test_three_minors_behind_with_no_auto_target_is_past_threshold_and_named(tmp_path):
    """The audit's actual finding: auto minor upgrade on, engine three minors behind."""
    run = run_fetcher(FETCHER, tmp_path, _rules(
        [_instance("db-stale", version="16.1")],
        version_rules=[_versions_rule("postgres", "16.1", [
            _target("16.2"), _target("16.3"), _target("16.4"), _target("17.2", major=True)])]))
    assert run.proc.returncode == 0, run.proc.stderr
    (row,) = run.evidence["results"]
    assert row["minor_versions_behind"] == 3, "the major-version target must not be counted"
    assert row["latest_available"] == "16.4"
    assert row["auto_upgrade_target_available"] is False
    assert row["status"] == "past_threshold"
    assert run.summary["resources_past_threshold"] == ["db-stale"]
    assert run.summary["no_auto_upgrade_target"] == ["db-stale"]


def test_one_minor_behind_is_within_the_default_allowance(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules(
        [_instance("db-near", version="16.3")],
        version_rules=[_versions_rule("postgres", "16.3", [_target("16.4", auto=True)])]))
    assert run.proc.returncode == 0, run.proc.stderr
    (row,) = run.evidence["results"]
    assert row["status"] == "behind" and row["auto_upgrade_target_available"] is True
    assert run.summary["behind"] == 1 and run.summary["no_auto_upgrade_target"] == []
    assert run.summary["max_minor_versions_behind"] == 1


def test_the_allowance_is_configurable(tmp_path):
    run = run_fetcher(
        FETCHER, tmp_path,
        _rules([_instance("db-stale", version="16.1")],
               version_rules=[_versions_rule("postgres", "16.1", [_target("16.2"), _target("16.3")])]),
        env={"RDS_MAX_MINOR_VERSIONS_BEHIND": "2"})
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.evidence["results"][0]["status"] == "behind"
    assert run.summary["max_minor_versions_behind"] == 2


def test_a_non_numeric_allowance_is_bad_config_not_a_silent_default(tmp_path):
    run = run_fetcher(
        FETCHER, tmp_path, [IDENTITY_RULE],
        env={"RDS_MAX_MINOR_VERSIONS_BEHIND": "lots"}, expect_evidence=False)
    assert run.proc.returncode == 1
    assert run.evidence is None, "a bad config value must stop before any collection"
    assert run.status["code"] == "bad_config"
    assert "RDS_MAX_MINOR_VERSIONS_BEHIND" in run.status["error"]


def test_an_unrecognized_engine_version_is_unavailable_not_current(tmp_path):
    """Rule 5 of the spec: a failed lookup must never read as a passing one."""
    run = run_fetcher(FETCHER, tmp_path, _rules(
        [_instance("db-odd", version="16.99")],
        version_rules=[_versions_rule("postgres", "16.99", [], recognized=False)]))
    assert run.proc.returncode == 0, run.proc.stderr
    (row,) = run.evidence["results"]
    assert row["status"] == "unavailable"
    assert row["minor_versions_behind"] is None and row["auto_upgrade_target_available"] is None
    assert run.summary["unavailable"] == 1 and run.summary["current"] == 0


def test_a_failed_upgrade_target_lookup_is_unavailable_and_fails_the_run(tmp_path):
    rules = _rules([_instance("db-one", version="16.1")], version_rules=[
        {"match": ["rds describe-db-engine-versions"],
         "error": "An error occurred (AccessDeniedException) when calling the DescribeDBEngineVersions "
                  "operation: not authorized to perform: rds:DescribeDBEngineVersions"}])
    run = run_fetcher(FETCHER, tmp_path, rules)
    assert run.proc.returncode == 1
    assert run.evidence["results"][0]["status"] == "unavailable"
    assert run.summary["unavailable"] == 1
    assert run.status["code"] == "not_authorized"
    assert run.metadata["api_failures"][0]["operation"] == "rds:DescribeDBEngineVersions"


def test_a_forced_apply_date_in_the_past_is_flagged(tmp_path):
    pending = [{
        "ResourceIdentifier": _arn("db", "db-one"),
        "PendingMaintenanceActionDetails": [
            {"Action": "system-update", "Description": "New Operating System update is available",
             "AutoAppliedAfterDate": None, "ForcedApplyDate": "2020-01-01T00:00:00+00:00",
             "CurrentApplyDate": "2020-01-01T00:00:00+00:00", "OptInStatus": ""},
            {"Action": "db-upgrade", "Description": "Engine minor version upgrade",
             "AutoAppliedAfterDate": "2099-01-01T00:00:00+00:00", "ForcedApplyDate": "2099-02-01T00:00:00+00:00",
             "CurrentApplyDate": "2099-01-01T00:00:00+00:00", "OptInStatus": ""},
        ],
    }]
    run = run_fetcher(FETCHER, tmp_path, _rules(
        [_instance("db-one", version="16.4")],
        version_rules=[_versions_rule("postgres", "16.4", [])], pending=pending))
    assert run.proc.returncode == 0, run.proc.stderr
    (row,) = run.evidence["results"]
    overdue, future = row["pending_actions"]
    assert overdue["action"] == "system-update" and overdue["forced_apply_in_the_past"] is True
    assert future["forced_apply_in_the_past"] is False
    assert run.summary["pending_actions"] == 2
    assert run.summary["resources_with_pending_actions"] == ["db-one"]
    assert run.summary["forced_apply_in_the_past"] == ["db-one"]


def test_an_optional_update_with_no_dates_is_recorded_without_claiming_it_is_overdue(tmp_path):
    pending = [{
        "ResourceIdentifier": _arn("db", "db-one"),
        "PendingMaintenanceActionDetails": [
            {"Action": "system-update", "Description": "New Operating System update is available",
             "OptInStatus": ""}],
    }]
    run = run_fetcher(FETCHER, tmp_path, _rules(
        [_instance("db-one", version="16.4")],
        version_rules=[_versions_rule("postgres", "16.4", [])], pending=pending))
    assert run.proc.returncode == 0, run.proc.stderr
    (action,) = run.evidence["results"][0]["pending_actions"]
    assert action["auto_applied_after"] is None and action["forced_apply"] is None
    assert action["forced_apply_in_the_past"] is False
    assert run.summary["forced_apply_in_the_past"] == []


def test_one_lookup_per_engine_version_pair_not_per_resource(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules(
        [_instance("c1-az1", engine="aurora-postgresql", version="15.4", cluster="c1"),
         _instance("c1-az2", engine="aurora-postgresql", version="15.4", cluster="c1")],
        [_cluster("c1", version="15.4")],
        version_rules=[_versions_rule("aurora-postgresql", "15.4", [_target("15.5")])]))
    assert run.proc.returncode == 0, run.proc.stderr
    lookups = [c for c in run.calls if "describe-db-engine-versions" in c]
    assert len(lookups) == 1, lookups
    assert {r["status"] for r in run.evidence["results"]} == {"behind"}
    assert run.evidence["results"][0]["cluster_identifier"] == "c1"


def test_aurora_mysql_style_versions_sort_by_number_not_by_text(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules(
        clusters=[_cluster("c1", engine="aurora-mysql", version="8.0.mysql_aurora.3.05.2")],
        version_rules=[_versions_rule("aurora-mysql", "8.0.mysql_aurora.3.05.2", [
            _target("8.0.mysql_aurora.3.05.10"), _target("8.0.mysql_aurora.3.05.9")])]))
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.evidence["results"][0]["latest_available"] == "8.0.mysql_aurora.3.05.10"


def test_an_excluded_identifier_keeps_its_row_but_leaves_the_counts(tmp_path):
    run = run_fetcher(
        FETCHER, tmp_path,
        _rules([_instance("db-kept", version="16.4"), _instance("db-legacy", version="16.1")],
               version_rules=[_versions_rule("postgres", "16.4", []),
                              _versions_rule("postgres", "16.1", [_target("16.2"), _target("16.3"), _target("16.4")])]),
        env={"RDS_EXCLUDE_IDENTIFIERS": "db-legacy"})
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.summary["total"] == 1 and run.summary["past_threshold"] == 0
    assert run.summary["excluded"] == ["db-legacy"]
    assert [r["excluded"] for r in run.evidence["results"]] == [False, True]


def test_summary_fields_match_the_instructions(tmp_path, assert_summary_documented):
    run = run_fetcher(FETCHER, tmp_path, _rules(
        [_instance("db-one", version="16.1")],
        version_rules=[_versions_rule("postgres", "16.1", [_target("16.2"), _target("16.3")])],
        pending=[{"ResourceIdentifier": _arn("db", "db-one"),
                  "PendingMaintenanceActionDetails": [{"Action": "system-update",
                                                       "ForcedApplyDate": "2020-01-01T00:00:00+00:00"}]}]))
    assert_summary_documented("aws/rds_pending_maintenance", run.summary)
