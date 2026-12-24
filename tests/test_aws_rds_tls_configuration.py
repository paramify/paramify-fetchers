"""aws_rds_tls_configuration reports IAM database authentication next to TLS.

true, false and "AWS returned no value" must stay three different answers, and
clusters that could not be read must not look like an account with no clusters.
"""
from __future__ import annotations

import pytest

pytest.importorskip("boto3")

from tests import aws_parity  # noqa: E402
from tests.aws_fake import on  # noqa: E402

FETCHER = "rds_tls_configuration"


def _run(tmp_path, rules, **env):
    tmp_path.mkdir(exist_ok=True)
    run = aws_parity.run_python(FETCHER, aws_parity.case(*rules, env=env), tmp_path)
    assert run["unexpected"] == []
    # A run that stops before it collects anything writes no evidence.
    return run | {"evidence": next(iter(run["files"].values()), None)}


CERTS = [{"id": "rds-ca-example", "type": "CA", "valid_from": "2021-01-01T00:00:00+00:00",
          "valid_till": "2061-01-01T00:00:00+00:00"}]


def _present(row: dict) -> dict:
    """AWS leaves out a field that has no value."""
    return {k: v for k, v in row.items() if v is not None}


def _instance(id_: str, iam_auth, engine: str = "postgres", cluster=None) -> dict:
    return _present({
        "DBInstanceIdentifier": id_, "Engine": engine, "EngineVersion": "16.3", "CACertificateIdentifier": "rds-ca-example",
        "DBParameterGroups": [{"DBParameterGroupName": "example-pg", "ParameterApplyStatus": "in-sync"}],
        "DBInstanceStatus": "available", "DBClusterIdentifier": cluster, "IAMDatabaseAuthenticationEnabled": iam_auth})


def _cluster(id_: str, iam_auth, engine: str = "aurora-postgresql") -> dict:
    """The cluster as the evidence has it."""
    return {"cluster_id": id_, "engine": engine, "engine_version": "16.3", "cluster_status": "available",
            "iam_database_authentication_enabled": iam_auth}


def _rules(instances, clusters) -> list[dict]:
    """A list is a successful answer; None is a denied call."""
    def rule(operation, key, rows):
        return on("rds", operation, error="AccessDenied") if rows is None else on("rds", operation, {key: rows})
    names = {"cluster_id": "DBClusterIdentifier", "engine": "Engine", "engine_version": "EngineVersion", "cluster_status": "Status",
             "iam_database_authentication_enabled": "IAMDatabaseAuthenticationEnabled"}
    return [
        rule("describe_db_instances", "DBInstances", instances),
        rule("describe_db_clusters", "DBClusters",
             None if clusters is None else [_present({names[k]: v for k, v in c.items()}) for c in clusters]),
        rule("describe_db_parameters", "Parameters", [{
            "ParameterName": "rds.force_ssl", "ParameterValue": "1", "Source": "user", "ApplyMethod": "immediate",
            "AllowedValues": "0,1"}]),
        rule("describe_certificates", "Certificates", [{
            "CertificateIdentifier": c["id"], "CertificateType": c["type"], "ValidFrom": c["valid_from"], "ValidTill": c["valid_till"]}
            for c in CERTS]),
    ]


def test_instances_and_clusters_report_iam_authentication(tmp_path):
    clusters = [_cluster("cluster-on", True), _cluster("cluster-off", False), _cluster("cluster-silent", None)]
    run = _run(tmp_path, _rules(
        [_instance("db-on", True), _instance("db-off", False), _instance("db-silent", None, engine="oracle-ee"),
         _instance("db-member", False, engine="aurora-postgresql", cluster="cluster-on")], clusters))
    assert run["exit"] == 0, run["stderr"]
    results = run["evidence"]["results"]

    rows = {i["instance_id"]: i for i in results["instances"]}
    assert rows["db-on"]["iam_database_authentication_enabled"] is True
    assert rows["db-off"]["iam_database_authentication_enabled"] is False
    assert rows["db-silent"]["iam_database_authentication_enabled"] is None
    assert rows["db-member"]["db_cluster_identifier"] == "cluster-on" and rows["db-on"]["db_cluster_identifier"] is None
    assert rows["db-on"]["tls_configuration"]["force_ssl"] is True
    assert results["clusters"] == clusters
    assert results["summary"] == {
        "total_instances": 4, "force_ssl_enabled": 4, "require_secure_transport_enabled": 0, "ssl_enforced": 4,
        "tls_1_2_minimum_enforced": 0, "parameter_groups_in_sync": 4,
        "iam_database_authentication_enabled_instances": 1, "total_clusters": 3,
        "iam_database_authentication_enabled_clusters": 1}


def test_no_databases_is_zero_not_null(tmp_path):
    run = _run(tmp_path, _rules([], []))
    assert run["exit"] == 0, run["stderr"]
    results = run["evidence"]["results"]
    assert results["instances"] == [] and results["clusters"] == []
    assert results["summary"]["total_clusters"] == 0
    assert results["summary"]["iam_database_authentication_enabled_instances"] == 0
    assert results["summary"]["iam_database_authentication_enabled_clusters"] == 0


def test_denied_clusters_are_null_and_the_instances_are_kept(tmp_path):
    run = _run(tmp_path, _rules([_instance("db-on", True)], None))
    assert run["exit"] == 1 and run["failure"]["code"] == "not_authorized"
    assert "describe-db-clusters" in run["failure"]["error"]
    results = run["evidence"]["results"]
    assert results["clusters"] is None
    assert results["summary"]["total_clusters"] is None
    assert results["summary"]["iam_database_authentication_enabled_clusters"] is None
    assert results["instances"][0]["iam_database_authentication_enabled"] is True
    assert results["summary"]["ssl_enforced"] == 1 and results["ca_certificates"] == CERTS


def test_denied_instances_have_no_iam_authentication_count(tmp_path):
    run = _run(tmp_path, _rules(None, [_cluster("cluster-on", True)]))
    assert run["exit"] == 1
    summary = run["evidence"]["results"]["summary"]
    assert summary["iam_database_authentication_enabled_instances"] is None
    assert summary["iam_database_authentication_enabled_clusters"] == 1


def test_many_clusters_fit(tmp_path):
    """More than Linux's 128 KiB argv limit."""
    run = _run(tmp_path, _rules([], [_cluster(f"cluster-{n}", n % 2 == 0) for n in range(1500)]))
    assert run["exit"] == 0, run["stderr"]
    assert run["evidence"]["results"]["summary"]["iam_database_authentication_enabled_clusters"] == 750
