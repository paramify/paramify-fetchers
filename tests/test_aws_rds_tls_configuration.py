"""aws_rds_tls_configuration reports IAM database authentication next to TLS.

true, false and "AWS returned no value" must stay three different answers, and
clusters that could not be read must not look like an account with no clusters.
"""
from __future__ import annotations

import pytest

from tests.aws_cli_fake import IDENTITY_RULE, run_fetcher

pytestmark = pytest.mark.shell_only

FETCHER = "rds_tls_configuration"
DENIED = "An error occurred (AccessDenied) when calling the {} operation: not authorized to perform: rds:{}"
PARAMS = [{"name": "rds.force_ssl", "value": "1", "source": "user", "apply_method": "immediate", "allowed_values": "0,1"}]
CERTS = [{"id": "rds-ca-example", "type": "CA", "valid_from": "2021-01-01T00:00:00+00:00",
          "valid_till": "2061-01-01T00:00:00+00:00"}]


def _instance(id_: str, iam_auth, engine: str = "postgres", cluster=None) -> dict:
    return {"id": id_, "engine": engine, "engine_version": "16.3", "ca_cert": "rds-ca-example", "param_group": "example-pg",
            "param_status": "in-sync", "status": "available", "cluster": cluster, "iam_auth": iam_auth}


def _cluster(id_: str, iam_auth, engine: str = "aurora-postgresql") -> dict:
    return {"cluster_id": id_, "engine": engine, "engine_version": "16.3", "cluster_status": "available",
            "iam_database_authentication_enabled": iam_auth}


def _rules(instances, clusters) -> list[dict]:
    """A list is a successful answer; None is a denied call."""
    def rule(command, operation, body):
        answer = {"body": body} if body is not None else {"error": DENIED.format(operation, operation)}
        return {"match": [f"rds {command}"]} | answer
    return [
        IDENTITY_RULE,
        rule("describe-db-instances", "DescribeDBInstances", instances),
        rule("describe-db-clusters", "DescribeDBClusters", clusters),
        rule("describe-db-parameters", "DescribeDBParameters", PARAMS),
        rule("describe-certificates", "DescribeCertificates", CERTS),
    ]


def test_instances_and_clusters_report_iam_authentication(tmp_path):
    clusters = [_cluster("cluster-on", True), _cluster("cluster-off", False), _cluster("cluster-silent", None)]
    run = run_fetcher(FETCHER, tmp_path, _rules(
        [_instance("db-on", True), _instance("db-off", False), _instance("db-silent", None, engine="oracle-ee"),
         _instance("db-member", False, engine="aurora-postgresql", cluster="cluster-on")], clusters))
    assert run.proc.returncode == 0, run.proc.stderr
    results = run.evidence["results"]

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
    run = run_fetcher(FETCHER, tmp_path, _rules([], []))
    assert run.proc.returncode == 0, run.proc.stderr
    results = run.evidence["results"]
    assert results["instances"] == [] and results["clusters"] == []
    assert results["summary"]["total_clusters"] == 0
    assert results["summary"]["iam_database_authentication_enabled_instances"] == 0
    assert results["summary"]["iam_database_authentication_enabled_clusters"] == 0


def test_denied_clusters_are_null_and_the_instances_are_kept(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules([_instance("db-on", True)], None))
    assert run.proc.returncode == 1 and run.status["code"] == "not_authorized"
    assert "describe-db-clusters" in run.status["error"]
    results = run.evidence["results"]
    assert results["clusters"] is None
    assert results["summary"]["total_clusters"] is None
    assert results["summary"]["iam_database_authentication_enabled_clusters"] is None
    assert results["instances"][0]["iam_database_authentication_enabled"] is True
    assert results["summary"]["ssl_enforced"] == 1 and results["ca_certificates"] == CERTS


def test_denied_instances_have_no_iam_authentication_count(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules(None, [_cluster("cluster-on", True)]))
    assert run.proc.returncode == 1
    summary = run.evidence["results"]["summary"]
    assert summary["iam_database_authentication_enabled_instances"] is None
    assert summary["iam_database_authentication_enabled_clusters"] == 1


def test_many_clusters_fit(tmp_path):
    """More than Linux's 128 KiB argv limit."""
    run = run_fetcher(FETCHER, tmp_path, _rules([], [_cluster(f"cluster-{n}", n % 2 == 0) for n in range(1500)]))
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.evidence["results"]["summary"]["iam_database_authentication_enabled_clusters"] == 750
