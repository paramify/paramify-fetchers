"""aws_rds_tls_configuration reports IAM database authentication next to TLS.

true, false and "AWS returned no value" must stay three different answers, and
clusters that could not be read must not look like an account with no clusters.
"""
from __future__ import annotations

import pytest

from tests import aws_parity
from tests.aws_fake import on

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
            "iam_database_authentication_enabled": iam_auth, "parameter_group": "example-cluster-pg"}


def _rules(instances, clusters) -> list[dict]:
    """A list is a successful answer; None is a denied call."""
    def rule(operation, key, rows):
        return on("rds", operation, error="AccessDenied") if rows is None else on("rds", operation, {key: rows})
    names = {"cluster_id": "DBClusterIdentifier", "engine": "Engine", "engine_version": "EngineVersion", "cluster_status": "Status",
             "iam_database_authentication_enabled": "IAMDatabaseAuthenticationEnabled", "parameter_group": "DBClusterParameterGroup"}
    return [
        rule("describe_db_instances", "DBInstances", instances),
        rule("describe_db_clusters", "DBClusters",
             None if clusters is None else [_present({names[k]: v for k, v in c.items()}) | {"DBClusterMembers": [
                 {"DBInstanceIdentifier": i["DBInstanceIdentifier"], "DBClusterParameterGroupStatus": "in-sync"}
                 for i in instances or [] if i.get("DBClusterIdentifier") == c["cluster_id"]]} for c in clusters]),
        *(rule(operation, "Parameters", [{
            "ParameterName": "rds.force_ssl", "ParameterValue": "1", "Source": "user", "ApplyMethod": "immediate",
            "AllowedValues": "0,1"}]) for operation in ("describe_db_parameters", "describe_db_cluster_parameters")),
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


def _parameters(**values) -> dict:
    """One answer to describe-db-parameters or describe-db-cluster-parameters; None is a parameter with no value."""
    return {"Parameters": [_present({"ParameterName": name.replace("rds_", "rds."), "ParameterValue": value,
                                     "Source": "engine-default" if value is None else "user"}) for name, value in values.items()]}


def _members(tmp_path, engine: str, instance: dict, cluster: dict | None, version: str = "16.3", listed: bool = True) -> dict:
    """An instance in a DB cluster, and one without. `cluster` is None when its parameter group is denied."""
    group = {"DBClusterParameterGroupName": "shared-name"}
    rows = [{**_instance("member", None, engine, "c"), "EngineVersion": version}, _instance("alone", None)]
    clusters = [{"DBClusterIdentifier": "c", "Engine": engine, "DBClusterParameterGroup": "shared-name", "DBClusterMembers": [
        {"DBInstanceIdentifier": "member", "DBClusterParameterGroupStatus": "pending-reboot"}]}]
    rows[0]["DBParameterGroups"] = [{"DBParameterGroupName": "shared-name", "ParameterApplyStatus": "in-sync"}]
    return _run(tmp_path, [
        on("rds", "describe_db_instances", {"DBInstances": rows}), on("rds", "describe_certificates", {}),
        on("rds", "describe_db_clusters", {"DBClusters": clusters if listed else []}),
        on("rds", "describe_db_parameters", instance, when={"DBParameterGroupName": "shared-name"}),
        on("rds", "describe_db_parameters", _parameters(rds_force_ssl="1")),
        on("rds", "describe_db_cluster_parameters", when=group, error="AccessDenied") if cluster is None
        else on("rds", "describe_db_cluster_parameters", cluster, when=group)])


@pytest.mark.parametrize("engine, instance, cluster, enforced", [
    ("aurora-postgresql", {}, {"rds_force_ssl": "1"}, True),
    ("aurora-mysql", {}, {"require_secure_transport": "ON"}, True),
    ("aurora-mysql", {}, {"require_secure_transport": "OFF"}, False),
    # A Multi-AZ DB cluster: its instances have the engine's default group, which has these parameters too.
    ("mysql", {"require_secure_transport": "0"}, {"require_secure_transport": "1"}, True),
    ("postgres", {"rds_force_ssl": "1"}, {"rds_force_ssl": "0"}, False),
])
def test_the_group_of_the_cluster_decides_for_its_instances(tmp_path, engine, instance, cluster, enforced):
    run = _members(tmp_path, engine, _parameters(**instance), _parameters(**cluster))
    assert run["exit"] == 0, run["stderr"]
    results = run["evidence"]["results"]
    member, alone = results["instances"]
    assert member["tls_configuration"]["ssl_enforced"] is enforced and alone["tls_configuration"]["ssl_enforced"] is True
    assert (member["cluster_parameter_group_sync_status"], alone["cluster_parameter_group_sync_status"]) == ("pending-reboot", None)
    assert results["clusters"][0]["parameter_group"] == "shared-name"
    assert [g["ssl_enforced"] for g in results["cluster_parameter_groups"]] == [enforced]
    assert results["summary"]["ssl_enforced"] == 1 + enforced


def _in_sync(tmp_path, instance: str, member: str | None, clusters_read: bool = True) -> int | None:
    """The total for an instance in a DB cluster beside one without. `member` is the cluster's status for it."""
    clusters = [{"DBClusterIdentifier": "c", "DBClusterParameterGroup": "g", "DBClusterMembers": [
        _present({"DBInstanceIdentifier": "member", "DBClusterParameterGroupStatus": member})]}]
    rows = [_instance("member", None, "aurora-mysql", "c"), _instance("alone", None)]
    rows[0]["DBParameterGroups"][0]["ParameterApplyStatus"] = instance
    run = _run(tmp_path, [
        on("rds", "describe_db_instances", {"DBInstances": rows}), on("rds", "describe_certificates", {}),
        on("rds", "describe_db_clusters", {"DBClusters": clusters}, error="" if clusters_read else "AccessDenied"),
        on("rds", "describe_db_parameters", _parameters()), on("rds", "describe_db_cluster_parameters", _parameters())])
    assert run["exit"] == (not clusters_read)
    return run["evidence"]["results"]["summary"]["parameter_groups_in_sync"]


@pytest.mark.parametrize("instance, member, in_sync", [
    ("in-sync", "in-sync", 2), ("in-sync", "pending-reboot", 1), ("pending-reboot", "in-sync", 2), ("in-sync", None, None)])
def test_the_status_of_the_cluster_group_counts_for_its_instances(tmp_path, instance, member, in_sync):
    """A change to the cluster's group can wait for a reboot while the instance's own group is in sync."""
    assert _in_sync(tmp_path, instance, member) == in_sync


def test_no_in_sync_total_when_the_clusters_were_not_read(tmp_path):
    assert _in_sync(tmp_path, "in-sync", "in-sync", clusters_read=False) is None


@pytest.mark.parametrize("cluster, listed, reason", [
    (None, True, "aws rds describe-db-cluster-parameters failed for shared-name"), ({}, False, "describe-db-clusters did not list c")])
def test_a_cluster_group_that_was_not_read_is_null_and_fails_the_run(tmp_path, cluster, listed, reason):
    run = _members(tmp_path, "aurora-mysql", _parameters(), cluster, listed=listed)
    assert run["exit"] == 1 and reason in run["failure"]["error"]
    results = run["evidence"]["results"]
    member, alone = results["instances"]
    assert (member["tls_configuration"]["ssl_enforced"], member["tls_configuration"]["raw_parameters"]) == (None, None)
    assert alone["tls_configuration"]["ssl_enforced"] is True
    assert results["summary"]["ssl_enforced"] is None and results["summary"]["tls_1_2_minimum_enforced"] is None


@pytest.mark.parametrize("engine, version, tls_version, lowest", [
    ("mysql", "8.0.40", "TLSv1.2,TLSv1.3", "TLSv1.2"),
    ("mysql", "8.4.3", "TLSv1.3", "TLSv1.3"),
    ("mysql", "5.7.44", "TLSv1.2", "TLSv1.2"),
    ("mysql", "5.7.44", "tlsv1.2, tlsv1.1", "TLSv1.1"),
    ("aurora-mysql", "5.7.mysql_aurora.2.11.2", "TLSv1,TLSv1.1,TLSv1.2", "TLSv1"),
    # Not set: AWS supports nothing below TLS 1.2 on some versions. On the others it does.
    ("mysql", "8.0.40", None, "TLSv1.2"),
    ("mysql", "5.7.44", None, "unknown"),
    ("aurora-mysql", "8.0.mysql_aurora.3.04.0", None, "TLSv1.2"),
    ("aurora-mysql", "8.4.mysql_aurora.8.4.7", None, "TLSv1.2"),
    ("aurora-mysql", "8.0.mysql_aurora.3.03.1", None, "unknown"),
    ("aurora-mysql", "5.7.mysql_aurora.2.11.2", None, "unknown"),
    ("aurora-mysql", "5.7.12", None, "unknown"),
    ("mariadb", "11.4.4", None, "TLSv1.2"),
    ("mariadb", "10.6.14", None, "unknown"),
    ("postgres", "16.3", None, "unknown"),
])
def test_the_lowest_tls_version_of_mysql(tmp_path, engine, version, tls_version, lowest):
    name = "ssl_min_protocol_version" if engine == "postgres" else "tls_version"
    run = _members(tmp_path, engine, _parameters(), _parameters(**{name: tls_version}), version=version)
    results = run["evidence"]["results"]
    assert results["instances"][0]["tls_configuration"]["ssl_min_protocol_version"] == lowest
    assert results["summary"]["tls_1_2_minimum_enforced"] == (lowest in ("TLSv1.2", "TLSv1.3"))
