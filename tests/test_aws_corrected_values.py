"""Values that the bash versions got wrong, and that the ports kept until they were fixed on purpose."""
from __future__ import annotations

import pytest

from tests import aws_parity
from tests.aws_fake import on

INTERNAL = '{"eventTime": "2026-11-30T00:00:00Z", "sourceIPAddress": "%s", "requestParameters": {"name": "prod"}}'


def evidence_of(tmp_path, fetcher: str, case: dict, code: int = 0) -> dict:
    run = aws_parity.run_python(fetcher, case, tmp_path)
    assert run["exit"] == code, run["stderr"]
    (evidence,) = run["files"].values()
    return evidence


@pytest.mark.parametrize("logging, expected", [({"Logging": {"Enabled": True}}, True), ({"Logging": {"Enabled": False}}, False), ({}, False)])
def test_cloudfront_says_false_when_a_setting_is_off(tmp_path, logging, expected):
    (row,) = evidence_of(tmp_path, "cloudfront_distribution_security", aws_parity.case(
        on("cloudfront", "list_distributions", {"DistributionList": {"Items": [{"Id": "E1", "ViewerCertificate": {"CloudFrontDefaultCertificate": False}}]}}),
        on("cloudfront", "get_distribution_config", {"DistributionConfig": logging})))["results"]
    assert (row["CloudFrontDefaultCertificate"], row["LoggingEnabled"]) == (False, expected)


@pytest.mark.parametrize("address, kind", [("AWS Internal", "aws-internal"), ("eks.amazonaws.com", "aws-internal"), ("203.0.113.9", "public")])
def test_an_address_inside_aws_is_not_public(tmp_path, address, kind):
    rows = evidence_of(tmp_path, "eks_update_events", aws_parity.case(
        on("cloudtrail", "lookup_events", {"Events": [{"EventId": "1", "EventName": "UpdateClusterVersion", "CloudTrailEvent": INTERNAL % address}]},
           when={"LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": "UpdateClusterVersion"}]}),
        on("cloudtrail", "lookup_events", {"Events": []})))["results"]
    assert [row["source_ip_type"] for row in rows] == [kind]


def test_an_instance_and_a_cluster_with_one_name_have_a_history_each(tmp_path):
    def snapshots(kind: str, source: str, version: str) -> dict:
        return {kind: [{source: "db", "EngineVersion": version, "SnapshotCreateTime": f"2026-11-{day}T00:00:00+00:00"} for day in ("01", "03")]}
    automated = {"when": {"SnapshotType": "automated"}}
    evidence = evidence_of(tmp_path, "rds_engine_version_history", aws_parity.case(
        on("rds", "describe_db_snapshots", snapshots("DBSnapshots", "DBInstanceIdentifier", "8.0"), **automated),
        on("rds", "describe_db_cluster_snapshots", snapshots("DBClusterSnapshots", "DBClusterIdentifier", "16.1"), **automated),
        on("rds", "describe_db_snapshots", {}), on("rds", "describe_db_cluster_snapshots", {})))
    assert [(r["kind"], r["current_version"], r["last_change_at"]) for r in evidence["results"]] == [("cluster", "16.1", None), ("instance", "8.0", None)]
    assert evidence["summary"]["version_changes"] == 0


def test_a_denied_parameter_group_is_not_tls_off(tmp_path):
    results = evidence_of(tmp_path, "rds_tls_configuration", aws_parity.case(
        on("rds", "describe_db_instances", {"DBInstances": [{"DBInstanceIdentifier": "a", "DBParameterGroups": [{"DBParameterGroupName": "g"}]}]}),
        on("rds", "describe_db_parameters", error="AccessDenied"), on("rds", "describe_db_clusters", {}), on("rds", "describe_certificates", {})), 1)["results"]
    assert results["instances"][0]["tls_configuration"]["ssl_enforced"] is None
    assert (results["summary"]["total_instances"], results["summary"]["ssl_enforced"]) == (1, None)


@pytest.mark.parametrize("fetcher, case, read, expected", [
    ("documentdb_encryption_status", "parameters_on_two_pages", lambda r: any("\n" in c["tls"] for c in r), False),
    ("sqs_encryption_status", "queue_denied", lambda r: r["summary"]["encryption_percentage"], None),
    ("load_balancer_high_availability", "every_detail_denied", lambda r: {str(b[k]) for b in r for k in ("TargetGroups", "Attributes")}, {"None"}),
])
def test_recorded_cases(tmp_path, fetcher, case, read, expected):
    given = aws_parity.cases(fetcher)[case]
    assert read(evidence_of(tmp_path, fetcher, given, int("denied" in case))["results"]) == expected


@pytest.mark.parametrize("ours, latest, status", [
    ("1.37.0-10000000", "1.37.0-70000000", "current"),  # Build hashes: two builds of one release.
    ("1.32.0-20250301", "1.32.0-20250401", "past_threshold"),  # Dates: a month behind.
])
def test_a_build_hash_of_digits_is_not_a_date(tmp_path, ours, latest, status):
    (row,) = evidence_of(tmp_path, "eks_node_ami_currency", aws_parity.case(
        on("eks", "list_clusters", {"clusters": ["prod"]}), on("eks", "list_nodegroups", {"nodegroups": ["a"]}),
        on("eks", "describe_nodegroup", {"nodegroup": {"amiType": "BOTTLEROCKET_x86_64", "version": "1.32", "releaseVersion": ours}}),
        on("ssm", "get_parameter", {"Parameter": {"Value": latest, "LastModifiedDate": "2025-04-01T00:00:00+00:00"}})))["results"]
    assert row["status"] == status
