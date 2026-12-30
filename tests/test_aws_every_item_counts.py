"""Counts and summaries cover every item, each item once, and labels name what AWS returned."""
from __future__ import annotations

import pytest

from tests import aws_parity
from tests.aws_fake import on

ROTATION = "CMK_BACKING_KEY_ROTATION_ENABLED"
ON = {"AtRestEncryptionEnabled": True, "TransitEncryptionEnabled": True}


def evidence_of(tmp_path, fetcher: str, *rules: dict, code: int = 0) -> dict:
    (tmp_path / fetcher).mkdir()
    run = aws_parity.run_python(fetcher, aws_parity.case(*rules), tmp_path / fetcher)
    assert run["exit"] == code, run["stderr"]
    (evidence,) = run["files"].values()
    return evidence["results"]


def explorer(tmp_path, default: dict, search: dict, indexes: tuple = ("us-gov-west-1",), code: int = 0) -> list:
    results = evidence_of(
        tmp_path, "resource_inventory",
        on("resource-explorer-2", "list_indexes", {"Indexes": [{"Arn": "arn:i", "Region": r, "Type": "LOCAL"} for r in indexes]}),
        on("resource-explorer-2", "list_views", {"Views": []}), default, search, code=code)
    return [results["resource_count"], results["resource_count_complete"]]


@pytest.mark.parametrize("count, expected", [
    ({"TotalResources": 162, "Complete": True}, [162, True]), ({"TotalResources": 1000, "Complete": False}, [1000, False])])
def test_resources_are_counted_when_there_is_an_index(tmp_path, count, expected):
    assert explorer(tmp_path, on("resource-explorer-2", "get_default_view", {"ViewArn": "v"}),
                    on("resource-explorer-2", "search", {"Count": count})) == expected


def test_no_search_with_an_index_and_no_default_view(tmp_path):
    """AWS answers such a search with a 401, which is no missing permission."""
    assert explorer(tmp_path, on("resource-explorer-2", "get_default_view", {}),
                    on("resource-explorer-2", "search", error="UnauthorizedException")) == [None, None]


def test_a_denied_count_fails_the_run_when_there_is_an_index(tmp_path):
    assert explorer(tmp_path, on("resource-explorer-2", "get_default_view", {"ViewArn": "v"}),
                    on("resource-explorer-2", "search", error="AccessDeniedException"), code=1) == [None, None]


def compliance(name: str, kind: str) -> dict:
    return {"ConfigRuleName": name, "Compliance": {"ComplianceType": kind}}


def rule(name: str, identifier: str) -> dict:
    return {"ConfigRuleName": name, "Source": {"Owner": "AWS", "SourceIdentifier": identifier}}


def rotation_rules(tmp_path, *rules: dict):
    return evidence_of(tmp_path, "kms_key_rotation", *rules, on("kms", "describe_custom_key_stores", {"CustomKeyStores": []}),
                       on("kms", "list_keys", {"Keys": []}))["config_rule"]


def test_the_rotation_rule_is_found_whatever_its_name(tmp_path):
    found = [compliance("my-kms-rule", "COMPLIANT"), compliance("rotation-conformance-pack-x", "NON_COMPLIANT")]
    assert rotation_rules(
        tmp_path,
        on("config", "describe_config_rules", {"ConfigRules": [rule("my-kms-rule", ROTATION), rule("s3", "S3_BUCKET_SSL_REQUESTS_ONLY")]},
           {"ConfigRules": [rule("rotation-conformance-pack-x", ROTATION), {"ConfigRuleName": "bare"}]}),
        on("config", "describe_compliance_by_config_rule", {"ComplianceByConfigRules": found},
           when={"ConfigRuleNames": ["my-kms-rule", "rotation-conformance-pack-x"]})) == {"ComplianceByConfigRules": found}


def test_more_rotation_rules_than_one_call_takes(tmp_path):
    names = [f"rule-{n:02d}" for n in range(30)]
    found = rotation_rules(
        tmp_path, on("config", "describe_config_rules", {"ConfigRules": [rule(n, ROTATION) for n in names]}),
        *(on("config", "describe_compliance_by_config_rule", {"ComplianceByConfigRules": [compliance(n, "COMPLIANT") for n in part]},
             when={"ConfigRuleNames": part}) for part in (names[:25], names[25:])))
    assert [row["ConfigRuleName"] for row in found["ComplianceByConfigRules"]] == names


@pytest.mark.parametrize("rules, expected", [
    ([on("config", "describe_config_rules", {"ConfigRules": [rule("s3", "S3_BUCKET_SSL_REQUESTS_ONLY")]})], {"ComplianceByConfigRules": []}),
    ([on("config", "describe_config_rules", error="AccessDeniedException")], None),
    ([on("config", "describe_config_rules", {"ConfigRules": [rule("a", ROTATION)]}),
      on("config", "describe_compliance_by_config_rule", error="AccessDeniedException")], None)])
def test_no_rotation_rule_is_not_an_unread_one(tmp_path, rules, expected):
    assert rotation_rules(tmp_path, *rules) == expected


def test_every_replication_destination_is_listed(tmp_path):
    results = evidence_of(
        tmp_path, "backup_validation",
        on("rds", "describe_db_instances", {"DBInstances": [{"DBInstanceIdentifier": "db", "DBInstanceAutomatedBackupsReplications": [
            {"DBInstanceAutomatedBackupsArn": f"arn:aws:rds:{region}:1:auto-backup:ab"} for region in ("us-west-2", "us-east-2")]}]}),
        on("s3", "list_buckets", {"Buckets": [{"Name": "b", "CreationDate": "2026-01-01T00:00:00+00:00"}]}),
        on("s3", "get_bucket_versioning", {}), on("s3", "get_bucket_encryption", {}),
        on("s3", "get_bucket_replication", {"ReplicationConfiguration": {"Role": "arn:role", "Rules": [
            {"Status": "Enabled", "Destination": {"Bucket": bucket}} for bucket in ("arn:x", "arn:y", "arn:x")]}}),
        *(on("backup", operation) for operation in ("list_backup_vaults", "list_backup_plans", "list_restore_testing_plans",
                                                    "list_restore_jobs", "list_backup_jobs")))
    assert [(r["ReplicationDestination"], r["ReplicationDestinations"]) for r in results] == [
        ("us-west-2", ["us-west-2", "us-east-2"]), ("arn:x", ["arn:x", "arn:y"])]


@pytest.mark.parametrize("engine, high_availability, encryption", [
    ("aurora-postgresql", "Aurora_Cluster", "rds_aurora"), ("aurora", "Aurora_Cluster", "rds_aurora"),
    ("docdb", "DocumentDB_Cluster", "documentdb_cluster"), ("neptune", "Neptune_Cluster", "neptune_cluster"),
    ("postgres", "RDS_Cluster", "rds_cluster")])
def test_a_cluster_is_called_aurora_only_when_it_is(tmp_path, engine, high_availability, encryption):
    rules = [on("rds", "describe_db_instances", {"DBInstances": []}),
             on("rds", "describe_db_clusters", {"DBClusters": [{"DBClusterIdentifier": "c", "Engine": engine, "StorageEncrypted": True}]})]
    (row,) = evidence_of(tmp_path, "database_high_availability", *rules)
    assert row["Type"] == high_availability
    (row,) = evidence_of(tmp_path, "rds_encryption_status", *rules)["storage_inventory"]["clusters"]
    assert row["type"] == encryption


def caches(tmp_path, clusters: dict, groups: dict, code: int = 0) -> dict:
    return evidence_of(tmp_path, "elasticache_encryption_status", clusters, groups, code=code)


NODES = on("elasticache", "describe_cache_clusters", {"CacheClusters": [
    *({"CacheClusterId": f"g-00{n}", "ReplicationGroupId": "g", **ON} for n in (1, 2, 3)), {"CacheClusterId": "memcached"}]})
GROUP = on("elasticache", "describe_replication_groups", {"ReplicationGroups": [{"ReplicationGroupId": "g", **ON}]})


def test_the_nodes_of_a_replication_group_are_not_counted_again(tmp_path):
    results = caches(tmp_path, NODES, GROUP)
    assert results["summary"] == {"total_resources": 2, "encrypted_resources": 1, "encryption_percentage": 50}
    assert [(c["id"], c["replication_group_id"]) for c in results["cache_clusters"]] == [
        ("g-001", "g"), ("g-002", "g"), ("g-003", "g"), ("memcached", None)]


@pytest.mark.parametrize("denied, kept", [("cache_clusters", "replication_groups"), ("replication_groups", "cache_clusters")])
def test_the_cache_totals_need_both_lists(tmp_path, denied, kept):
    refused = on("elasticache", f"describe_{denied}", error="AccessDenied")
    results = caches(tmp_path, *((refused, GROUP) if denied == "cache_clusters" else (NODES, refused)), code=1)
    assert results[denied] is None and results[kept]
    assert set(results["summary"].values()) == {None}
