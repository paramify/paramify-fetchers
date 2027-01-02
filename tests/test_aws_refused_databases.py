"""The AWS database fetchers: what AWS refused to show is null, not [] or 0."""
from __future__ import annotations

import pytest

from tests import aws_parity

FETCHERS = (
    "database_high_availability", "dms_encryption_status", "documentdb_encryption_status",
    "dynamodb_encryption_status", "dynamodb_pitr_status", "memorydb_encryption_status", "neptune_encryption_status",
    "rds_auto_minor_upgrade", "rds_encryption_status", "rds_engine_version_history", "rds_pending_maintenance",
    "rds_tls_configuration",
)


@pytest.mark.parametrize("fetcher", FETCHERS)
def test_nothing_reads_as_none_when_every_call_is_denied(fetcher, tmp_path):
    run = aws_parity.refused(fetcher, tmp_path)
    (evidence,) = run["files"].values()
    assert run["exit"] == 1
    assert aws_parity.reads_as_none({k: v for k, v in evidence.items() if k != "metadata"}) == []


@pytest.mark.parametrize("fetcher, call, found, expected", [
    ("dms_encryption_status", ("dms", "describe_endpoints"), lambda r: [bool(r["replication_instances"]), r["endpoints"]], [True, None]),
    ("rds_encryption_status", ("rds", "describe_db_clusters"),
     lambda r: [bool(r["storage_inventory"]["instances"]), r["storage_inventory"]["clusters"], *r["summary"].values()], [True, None, None, None, None]),
    # The list that was read stays.
    ("database_high_availability", ("rds", "describe_db_instances"), lambda r: all(row["Type"].endswith("_Cluster") for row in r), True),
    ("rds_auto_minor_upgrade", ("rds", "describe_db_instances"), lambda r: {row["kind"] for row in r}, {"cluster"}),
    ("rds_pending_maintenance", ("rds", "describe_pending_maintenance_actions"), lambda r: {str(row["pending_actions"]) for row in r}, {"None"}),
    ("rds_tls_configuration", ("rds", "describe_certificates"), lambda r: [bool(r["instances"]), r["ca_certificates"]], [True, None]),
    ("rds_tls_configuration", ("rds", "describe_db_instances"),
     lambda r: [r["instances"], r["parameter_groups"], r["summary"]["total_instances"], bool(r["clusters"])], [None, None, None, True]),
    # Each listed table keeps its record, and the count of encrypted ones is not known.
    ("dynamodb_encryption_status", ("dynamodb", "describe_table"),
     lambda r: [{t["sse_type"] for t in r["tables"]}, r["summary"]["total_tables"] == len(r["tables"]), r["summary"]["kms_encrypted_tables"]],
     [{None}, True, None]),
    ("dynamodb_pitr_status", ("dynamodb", "describe_continuous_backups"),
     lambda r: [bool(r)] + sorted({str(t["PITREnabled"]) for t in r}), [True, "None"]),
])
def test_one_denied_call_leaves_null_and_not_none(fetcher, call, found, expected, tmp_path):
    run = aws_parity.refused(fetcher, tmp_path, call)
    (evidence,) = run["files"].values()
    assert run["exit"] == 1
    assert found(evidence["results"]) == expected


@pytest.mark.parametrize("fetcher, call, kept", [
    ("rds_auto_minor_upgrade", ("rds", "describe_db_clusters"), {}),
    ("rds_engine_version_history", ("rds", "describe_db_cluster_snapshots"), {"lookback_days": 400}),
    ("rds_pending_maintenance", ("rds", "describe_db_clusters"), {"max_minor_versions_behind": 1})])
def test_no_total_is_made_from_half_of_the_databases(fetcher, call, kept, tmp_path):
    (evidence,) = aws_parity.refused(fetcher, tmp_path, call)["files"].values()
    assert {k: v for k, v in evidence["summary"].items() if v is not None} == kept
