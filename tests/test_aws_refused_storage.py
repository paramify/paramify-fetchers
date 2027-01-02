"""The AWS storage and backup fetchers: what AWS refused to show is null, not [] or 0."""
from __future__ import annotations

import pytest

from tests import aws_parity

FETCHERS = (
    "backup_recovery_high_availability", "backup_validation", "block_storage_encryption_status",
    "component_ssl_enforcement_status", "dlm_lifecycle_policies", "efs_encryption_status", "efs_high_availability",
    "fsx_encryption_status", "glacier_encryption_status", "s3_public_access_block", "transfer_tls_enforcement",
)


@pytest.mark.parametrize("fetcher", FETCHERS)
def test_nothing_reads_as_none_when_every_call_is_denied(fetcher, tmp_path):
    run = aws_parity.refused(fetcher, tmp_path)
    (evidence,) = run["files"].values()
    assert run["exit"] == 1
    assert aws_parity.reads_as_none({k: v for k, v in evidence.items() if k != "metadata"}) == []


@pytest.mark.parametrize("fetcher, call, found, expected", [
    ("block_storage_encryption_status", ("ec2", "describe_volumes"),
     lambda r: [r["storage_inventory"]["ebs"], bool(r["storage_inventory"]["efs"]), *r["summary"].values()], [None, True, None, None, None]),
    ("component_ssl_enforcement_status", ("rds", "describe_db_instances"), lambda r: [bool(r["s3"]), r["rds"]], [True, None]),
    ("dlm_lifecycle_policies", ("dlm", "get_lifecycle_policy"),
     lambda r: {(p["TargetTags"], p["ResourceTypes"], p["Schedules"], p["PolicyDetails"]) for p in r}, {(None,) * 4}),
    ("efs_high_availability", ("efs", "describe_mount_targets"), lambda r: {fs["MountTargets"] for fs in r}, {None}),
    # The lists that were read stay.
    ("backup_recovery_high_availability", ("backup", "list_backup_vaults"), lambda r: {row["Type"] for row in r},
     {"EBS_Snapshot", "DLM_Policy", "Backup_Plan", "Backup_Job"}),
    ("backup_validation", ("rds", "describe_db_instances"), lambda r: {row["Type"] for row in r}, {"S3_Backup", "AWS_Backup_Vault"}),
    # Each listed server keeps its record.
    ("transfer_tls_enforcement", ("transfer", "describe_server"),
     lambda r: [bool(s["id"]) and s["protocols"] is None and s["security_policy_name"] is None for s in r], [True] * 3),
])
def test_one_denied_call_leaves_null_and_not_none(fetcher, call, found, expected, tmp_path):
    run = aws_parity.refused(fetcher, tmp_path, call)
    (evidence,) = run["files"].values()
    assert run["exit"] == 1
    assert found(evidence["results"]) == expected
