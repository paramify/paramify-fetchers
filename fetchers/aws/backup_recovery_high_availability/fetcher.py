#!/usr/bin/env python3
"""AWS backup and recovery high availability.

The EBS snapshots this account owns, the DLM lifecycle policies, and from AWS Backup
the plans (each with its rules and what its selections cover), the vaults (with their
lock settings) and the backup jobs. In a plan, a part that could not be read is null;
an empty one is [].

Output: $EVIDENCE_DIR/aws_backup_recovery_high_availability_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402
from backup_plans import pick, read_rules, read_selections  # noqa: E402

Row = Dict[str, Any]


def records(kind: str, name: str, items: Optional[List[Row]]) -> Optional[List[Row]]:
    return None if items is None else [{"Type": kind, name: item} for item in items]


def plan_record(run: aws.Run, plan: Row) -> Row:
    ident = plan["BackupPlanId"]
    return {**plan, "Rules": read_rules(run, ident),
            "Selections": read_selections(run, ident, "SelectionId", "SelectionName", "IamRoleArn", "CreationDate")}


def job_record(job: Row) -> Row:
    """A busy account runs thousands of jobs, so each keeps only what shows whether it
    ran, on what, and under which plan."""
    creator = job.get("CreatedBy")
    return {
        **pick(job, "BackupJobId", "AccountId", "State", "StatusMessage", "MessageCategory", "ResourceArn", "ResourceType",
               "ResourceName", "BackupVaultName", "RecoveryPointArn", "CreationDate", "CompletionDate", "BackupSizeInBytes",
               "IsParent", "ParentJobId"),
        "CreatedBy": None if creator is None else pick(creator, "BackupPlanId", "BackupRuleId"),
    }


def collect(run: aws.Run) -> None:
    snapshots = aws.listed(run.call("ec2", "describe_snapshots", OwnerIds=["self"]), "Snapshots")
    policies = aws.listed(run.call("dlm", "get_lifecycle_policies"), "Policies")
    plans = aws.listed(run.call("backup", "list_backup_plans"), "BackupPlansList")
    # The list already has the encryption key, the recovery point count and the lock
    # settings, so no call per vault is needed.
    vaults = aws.listed(run.call("backup", "list_backup_vaults"), "BackupVaultList")
    # With no filter AWS Backup returns the last 30 days, which is all it keeps.
    jobs = aws.listed(run.call("backup", "list_backup_jobs"), "BackupJobs")
    results = aws.joined(
        records("EBS_Snapshot", "SnapshotInfo", snapshots),
        records("DLM_Policy", "PolicyInfo", policies),
        records("Backup_Plan", "PlanInfo", None if plans is None else [plan_record(run, plan) for plan in plans]),
        records("Backup_Vault", "VaultInfo", vaults),
        records("Backup_Job", "JobInfo", None if jobs is None else [job_record(job) for job in jobs]))
    run.evidence = {"metadata": {**run.metadata, **run.failed_calls()}, "results": results}


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_backup_recovery_high_availability", collect, results=[]))
