#!/usr/bin/env python3
"""AWS backup validation.

The backup posture of RDS (retention, window, cross-region replication, encryption,
deletion protection), S3 (versioning, replication, encryption) and AWS Backup
(vaults, recovery points, backup plans, restore testing plans, restore jobs and
unsuccessful backup jobs), with coverage summaries. An AWS Backup section that could
not be read is null; an empty one is [].

Output: $EVIDENCE_DIR/aws_backup_validation_<target>.json
Optional env: BUCKETS_TO_INCLUDE (space-separated) limits which S3 buckets are read;
              BACKUP_JOB_LOOKBACK_DAYS (default 30).
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import math
import os
import re
import sys
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

Row = Dict[str, Any]
Rows = Optional[List[Row]]

# ListBackupJobs returns the last 30 days only, so the backup job window never
# claims more than that. AWS documents no limit for ListRestoreJobs.
BACKUP_JOB_HISTORY_DAYS = 30
UNSUCCESSFUL_STATES = ("FAILED", "ABORTED", "EXPIRED", "PARTIAL")
# Network, credential and temporary AWS trouble that `aws.classify` has no code for.
PASSING_TROUBLE = re.compile(
    r"ServiceUnavailable|InternalFailure|InternalServer|InternalError|timeout on endpoint|timed out|"
    r"failed to establish a connection|SSL validation failed|connect to proxy|credentials|SSO token|"
    r"login session token|config profile", re.IGNORECASE)


def lookback_days() -> int:
    text = os.environ.get("BACKUP_JOB_LOOKBACK_DAYS") or "30"
    if not re.fullmatch(r"[1-9][0-9]{0,2}", text) or int(text) > 365:
        raise aws.Stop(f"BACKUP_JOB_LOOKBACK_DAYS must be a whole number from 1 to 365, got '{text}'")
    return int(text)


def pick(source: Row, *keys: str) -> Row:
    return {key: source.get(key) for key in keys}


def rds_record(instance: Row) -> Row:
    retention = instance.get("BackupRetentionPeriod") or 0
    replications = instance.get("DBInstanceAutomatedBackupsReplications") or []
    replica = (replications[0].get("DBInstanceAutomatedBackupsArn") or "").split(":") if replications else []
    latest = instance.get("LatestRestorableTime")
    key = instance.get("KmsKeyId")
    target = instance.get("BackupTarget")
    return {
        "Type": "RDS_Backup",
        "InstanceId": instance.get("DBInstanceIdentifier"),
        "BackupEnabled": retention > 0,
        "BackupRetentionPeriod": retention,
        "BackupWindow": instance.get("PreferredBackupWindow") or "",
        "BackupTarget": "region" if target is None else target,
        "LatestRestorableTime": "N/A" if latest is None else latest,
        "CrossRegionReplication": bool(replications),
        "ReplicationDestination": replica[3] if len(replica) > 3 else "",
        "StorageEncrypted": instance.get("StorageEncrypted") is True,
        "DeletionProtection": instance.get("DeletionProtection") is True,
        "KmsKeyId": "N/A" if key is None else key,
        "InstanceInfo": instance,
    }


def read_buckets(run: aws.Run) -> List[Row]:
    wanted = os.environ.get("BUCKETS_TO_INCLUDE", "").split()
    listed = run.call("s3", "list_buckets", label="aws s3api list-buckets failed", named="s3:ListAllMyBuckets") or {}
    records = []
    for bucket in listed.get("Buckets") or []:
        name = bucket["Name"]
        if wanted and name not in wanted:
            run.logger.info("Skipping bucket: %s", name)
            continue
        # A bucket without the setting answers some of these with an error, so an
        # error reads as {}: not configured.
        versioning = run.call("s3", "get_bucket_versioning", Bucket=name, label=False) or {}
        replication = run.call("s3", "get_bucket_replication", Bucket=name, label=False) or {}
        encryption = run.call("s3", "get_bucket_encryption", Bucket=name, label=False) or {}
        replicated = replication.get("ReplicationConfiguration")
        destination = ""
        if replicated is not None:
            rules = replicated.get("Rules") or [{}]
            destination = (rules[0].get("Destination") or {}).get("Bucket", "N/A")
        records.append({
            "Type": "S3_Backup",
            "BucketName": name,
            "VersioningEnabled": versioning.get("Status") == "Enabled",
            "ReplicationEnabled": replicated is not None,
            "ReplicationDestination": destination,
            "EncryptionEnabled": encryption.get("ServerSideEncryptionConfiguration") is not None,
            "VersioningInfo": versioning,
            "ReplicationInfo": replication,
            "EncryptionInfo": encryption,
        })
    return records


def read_vaults(run: aws.Run) -> List[Row]:
    records = []
    listed = run.call("backup", "list_backup_vaults") or {}
    for vault in listed.get("BackupVaultList") or []:
        name = vault["BackupVaultName"]
        points = run.call("backup", "list_recovery_points_by_backup_vault", BackupVaultName=name,
                          label=f"aws backup list-recovery-points-by-backup-vault ({name}) failed")
        records.append({
            "Type": "AWS_Backup_Vault",
            "VaultName": name,
            "VaultArn": vault.get("BackupVaultArn"),
            "CreationDate": vault.get("CreationDate"),
            "RecoveryPoints": points or {"RecoveryPoints": []},
        })
    return records


def lifecycle(source: Row) -> Row:
    return pick(source.get("Lifecycle") or {}, "DeleteAfterDays", "MoveToColdStorageAfterDays", "DeleteAfterEvent")


def rule_record(rule: Row) -> Row:
    return {
        **pick(rule, "RuleId", "RuleName", "ScheduleExpression", "ScheduleExpressionTimezone", "TargetBackupVaultName",
               "TargetLogicallyAirGappedBackupVaultArn", "StartWindowMinutes", "CompletionWindowMinutes"),
        "Lifecycle": lifecycle(rule),
        "EnableContinuousBackup": rule.get("EnableContinuousBackup") is True,
        "CopyActions": [{**pick(action, "DestinationBackupVaultArn"), "Lifecycle": lifecycle(action)}
                        for action in rule.get("CopyActions") or []],
    }


def selection_record(selection: Row, detail: Optional[Row]) -> Row:
    """What a plan covers. `detail` is None when it was not read: its lists are then null."""
    record = pick(selection, "SelectionId", "SelectionName", "IamRoleArn")
    if detail is None:
        return {**record, "Resources": None, "NotResources": None, "ListOfTags": None, "Conditions": None}
    conditions = detail.get("Conditions") or {}
    return {
        **record,
        **{key: detail.get(key) or [] for key in ("Resources", "NotResources", "ListOfTags")},
        "Conditions": {key: conditions.get(key) or []
                       for key in ("StringEquals", "StringNotEquals", "StringLike", "StringNotLike")},
    }


def read_selections(run: aws.Run, plan: str) -> Rows:
    listed = run.call("backup", "list_backup_selections", BackupPlanId=plan,
                      label=f"aws backup list-backup-selections ({plan}) failed")
    if listed is None:
        return None
    records = []
    for selection in listed.get("BackupSelectionsList") or []:
        ident = selection["SelectionId"]
        detail = run.call("backup", "get_backup_selection", BackupPlanId=plan, SelectionId=ident,
                          label=f"aws backup get-backup-selection ({plan} {ident}) failed") or {}
        records.append(selection_record(selection, detail.get("BackupSelection")))
    return records


def read_backup_plans(run: aws.Run) -> Rows:
    """What runs when, how long it is kept, and what it covers."""
    listed = run.call("backup", "list_backup_plans")
    if listed is None:
        return None
    records = []
    for plan in listed.get("BackupPlansList") or []:
        ident = plan["BackupPlanId"]
        detail = run.call("backup", "get_backup_plan", BackupPlanId=ident,
                          label=f"aws backup get-backup-plan ({ident}) failed")
        rules = None if detail is None else [
            rule_record(rule) for rule in (detail.get("BackupPlan") or {}).get("Rules") or []]
        records.append({
            **pick(plan, "BackupPlanId", "BackupPlanArn", "BackupPlanName", "CreationDate", "LastExecutionDate"),
            "Rules": rules,
            "Selections": read_selections(run, ident),
        })
    return records


def in_govcloud(run: aws.Run) -> bool:
    """The partition of the caller, or of the region when the identity call failed."""
    if run.arn.startswith("arn:"):
        return run.arn.startswith("arn:aws-us-gov:")
    return (run.region or os.environ.get("AWS_REGION", "")).startswith("us-gov-")


def feature_not_offered(error: str) -> bool:
    """True when the error can mean that this partition does not offer the feature: any
    API error except throttling, bad credentials, network trouble and a temporary AWS
    fault (a 5xx)."""
    return (bool(error) and aws.classify([error]) not in ("auth_failed", "rate_limited", "target_unreachable")
            and not PASSING_TROUBLE.search(error))


def testing_plan_record(run: aws.Run, plan: Row) -> Row:
    name = plan["RestoreTestingPlanName"]
    detail = run.call("backup", "get_restore_testing_plan", RestoreTestingPlanName=name,
                      label=f"aws backup get-restore-testing-plan ({name}) failed")
    points = None
    if detail is not None:
        chosen = (detail.get("RestoreTestingPlan") or {}).get("RecoveryPointSelection") or {}
        points = {
            "Algorithm": chosen.get("Algorithm"),
            "RecoveryPointTypes": chosen.get("RecoveryPointTypes") or [],
            "SelectionWindowDays": chosen.get("SelectionWindowDays"),
            "IncludeVaults": chosen.get("IncludeVaults") or [],
            "ExcludeVaults": chosen.get("ExcludeVaults") or [],
        }
    # The list already returns the resource type and the validation window, so no
    # call per selection is needed.
    selections = run.call("backup", "list_restore_testing_selections", RestoreTestingPlanName=name,
                          label=f"aws backup list-restore-testing-selections ({name}) failed")
    return {
        **pick(plan, "RestoreTestingPlanArn", "RestoreTestingPlanName", "ScheduleExpression",
               "ScheduleExpressionTimezone", "StartWindowHours", "CreationTime", "LastExecutionTime", "LastUpdateTime"),
        "RecoveryPointSelection": points,
        "Selections": None if selections is None else [
            pick(selection, "RestoreTestingSelectionName", "ProtectedResourceType", "ValidationWindowHours",
                 "IamRoleArn", "CreationTime") for selection in selections.get("RestoreTestingSelections") or []],
    }


def read_testing_plans(run: aws.Run) -> Tuple[str, Optional[str], Rows]:
    """The status, the error and the plans of restore testing. AWS does not offer it in
    GovCloud and does not document what the API answers there, so an error there can be
    "not available" and not a failure."""
    before = len(run.errors)
    listed = run.call("backup", "list_restore_testing_plans", label=False)
    if listed is not None:
        return "read", None, [testing_plan_record(run, plan) for plan in listed.get("RestoreTestingPlans") or []]
    error = run.error
    if in_govcloud(run) and feature_not_offered(error):
        # Its error must not name the cause of another call's failure.
        del run.errors[before:]
        run.logger.info("Restore testing is not available in GovCloud; AWS answered: %s", error)
        return "not_available", error, None
    run.fail("aws backup list-restore-testing-plans failed")
    return "read_failed", error, None


def duration_seconds(start: Optional[str], end: Optional[str]) -> Optional[int]:
    """Whole seconds, a half away from zero."""
    if start is None or end is None:
        return None
    seconds = (datetime.fromisoformat(end) - datetime.fromisoformat(start)).total_seconds()
    return int(math.copysign(math.floor(abs(seconds) + 0.5), seconds))


def read_restore_jobs(run: aws.Run, since: str) -> Rows:
    listed = run.call("backup", "list_restore_jobs", ByCreatedAfter=since)
    return None if listed is None else [{
        **pick(job, "RestoreJobId", "Status", "StatusMessage", "ResourceType", "SourceResourceArn", "RecoveryPointArn",
               "RecoveryPointCreationDate", "CreationDate", "CompletionDate"),
        "DurationSeconds": duration_seconds(job.get("CreationDate"), job.get("CompletionDate")),
        "ValidationStatus": job.get("ValidationStatus"),
        "RestoreTestingPlanArn": (job.get("CreatedBy") or {}).get("RestoreTestingPlanArn"),
        **pick(job, "IsParent", "ParentJobId"),
    } for job in listed.get("RestoreJobs") or []]


def read_unsuccessful_jobs(run: aws.Run, since: str) -> Rows:
    """One state per call: an account can hold many thousands of completed jobs, and the API
    filters on a single state. None when any state was not read: a list of the others would
    read as complete."""
    jobs: List[Row] = []
    complete = True
    for state in UNSUCCESSFUL_STATES:
        listed = run.call("backup", "list_backup_jobs", ByState=state, ByCreatedAfter=since,
                          label=f"aws backup list-backup-jobs ({state}) failed")
        complete = complete and listed is not None
        jobs += [{
            **pick(job, "BackupJobId", "State", "StatusMessage", "MessageCategory", "ResourceArn", "ResourceType",
                   "BackupVaultName", "CreationDate", "CompletionDate"),
            **pick(job.get("CreatedBy") or {}, "BackupPlanId", "BackupRuleId"),
            **pick(job, "IsParent", "ParentJobId"),
        } for job in (listed or {}).get("BackupJobs") or []]
    return jobs if complete else None


def coverage(rows: List[Row], name: str, key: str) -> Row:
    return {name: sum(row[key] for row in rows), "total": len(rows)}


def size(rows: Rows) -> Optional[int]:
    return None if rows is None else len(rows)


def collect(run: aws.Run) -> None:
    days = lookback_days()

    def since(window: int) -> str:
        return (run.now - timedelta(days=window)).strftime("%Y-%m-%dT%H:%M:%SZ")

    restore_since, backup_since = since(days), since(min(days, BACKUP_JOB_HISTORY_DAYS))
    databases = [rds_record(instance)
                 for instance in (run.call("rds", "describe_db_instances") or {}).get("DBInstances") or []]
    buckets = read_buckets(run)
    vaults = read_vaults(run)
    backup_plans = read_backup_plans(run)
    testing_status, testing_error, testing_plans = read_testing_plans(run)
    restore_jobs = read_restore_jobs(run, restore_since)
    backup_jobs = read_unsuccessful_jobs(run, backup_since)

    run.evidence = {
        "metadata": {
            **run.metadata,
            "lookback_days": days,
            "restore_jobs_since": restore_since,
            "backup_jobs_since": backup_since,
            "backup_job_history_limit_days": BACKUP_JOB_HISTORY_DAYS,
            **run.failed_calls(),
        },
        "results": databases + buckets + vaults,
        "summary": {
            "rds_backup_coverage": coverage(databases, "with_backups", "BackupEnabled"),
            "rds_replication_coverage": coverage(databases, "with_replication", "CrossRegionReplication"),
            "rds_encryption_coverage": coverage(databases, "with_encryption", "StorageEncrypted"),
            "rds_deletion_protection": coverage(databases, "with_protection", "DeletionProtection"),
            "s3_versioning_coverage": coverage(buckets, "with_versioning", "VersioningEnabled"),
            "s3_replication_coverage": coverage(buckets, "with_replication", "ReplicationEnabled"),
            "s3_encryption_coverage": coverage(buckets, "with_encryption", "EncryptionEnabled"),
            "backup_vaults": len(vaults),
            "backup_plans": size(backup_plans),
            "restore_testing_plans": size(testing_plans),
            "restore_jobs": None if restore_jobs is None else {
                "completed": sum(job["Status"] == "COMPLETED" for job in restore_jobs),
                "started_by_restore_testing": sum(job["RestoreTestingPlanArn"] is not None for job in restore_jobs),
                "total": len(restore_jobs),
            },
            "unsuccessful_backup_jobs": size(backup_jobs),
        },
        "backup_plans": backup_plans,
        "restore_testing_status": testing_status,
        "restore_testing_error": testing_error,
        "restore_testing_plans": testing_plans,
        "restore_jobs": restore_jobs,
        "unsuccessful_backup_jobs": backup_jobs,
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_backup_validation", collect, results=[], check=lookback_days))
