"""What an AWS Backup plan does and covers, for the fetchers that report on plans.

A part that could not be read is None, so it cannot be confused with an empty one.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import aws_common as aws

Row = Dict[str, Any]


def pick(source: Row, *keys: str) -> Row:
    return {key: source.get(key) for key in keys}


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


def coverage_record(detail: Optional[Row]) -> Row:
    """What a selection covers. `detail` is None when it was not read: its lists are then null."""
    if detail is None:
        return {"Resources": None, "NotResources": None, "ListOfTags": None, "Conditions": None}
    conditions = detail.get("Conditions") or {}
    return {
        **{key: detail.get(key) or [] for key in ("Resources", "NotResources", "ListOfTags")},
        "Conditions": {key: conditions.get(key) or []
                       for key in ("StringEquals", "StringNotEquals", "StringLike", "StringNotLike")},
    }


def read_rules(run: aws.Run, plan: str) -> Optional[List[Row]]:
    detail = run.call("backup", "get_backup_plan", BackupPlanId=plan, label=f"aws backup get-backup-plan ({plan}) failed")
    if detail is None:
        return None
    return [rule_record(rule) for rule in (detail.get("BackupPlan") or {}).get("Rules") or []]


def read_selections(run: aws.Run, plan: str, *keys: str) -> Optional[List[Row]]:
    """The plan's selections: `keys` of each one as listed, then what it covers."""
    listed = run.call("backup", "list_backup_selections", BackupPlanId=plan,
                      label=f"aws backup list-backup-selections ({plan}) failed")
    if listed is None:
        return None
    records = []
    for selection in listed.get("BackupSelectionsList") or []:
        ident = selection["SelectionId"]
        detail = run.call("backup", "get_backup_selection", BackupPlanId=plan, SelectionId=ident,
                          label=f"aws backup get-backup-selection ({plan} {ident}) failed") or {}
        records.append({**pick(selection, *keys), **coverage_record(detail.get("BackupSelection"))})
    return records
