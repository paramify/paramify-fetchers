#!/usr/bin/env python3
"""AWS DynamoDB point-in-time recovery (PITR) status.

For each DynamoDB table in the account and region: whether continuous backups and
point-in-time recovery are on, and the times it can be restored to.

Output: $EVIDENCE_DIR/aws_dynamodb_pitr_status_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def backup_record(name: str, backups: Dict[str, Any]) -> Dict[str, Any]:
    recovery = backups.get("PointInTimeRecoveryDescription") or {}
    status = recovery.get("PointInTimeRecoveryStatus", "DISABLED")
    return {
        "TableName": name,
        "PITREnabled": status == "ENABLED",
        "PointInTimeRecoveryStatus": status,
        "ContinuousBackupsStatus": backups.get("ContinuousBackupsStatus", "DISABLED"),
        "EarliestRestorableDateTime": recovery.get("EarliestRestorableDateTime", "N/A"),
        "LatestRestorableDateTime": recovery.get("LatestRestorableDateTime", "N/A"),
    }


def collect(run: aws.Run) -> None:
    names = (run.call("dynamodb", "list_tables") or {}).get("TableNames") or []
    if names == ["None"]:  # A lone table of this name has always read as an empty list.
        names = []
    for name in names:
        label = f"aws dynamodb describe-continuous-backups ({name}) failed"
        answer = run.call("dynamodb", "describe_continuous_backups", TableName=name, label=label)
        if answer:
            run.results.append(backup_record(name, answer.get("ContinuousBackupsDescription") or {}))
        elif answer is not None:
            run.fail(label)  # An empty answer says nothing about the table.


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_dynamodb_pitr_status", collect, results=[]))
