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
from typing import Any, Dict, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

FIELDS = ("PITREnabled", "PointInTimeRecoveryStatus", "ContinuousBackupsStatus", "EarliestRestorableDateTime",
          "LatestRestorableDateTime")


def backup_record(name: str, answer: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not answer:  # An empty answer says nothing about the table either.
        return {"TableName": name, **dict.fromkeys(FIELDS)}
    backups = answer.get("ContinuousBackupsDescription") or {}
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
    names = aws.listed(run.call("dynamodb", "list_tables"), "TableNames")
    if names is None:
        run.results = None
    for name in names or []:
        label = f"aws dynamodb describe-continuous-backups ({name}) failed"
        answer = run.call("dynamodb", "describe_continuous_backups", TableName=name, label=label)
        if answer == {}:
            run.fail(label)
        run.results.append(backup_record(name, answer))


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_dynamodb_pitr_status", collect, results=[]))
