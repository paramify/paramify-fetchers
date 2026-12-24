#!/usr/bin/env python3
"""AWS Secrets Manager rotation.

For each secret in the region: automatic rotation, its interval in days, the last
rotation, the KMS key, the owning service, the primary region and the resource
policy. Never reads a secret value.

Output: $EVIDENCE_DIR/aws_secrets_manager_rotation_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def resource_policy(run: aws.Run, secret_id: str) -> Dict[str, Any]:
    """has_resource_policy is false for a secret with no policy, and null when the
    policy could not be read."""
    unread = {"has_resource_policy": None, "resource_policy": None}
    call = f"aws secretsmanager get-resource-policy ({secret_id})"
    answer = run.call("secretsmanager", "get_resource_policy", SecretId=secret_id, label=f"{call} failed")
    if answer is None:
        return unread
    if answer and answer.get("ResourcePolicy") is None:
        return {"has_resource_policy": False, "resource_policy": None}
    try:
        policy = json.loads(answer.get("ResourcePolicy") or "")
    except ValueError:
        policy = None
    if not isinstance(policy, dict):
        run.fail(f"{call} returned no readable policy document")
        return unread
    return {"has_resource_policy": True, "resource_policy": policy}


def secret_record(run: aws.Run, secret: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "arn": secret.get("ARN", "Unknown"),
        "name": secret.get("Name", "Unknown"),
        "rotation_enabled": secret.get("RotationEnabled", False),
        "rotation_interval_days": (secret.get("RotationRules") or {}).get("AutomaticallyAfterDays"),
        "last_rotated_date": secret.get("LastRotatedDate"),
        "kms_key_id": secret.get("KmsKeyId"),
        "owning_service": secret.get("OwningService"),
        "primary_region": secret.get("PrimaryRegion"),
        **resource_policy(run, secret.get("ARN", secret.get("Name", ""))),
    }


def collect(run: aws.Run) -> None:
    # list-secrets returns every field read here, so only the policy costs a call per
    # secret. It leaves out secrets that are scheduled for deletion.
    listed = run.call("secretsmanager", "list_secrets", named="secretsmanager:ListSecrets") or {}
    run.results = [secret_record(run, secret) for secret in listed.get("SecretList") or []]
    run.evidence = {"metadata": {**run.metadata, **run.failed_calls()}, "results": run.results}


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_secrets_manager_rotation", collect, results=[]))
