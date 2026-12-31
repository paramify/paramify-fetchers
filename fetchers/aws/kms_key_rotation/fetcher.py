#!/usr/bin/env python3
"""AWS KMS key rotation.

For each KMS key: rotation status, state and usage, policy, where the key material
is held, and any scheduled deletion. Then the custom key stores and the AWS Config
compliance for the managed rule cmk-backing-key-rotation-enabled.

A key whose policy denies the collecting identity is reported with rotation_status
"unreadable" and a collection_error, and is left out of the rotation coverage
denominator. It does not fail the run. Only the caller identity, the custom key
stores, list-keys, or every key being unreadable fails collection (GH #44).

Output: $EVIDENCE_DIR/aws_kms_key_rotation_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

# AWS's identifier of the managed rule. Each account, and each conformance pack, gives the rule a name of its own.
CONFIG_RULE = "CMK_BACKING_KEY_ROTATION_ENABLED"
# Rule names in one describe-compliance-by-config-rule call.
RULE_BATCH = 25
# Only these are kept: the answer also holds the CloudHSM trust anchor certificate
# and the external key store proxy settings.
STORE_FIELDS = {"custom_key_store_id": "CustomKeyStoreId", "name": "CustomKeyStoreName", "type": "CustomKeyStoreType",
                "cloud_hsm_cluster_id": "CloudHsmClusterId", "connection_state": "ConnectionState",
                "connection_error_code": "ConnectionErrorCode"}
# Fields that apply to some keys only.
KEY_FIELDS = {"custom_key_store_id": "CustomKeyStoreId", "cloud_hsm_cluster_id": "CloudHsmClusterId",
              "deletion_date": "DeletionDate", "pending_deletion_window_in_days": "PendingDeletionWindowInDays",
              "expiration_model": "ExpirationModel", "valid_to": "ValidTo"}
# CancelKeyDeletion works in exactly these two states, until KMS deletes the key.
CANCELLABLE = ("PendingDeletion", "PendingReplicaDeletion")


def present(fields: Dict[str, str], source: Dict[str, Any]) -> Dict[str, Any]:
    """The fields AWS returned, under our names."""
    return {name: source[field] for name, field in fields.items() if source.get(field) is not None}


def material(meta: Dict[str, Any]) -> Dict[str, Any]:
    """Where the key material is held and whether it will be deleted. null: DescribeKey
    failed. A field left out: AWS returned no value, so it does not apply to the key."""
    if not meta:
        return dict.fromkeys(("origin", "key_manager", "deletion_status", *KEY_FIELDS))
    return {
        "origin": meta.get("Origin"),
        "key_manager": meta.get("KeyManager"),
        "deletion_status": "scheduled_can_be_cancelled" if meta.get("KeyState") in CANCELLABLE else "not_scheduled",
        **present(KEY_FIELDS, meta),
    }


def call_error(run: aws.Run) -> str:
    """Why the latest call failed: the AWS error code, else its text."""
    code = re.search(r"An error occurred \(([A-Za-z]+)\)", run.error)
    return code[1] if code else run.error[:200] or "call failed"


def key_record(run: aws.Run, key_id: str) -> Dict[str, Any]:
    # A key's own policy can deny the collecting identity: an AWS-managed key such as
    # alias/aws/acm, or a customer key whose policy scopes out the readonly role. That
    # is a property of the key, not a failure of the run: the reason is recorded on
    # the key and the other keys still collect.
    errors: List[str] = []

    def read(name: str, answer: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        if not answer:
            errors.append(f"{call_error(run)} on {name}")
        return answer or {}

    meta = read("DescribeKey", run.call("kms", "describe_key", KeyId=key_id, label=False)).get("KeyMetadata") or {}
    rotation = read("GetKeyRotationStatus", run.call("kms", "get_key_rotation_status", KeyId=key_id, label=False))
    policy = read("GetKeyPolicy", run.call("kms", "get_key_policy", KeyId=key_id, PolicyName="default", label=False))
    # null when the status could not be read: false would assert "not rotated" about a
    # key never read, and drag down the coverage percentage with it.
    rotated = rotation.get("KeyRotationEnabled", False) if rotation else None
    return {
        "key_id": key_id,
        "key_arn": meta.get("Arn", "Unknown"),
        "key_state": meta.get("KeyState", "Unknown"),
        "key_usage": meta.get("KeyUsage", "Unknown"),
        "rotation_enabled": rotated,
        "rotation_status": "unreadable" if rotated is None else "enabled" if rotated else "disabled",
        "key_policy": policy,
        **material(meta),
        **({"collection_error": "; ".join(errors)} if errors else {}),
    }


def custom_key_stores(run: aws.Run) -> Optional[List[Dict[str, Any]]]:
    label = "aws kms describe-custom-key-stores failed"
    answer = run.call("kms", "describe_custom_key_stores", label=label)
    if answer is None:
        return None
    stores = answer.get("CustomKeyStores")
    if stores is None:
        run.fail(label)
        return None
    return [present(STORE_FIELDS, store) for store in stores]


def rotation_rules(run: aws.Run) -> Optional[Dict[str, Any]]:
    """The compliance with each rule that checks key rotation. An empty list: there is no such
    rule. None: not read. This is a soft signal, so that does not fail the run."""
    listed = run.call("config", "describe_config_rules", label=False)
    if listed is None:
        return None
    names = [rule["ConfigRuleName"] for rule in listed.get("ConfigRules") or []
             if (rule.get("Source") or {}).get("SourceIdentifier") == CONFIG_RULE]
    found: List[Dict[str, Any]] = []
    for start in range(0, len(names), RULE_BATCH):
        answer = run.call("config", "describe_compliance_by_config_rule", label=False,
                          ConfigRuleNames=names[start:start + RULE_BATCH])
        if answer is None:
            return None
        found += answer.get("ComplianceByConfigRules") or []
    return {"ComplianceByConfigRules": found}


def summary(keys: List[Dict[str, Any]]) -> Dict[str, int]:
    readable = sum(key["rotation_enabled"] is not None for key in keys)
    rotated = sum(key["rotation_enabled"] is True for key in keys)
    return {
        "total_keys": len(keys),
        "readable_keys": readable,
        "unreadable_keys": len(keys) - readable,
        "rotated_keys": rotated,
        "rotation_percentage": rotated * 100 // readable if readable else 0,
    }


def collect(run: aws.Run) -> None:
    compliance = rotation_rules(run)
    stores = custom_key_stores(run)
    listed = run.call("kms", "list_keys")
    # There is no batch form of these reads, so each key costs three calls.
    keys = [key_record(run, key["KeyId"]) for key in (listed or {}).get("Keys") or []]
    counts = summary(keys)
    if keys and not counts["readable_keys"]:
        # The rotation evidence is empty, which is a problem with the collecting
        # identity. Fail rather than report 0-of-0 coverage as a clean run.
        label = f"aws kms get-key-rotation-status failed for all {len(keys)} key(s)"
        run.fail(label, operation="kms:GetKeyRotationStatus", kind="partial_failure", message=label)
    run.results = {
        "kms_keys": {"object": None if listed is None else keys},
        "custom_key_stores": stores,
        "config_rule": compliance,
        "summary": dict.fromkeys(counts) if listed is None else counts,
    }
    run.evidence = {"metadata": {**run.metadata, **run.failed_calls()}, "results": run.results}


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_kms_key_rotation", collect, results={}))
