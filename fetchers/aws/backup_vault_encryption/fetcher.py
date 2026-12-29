#!/usr/bin/env python3
"""AWS Backup vault encryption.

Each AWS Backup vault in the account and region with its KMS encryption key and who
manages that key: the customer, or AWS (the default aws/backup key). AWS always
encrypts vaults, so this is the split that matters.

Output: $EVIDENCE_DIR/aws_backup_vault_encryption_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

FIELDS = ("BackupVaultName", "BackupVaultArn", "EncryptionKeyArn", "NumberOfRecoveryPoints", "CreationDate")


def key_manager(run: aws.Run, key: str) -> Optional[str]:
    """CUSTOMER or AWS, None when the key could not be read. Its ARN does not say: the
    default key is listed by its ID, as a customer's is."""
    answer = run.call("kms", "describe_key", KeyId=key, label=f"aws kms describe-key ({key}) failed") or {}
    return (answer.get("KeyMetadata") or {}).get("KeyManager")


def collect(run: aws.Run) -> None:
    # The list already has each vault's EncryptionKeyArn: no describe per vault.
    listed = run.call("backup", "list_backup_vaults")
    if listed is None:
        run.results["summary"] = dict.fromkeys(("total_vaults", "customer_managed_key_vaults", "aws_managed_key_vaults"))
        return
    vaults = []
    managers: Dict[str, Optional[str]] = {}
    for vault in listed.get("BackupVaultList") or []:
        key = vault.get("EncryptionKeyArn")
        # A logically air-gapped vault can use a key that AWS owns: KMS does not describe it.
        aws_owned = vault.get("EncryptionKeyType") == "AWS_OWNED_KMS_KEY"
        if key and not aws_owned and key not in managers:
            managers[key] = key_manager(run, key)
        vaults.append({**{field: vault.get(field) for field in FIELDS}, "KeyManager": "AWS" if aws_owned else managers.get(key)})

    def managed_by(manager: str) -> Optional[int]:
        """A vault without a key counts as neither. None when a key was not read."""
        return None if None in managers.values() else sum(vault["KeyManager"] == manager for vault in vaults)

    summary: Dict[str, Any] = {
        "total_vaults": len(vaults),
        "customer_managed_key_vaults": managed_by("CUSTOMER"),
        "aws_managed_key_vaults": managed_by("AWS"),
    }
    run.results = {"vaults": vaults, "summary": summary}


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_backup_vault_encryption", collect, results={"vaults": None, "summary": {}}))
