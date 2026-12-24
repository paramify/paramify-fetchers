#!/usr/bin/env python3
"""AWS Backup vault encryption.

Each AWS Backup vault in the account and region with its KMS encryption key, to
confirm that backup data is encrypted at rest.

Output: $EVIDENCE_DIR/aws_backup_vault_encryption_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

FIELDS = ("BackupVaultName", "BackupVaultArn", "EncryptionKeyArn", "NumberOfRecoveryPoints", "CreationDate")


def collect(run: aws.Run) -> None:
    # The list already has each vault's EncryptionKeyArn: no describe per vault.
    listed = run.call("backup", "list_backup_vaults") or {}
    vaults = [{field: vault.get(field) for field in FIELDS} for vault in listed.get("BackupVaultList") or []]
    # AWS always encrypts vaults; the split that matters is a customer-managed key or
    # the default aws/backup key. A vault without a key ARN counts as neither.
    keys = [vault["EncryptionKeyArn"] for vault in vaults if vault["EncryptionKeyArn"] is not None]
    aws_managed = sum("aws/backup" in key for key in keys)
    run.results = {
        "vaults": vaults,
        "summary": {
            "total_vaults": len(vaults),
            "customer_managed_key_vaults": len(keys) - aws_managed,
            "aws_managed_key_vaults": aws_managed,
        },
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_backup_vault_encryption", collect, results={"vaults": [], "summary": {}}))
