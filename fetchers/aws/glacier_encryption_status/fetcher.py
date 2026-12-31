#!/usr/bin/env python3
"""AWS S3 Glacier vault access policy and lock.

For each S3 Glacier vault in the account and region: the vault access policy
and the vault lock (its state and policy document). One that could not be read is null.

Output: $EVIDENCE_DIR/aws_glacier_encryption_status_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

NOT_ENABLED = {
    "status": "not_enabled",
    "detail": "S3 Glacier is not subscribed or not in use for this account/region "
              "(list-vaults returned a not-subscribed/not-enabled error).",
}


def document(text: str) -> Any:
    """A policy document, {} when the vault has none or it does not parse."""
    try:
        return json.loads(text)
    except ValueError:
        return {}


def collect(run: aws.Run) -> None:
    # "-" is the account of the credentials in use.
    listed = run.call("glacier", "list_vaults", accountId="-", label=False)
    if listed is None:
        if run.service_unavailable:
            run.results.append(NOT_ENABLED)
        else:
            run.fail("aws glacier list-vaults (list) failed")
            run.results = None
        return
    for vault in listed.get("VaultList", []):
        name = vault.get("VaultName")
        if not name:
            continue
        # A vault with no policy or no lock answers ResourceNotFoundException.
        access = run.call("glacier", "get_vault_access_policy", accountId="-", vaultName=name,
                          absent="ResourceNotFoundException", label=f"aws glacier get-vault-access-policy ({name}) failed")
        lock = run.call("glacier", "get_vault_lock", accountId="-", vaultName=name,
                        absent="ResourceNotFoundException", label=f"aws glacier get-vault-lock ({name}) failed")
        run.results.append({
            "name": name,
            "arn": vault.get("VaultARN", "None"),
            "access_policy": None if access is None else document(access.get("policy", {}).get("Policy", "")),
            "vault_lock": None if lock is None else {"state": lock.get("State", "None"), "policy": document(lock.get("Policy", ""))},
        })


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_glacier_encryption_status", collect, results=[]))
