"""aws_backup_vault_encryption tells a customer's key from the default one that AWS manages."""
from __future__ import annotations

import pytest

from tests import aws_parity


@pytest.mark.parametrize("case, total, customer, default", [("populated", 6, 2, 2), ("aws_owned_key", 2, 0, 2), ("one_key_denied", 2, None, None), ("denied", None, None, None)])
def test_who_manages_the_keys(tmp_path, case, total, customer, default):
    run = aws_parity.run_python("backup_vault_encryption", aws_parity.cases("backup_vault_encryption")[case], tmp_path)
    (evidence,) = run["files"].values()
    assert evidence["results"]["summary"] == {
        "total_vaults": total, "customer_managed_key_vaults": customer, "aws_managed_key_vaults": default}
    assert run["exit"] == int(customer is None)
