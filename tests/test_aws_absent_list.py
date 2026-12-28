"""An answer without its list reads as an empty list: zero counts, not an empty summary.

The bash versions of these fetchers lost their summary to a jq error on this input and
still exited 0, so it is tested here and not in the parity cases.
"""
from __future__ import annotations

import pytest

pytest.importorskip("boto3")

from tests import aws_parity  # noqa: E402
from tests.aws_fake import on  # noqa: E402


@pytest.mark.parametrize("fetcher, service, operation, items", [
    ("backup_vault_encryption", "backup", "list_backup_vaults", "vaults"),
    ("client_vpn_tls", "ec2", "describe_client_vpn_endpoints", "client_vpn_endpoints"),
])
def test_an_answer_without_its_list_counts_zero(tmp_path, fetcher, service, operation, items):
    run = aws_parity.run_python(fetcher, aws_parity.case(on(service, operation, {})), tmp_path)
    assert (run["exit"], run["failure"]) == (0, None)
    (evidence,) = run["files"].values()
    assert evidence["results"][items] == []
    summary = evidence["results"]["summary"]
    assert summary and set(summary.values()) == {0}
