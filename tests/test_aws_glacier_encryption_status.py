"""aws_glacier_encryption_status keeps a vault whose policy text is blank.

The bash version lost such a vault from the evidence: it built the record from
the blank text, and jq failed.
"""
from __future__ import annotations

import pytest

pytest.importorskip("boto3")

from tests import aws_parity  # noqa: E402
from tests.aws_cases.glacier_encryption_status import LIST, access, lock, vaults  # noqa: E402
from tests.aws_fake import on  # noqa: E402


@pytest.mark.parametrize("blank", ["access", "lock"])
def test_a_blank_policy_reads_as_no_policy(tmp_path, blank):
    texts = {"access": '{"a": 1}', "lock": '{"b": 2}', blank: ""}
    run = aws_parity.run_python("glacier_encryption_status", aws_parity.case(
        on(*LIST, vaults("records")), access("records", texts["access"]),
        lock("records", State="Locked", Policy=texts["lock"])), tmp_path)
    (evidence,) = run["files"].values()
    (vault,) = evidence["results"]
    assert run["exit"] == 0
    assert vault["name"] == "records"
    assert vault["access_policy"] == ({} if blank == "access" else {"a": 1})
    assert vault["vault_lock"] == {"state": "Locked", "policy": {} if blank == "lock" else {"b": 2}}
