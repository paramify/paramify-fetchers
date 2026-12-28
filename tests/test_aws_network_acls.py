"""aws_network_acls keeps the other ACLs when one comes back without its entries.

The bash version wrote an empty list for the whole region and passed.
"""
from __future__ import annotations

import pytest

pytest.importorskip("boto3")

from tests import aws_parity  # noqa: E402
from tests.aws_fake import on  # noqa: E402


def test_an_acl_without_entries_does_not_lose_the_others(tmp_path):
    entry = {"RuleNumber": 100, "Egress": False, "Protocol": "-1", "RuleAction": "allow", "CidrBlock": "0.0.0.0/0"}
    answer = {"NetworkAcls": [{"NetworkAclId": "acl-1"}, {"NetworkAclId": "acl-2", "Entries": [entry]}]}
    run = aws_parity.run_python("network_acls", aws_parity.case(on("ec2", "describe_network_acls", answer)), tmp_path)
    assert run["exit"] == 0, run["stderr"]
    (evidence,) = run["files"].values()
    assert [(a["NetworkAclId"], len(a["Entries"])) for a in evidence["results"]] == [("acl-1", 0), ("acl-2", 1)]
