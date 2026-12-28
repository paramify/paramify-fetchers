"""The SSM compliance fetchers when an answer has no list in it.

Not a parity case: jq failed on the null, and the bash versions reported success
with an evidence file that had no summary.
"""
from __future__ import annotations

import pytest

pytest.importorskip("boto3")

from tests import aws_parity  # noqa: E402
from tests.aws_fake import on  # noqa: E402


@pytest.mark.parametrize(("fetcher", "operations", "summary"), [
    ("ssm_patch_compliance", ["describe_instance_information", "list_resource_compliance_summaries"],
     {"managed_instance_count": 0, "compliant_count": 0, "non_compliant_count": 0}),
    ("ssm_compliance_summary", ["list_compliance_summaries", "list_resource_compliance_summaries", "list_compliance_items"],
     {"total_resources": 0, "compliant_resources": 0, "non_compliant_resources": 0}),
])
def test_an_answer_without_its_list_counts_as_empty(tmp_path, fetcher, operations, summary):
    run = aws_parity.run_python(fetcher, aws_parity.case(*(on("ssm", operation) for operation in operations)), tmp_path)
    assert run["exit"] == 0, run["stderr"]
    (evidence,) = run["files"].values()
    assert evidence["results"].pop("summary") == summary
    assert all(rows == [] for rows in evidence["results"].values())
