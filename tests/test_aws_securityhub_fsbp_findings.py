"""aws_securityhub_fsbp_findings when the findings cannot be read.

Not a parity case: the bash version broke here. It counted each line of the CLI's
error text as a failure of its own and left the results null only because jq failed.
"""
from __future__ import annotations

import pytest

pytest.importorskip("boto3")

from tests import aws_parity  # noqa: E402
from tests.aws_fake import on  # noqa: E402

FINDING = {"SchemaVersion": "2018-10-08", "Id": "1", "ProductArn": "arn:p", "GeneratorId": "fsbp/S3.1", "AwsAccountId": "111122223333",
           "CreatedAt": "2026-01-01T00:00:00Z", "UpdatedAt": "2026-01-01T00:00:00Z", "Title": "t", "Description": "d", "Resources": []}


@pytest.mark.parametrize(("error", "on_page", "code"), [
    ("AccessDeniedException", 0, "not_authorized"), ("ThrottlingException", 1, "rate_limited")])
def test_unread_findings_are_null_and_fail_the_run(tmp_path, error, on_page, code):
    run = aws_parity.run_python("securityhub_fsbp_findings", aws_parity.case(
        on("securityhub", "get_findings", {"Findings": [FINDING]}, error=error, on_page=on_page)), tmp_path)
    assert run["exit"] == 1
    assert run["failure"] == {"code": code, "error": "1 AWS API failure(s); first: aws securityhub get-findings failed"}
    (evidence,) = run["files"].values()
    # No counts of zero, and not hub_enabled: false.
    assert evidence["results"] is None
