"""A failure is reported although the rest of the run is valid evidence."""
from __future__ import annotations

import pytest

from tests import aws_parity

NO_IDENTITY = [
    ("kafka_encryption_status", "not_in_use_no_identity"), ("memorydb_encryption_status", "not_in_use_no_identity"),
    ("organizations_scp", "not_in_use_no_identity"), ("resource_inventory", "not_in_use_without_identity"),
    ("shield_dos_protection", "never_subscribed_and_no_identity")]


@pytest.mark.parametrize("fetcher, case", NO_IDENTITY)
def test_evidence_that_names_no_account_fails_the_run(tmp_path, fetcher, case):
    run = aws_parity.run_python(fetcher, aws_parity.cases(fetcher)[case], tmp_path)
    (evidence,) = run["files"].values()
    assert evidence["metadata"]["account_id"] == "unknown"
    assert run["exit"] == 1
    assert "get-caller-identity" in run["failure"]["error"]


@pytest.mark.parametrize("case, code", [("no_index_in_this_region", 0), ("default_and_count_denied", 1), ("not_in_use", 0)])
def test_a_region_without_an_index_is_not_a_failure(tmp_path, case, code):
    assert aws_parity.run_python("resource_inventory", aws_parity.cases("resource_inventory")[case], tmp_path)["exit"] == code


def test_a_missing_setting_is_the_operators_to_fix(tmp_path):
    run = aws_parity.run_python("lambda_scheduled_cleanup", aws_parity.case(), tmp_path)
    assert run["failure"] == {"code": "bad_config", "error": "LAMBDA_CLEANUP_RULE_NAME and LAMBDA_CLEANUP_FUNCTION_NAME must be set"}
