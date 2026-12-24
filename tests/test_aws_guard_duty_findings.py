"""aws_guard_duty_findings with a look-back of "08" days.

Not a parity case: bash read a leading 0 as octal, stopped at the 8 and wrote an
empty evidence file.
"""
from __future__ import annotations

import pytest

pytest.importorskip("boto3")

from tests import aws_parity  # noqa: E402
from tests.aws_fake import on  # noqa: E402


def test_a_lookback_that_is_not_octal_is_read_as_decimal(tmp_path):
    run = aws_parity.run_python("guard_duty_findings", aws_parity.case(
        on("guardduty", "list_detectors", {"DetectorIds": []}), env={"GUARD_DUTY_FINDINGS_LOOKBACK_DAYS": "08"}), tmp_path)
    assert run["exit"] == 0, run["stderr"]
    (evidence,) = run["files"].values()
    assert evidence["metadata"]["lookback_days"] == 8
    assert evidence["metadata"]["since_epoch_ms"] == (int(aws_parity.NOW.timestamp()) - 8 * 86400) * 1000
