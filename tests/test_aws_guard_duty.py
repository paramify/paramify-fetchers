"""aws_guard_duty says HEALTHY only for detectors that were read and are enabled."""
from __future__ import annotations

import pytest

from tests import aws_parity


@pytest.mark.parametrize("case, status, issues, count", [
    ("populated", "HEALTHY", [], "3"),
    ("empty", "REQUIRES_ATTENTION", ["no_detectors"], "0"),
    ("not_subscribed", "REQUIRES_ATTENTION", ["no_detectors"], "0"),
    ("one_disabled", "REQUIRES_ATTENTION", ["detectors_disabled"], "2"),
    ("list_denied", "UNKNOWN", ["detectors_not_read"], None),
    ("one_detector_denied", "UNKNOWN", ["detectors_not_read"], "2"),
    ("one_disabled_one_denied", "REQUIRES_ATTENTION", ["detectors_disabled", "detectors_not_read"], "2"),
])
def test_health_status(tmp_path, case, status, issues, count):
    run = aws_parity.run_python("guard_duty", aws_parity.cases("guard_duty")[case], tmp_path)
    (evidence,) = run["files"].values()
    summary = evidence["results"]["summary"]
    assert (summary["health_status"], summary["issues"], summary["detector_count"]) == (status, issues, count)
    assert run["exit"] == int("detectors_not_read" in issues)
