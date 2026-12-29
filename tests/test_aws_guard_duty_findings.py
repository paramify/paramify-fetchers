"""aws_guard_duty_findings reads every finding of the look-back window it states."""
from __future__ import annotations

from tests import aws_parity
from tests.aws_fake import on


def test_a_lookback_with_a_leading_zero_is_decimal(tmp_path):
    run = aws_parity.run_python("guard_duty_findings", aws_parity.case(
        on("guardduty", "list_detectors", {"DetectorIds": []}), env={"GUARD_DUTY_FINDINGS_LOOKBACK_DAYS": "08"}), tmp_path)
    assert run["exit"] == 0, run["stderr"]
    (evidence,) = run["files"].values()
    assert evidence["metadata"]["lookback_days"] == 8
    assert evidence["metadata"]["since_epoch_ms"] == (int(aws_parity.NOW.timestamp()) - 8 * 86400) * 1000


def test_every_page_of_findings_is_read(tmp_path):
    run = aws_parity.run_python("guard_duty_findings", aws_parity.cases("guard_duty_findings")["many_pages"], tmp_path)
    asked = [params["FindingIds"] for _, operation, _, params in run["requests"] if operation == "get_findings"]
    assert sum(map(len, asked)) == 52


def test_critical_findings_are_counted_apart(tmp_path):
    levels = {"low": [3.9], "medium": [4, 6.9], "high": [7, 8.9], "critical": [9, 10]}
    findings = [{"Id": str(n), "Severity": n, "Type": "t"} for level in levels.values() for n in level]
    run = aws_parity.run_python("guard_duty_findings", aws_parity.case(
        on("guardduty", "list_detectors", {"DetectorIds": ["d"]}), on("guardduty", "list_findings", {"FindingIds": ["1"]}),
        on("guardduty", "get_findings", {"Findings": findings})), tmp_path)
    (evidence,) = run["files"].values()
    assert evidence["results"]["summary"]["by_severity"] == {level: len(given) for level, given in levels.items()}
