"""Every ported AWS fetcher writes the evidence its bash version wrote. See aws_parity.py."""
from __future__ import annotations

import pytest

pytest.importorskip("boto3")

from tests import aws_parity  # noqa: E402

ALL = [(fetcher, name) for fetcher in aws_parity.names() for name in aws_parity.cases(fetcher)]


@pytest.mark.parametrize("fetcher, name", ALL, ids=[f"{f}-{n}" for f, n in ALL])
def test_python_matches_bash(fetcher, name, tmp_path):
    spec = aws_parity.cases(fetcher)[name]
    actual = aws_parity.run_python(fetcher, spec, tmp_path)
    difference = aws_parity.differences(aws_parity.golden(fetcher)[name], actual, spec["same_requests"])
    assert not difference, f"\n{difference}\n{actual['stderr']}"


@pytest.mark.parametrize("fetcher", aws_parity.names())
def test_cases_cover_the_port(fetcher):
    """Every case has a recording, and at least one is empty-handed, one full, one failing."""
    recorded = aws_parity.golden(fetcher)
    assert list(recorded) == list(aws_parity.cases(fetcher)), "record the goldens again"
    assert {"empty", "populated"} <= set(recorded)
    assert any(r["exit"] for r in recorded.values()), "no case fails a call"
    assert not any(r["unexpected"] for r in recorded.values()), "a call no rule describes"
