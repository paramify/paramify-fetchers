"""An AWS that denies every call leaves no evidence that reads as an account with nothing in it."""
from __future__ import annotations

import pytest

from tests import aws_parity


@pytest.mark.parametrize("fetcher", aws_parity.names())
def test_nothing_reads_as_none_when_every_call_is_denied(fetcher, tmp_path):
    """Write null for what was not read: see `listed` and `joined` in aws_common.py."""
    run = aws_parity.refused(fetcher, tmp_path)
    (evidence,) = run["files"].values()
    assert run["exit"] == 1
    assert aws_parity.reads_as_none({k: v for k, v in evidence.items() if k != "metadata"}) == []
