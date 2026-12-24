"""aws_emr_encryption_status describes a security configuration once, however many clusters name it."""
from __future__ import annotations

import pytest

pytest.importorskip("boto3")

from tests import aws_parity  # noqa: E402
from tests.aws_cases.emr_encryption_status import CASES  # noqa: E402


@pytest.mark.parametrize("name, calls", [
    ("populated", 8),  # identity, list, 4 clusters, 2 configurations; 3 clusters name one
    ("configuration_denied", 9),  # a denied configuration is not asked for again: identity, list, 5 clusters, 2
])
def test_each_configuration_is_described_once(tmp_path, name, calls):
    assert aws_parity.run_python("emr_encryption_status", CASES[name], tmp_path)["calls"] == calls
