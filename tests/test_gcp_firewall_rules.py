"""GCP firewall rule exposure verdicts: pure functions, no SDK or network."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

GCP = Path(__file__).resolve().parent.parent / "fetchers" / "gcp"
sys.path.insert(0, str(GCP / "_shared"))

_spec = importlib.util.spec_from_file_location(
    "gcp_firewall_rules_under_test", GCP / "firewall_rules" / "fetcher.py"
)
firewall = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(firewall)


def record(*allowed, **fields):
    rule = {
        "name": "rule-a",
        "direction": "INGRESS",
        "sourceRanges": ["0.0.0.0/0"],
        "allowed": [{"IPProtocol": p, "ports": ports} for p, ports in allowed],
        **fields,
    }
    return firewall.firewall_record(rule)


@pytest.mark.parametrize(
    "allowed, expected",
    [
        ([("all", [])], True),
        ([("tcp", [])], True),
        ([("sctp", [])], True),
        ([("17", [])], True),
        ([("udp", ["0-65535"])], True),
        ([("tcp", ["1-65535"])], True),
        # Ranges of one protocol count together, in any order, across entries.
        ([("tcp", ["30001-65535", "1-30000"])], True),
        ([("tcp", ["1-40000", "20-30", "30000-65535"])], True),
        ([("tcp", ["1-30000"]), ("tcp", ["30001-65535"])], True),
        # Port 30001 is closed; two halves of different protocols; one port short.
        ([("tcp", ["1-30000", "30002-65535"])], False),
        ([("tcp", ["1-30000"]), ("udp", ["30001-65535"])], False),
        ([("tcp", ["1-65534"])], False),
        ([("tcp", ["443"])], False),
        ([("tcp", ["bad", "1-x"])], False),
        # These protocols have no ports.
        ([("icmp", [])], False),
        ([("esp", []), ("50", [])], False),
    ],
)
def test_exposes_all_ports(allowed, expected):
    assert record(*allowed)["exposes_all_ports"] is expected


def test_all_ports_from_a_private_range_is_not_exposed():
    assert record(("tcp", ["0-65535"]), sourceRanges=["10.0.0.0/8"])["exposes_all_ports"] is False


def test_tcp_by_number_exposes_a_sensitive_port():
    assert record(("6", ["22"]))["internet_exposed_sensitive_services"] == ["ssh"]
