"""aws_security_groups keeps every rule, whatever its source, and makes the same calls at any group count.

Each test runs the real fetcher against a fake AWS.
"""
from __future__ import annotations

from pathlib import Path

import pytest

pytest.importorskip("boto3")

from tests import aws_parity  # noqa: E402
from tests.aws_fake import on  # noqa: E402


def _run(tmp_path: Path, groups: list[dict]) -> tuple[int, dict]:
    rules = on("ec2", "describe_security_groups", {"SecurityGroups": groups})
    run = aws_parity.run_python("security_groups", aws_parity.case(rules, region="us-east-1"), tmp_path)
    assert run["exit"] == 0, run["stderr"]
    (payload,) = run["files"].values()
    return run["calls"], payload


def _security_groups(n_groups: int) -> list[dict]:
    tcp = {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
    everything = {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
    return [{"GroupId": f"sg-{i}", "GroupName": f"group-{i}", "VpcId": "vpc-1",
             "IpPermissions": [tcp], "IpPermissionsEgress": [everything]} for i in range(n_groups)]


def test_security_groups_makes_the_same_calls_at_any_group_count(tmp_path):
    (tmp_path / "small").mkdir()
    (tmp_path / "large").mkdir()
    small, _ = _run(tmp_path / "small", _security_groups(5))
    large, payload = _run(tmp_path / "large", _security_groups(300))
    assert small == large == 2
    assert payload["results"][0] == {
        "GroupId": "sg-0",
        "Rules": [
            {"Direction": "INBOUND RULES", "Protocol": "tcp", "FromPort": 443, "ToPort": 443,
             "CIDRs": "0.0.0.0/0", "IPv6CIDRs": "", "SecurityGroupIds": "", "PrefixListIds": ""},
            {"Direction": "OUTBOUND RULES", "Protocol": "-1", "FromPort": None, "ToPort": None,
             "CIDRs": "0.0.0.0/0", "IPv6CIDRs": "", "SecurityGroupIds": "", "PrefixListIds": ""},
        ],
        "GroupName": "group-0",
        "VpcId": "vpc-1",
    }
    # Keys are only ever appended: validators match on this order.
    assert list(payload["results"][0]) == ["GroupId", "Rules", "GroupName", "VpcId"]


def test_security_groups_keeps_all_traffic_and_ipv6_rules(tmp_path):
    # Each shape here was missing from the evidence before 0.3.0: an all-traffic
    # rule (protocol -1, no ports) was dropped outright, and IPv6 ranges were
    # never read, so a rule open only to ::/0 looked closed.
    perms = [
        {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "Ipv6Ranges": [{"CidrIpv6": "::/0"}]},
        {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
         "IpRanges": [{"CidrIp": "10.0.0.0/8"}, {"CidrIp": "0.0.0.0/0"}],
         "Ipv6Ranges": [{"CidrIpv6": "2001:db8::/32"}, {"CidrIpv6": "::/0"}]},
        {"IpProtocol": "icmp", "FromPort": -1, "ToPort": -1, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
        {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432,
         "UserIdGroupPairs": [{"GroupId": "sg-app"}]},
    ]
    _, payload = _run(tmp_path, [{"GroupId": "sg-1", "IpPermissions": perms, "IpPermissionsEgress": []}])
    rules = payload["results"][0]["Rules"]
    # Keys are only ever appended: validators match on this order.
    assert all(list(r) == ["Direction", "Protocol", "FromPort", "ToPort", "CIDRs", "IPv6CIDRs",
                           "SecurityGroupIds", "PrefixListIds"] for r in rules)
    assert [(r["Protocol"], r["FromPort"], r["ToPort"], r["CIDRs"], r["IPv6CIDRs"]) for r in rules] == [
        ("-1", None, None, "0.0.0.0/0", ""),
        ("tcp", 22, 22, "", "::/0"),
        ("tcp", 443, 443, "10.0.0.0/8, 0.0.0.0/0", "2001:db8::/32, ::/0"),
        ("icmp", -1, -1, "0.0.0.0/0", ""),
        ("tcp", 5432, 5432, "", ""),
    ]


def test_security_groups_keeps_group_and_prefix_list_sources(tmp_path):
    # Before 0.4.0 a rule sourced from another security group or a prefix list
    # came out with empty CIDRs and nothing else, so it read as a rule that
    # allowed nothing; the group's name and VPC were not recorded either.
    inbound = [
        {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432,
         "UserIdGroupPairs": [{"GroupId": "sg-app", "UserId": "111122223333"},
                              {"GroupId": "sg-peer", "UserId": "444455556666",
                               "VpcPeeringConnectionId": "pcx-1"}]},
        {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
         "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
         "PrefixListIds": [{"PrefixListId": "pl-cloudfront"}, {"PrefixListId": "pl-office"}]},
    ]
    outbound = [
        {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
         "PrefixListIds": [{"PrefixListId": "pl-s3"}]},
        {"IpProtocol": "-1", "UserIdGroupPairs": [{"GroupId": "sg-self"}]},
    ]
    _, payload = _run(tmp_path, [{"GroupId": "sg-1", "GroupName": "db", "VpcId": "vpc-9",
                                  "IpPermissions": inbound, "IpPermissionsEgress": outbound}])
    (group,) = payload["results"]
    assert (group["GroupId"], group["GroupName"], group["VpcId"]) == ("sg-1", "db", "vpc-9")
    assert [(r["Direction"], r["CIDRs"], r["SecurityGroupIds"], r["PrefixListIds"]) for r in group["Rules"]] == [
        # Same-account references are the bare group id; another account's are
        # <account-id>/<group-id>, as the console writes them.
        ("INBOUND RULES", "", "sg-app, 444455556666/sg-peer", ""),
        ("INBOUND RULES", "10.0.0.0/8", "", "pl-cloudfront, pl-office"),
        ("OUTBOUND RULES", "", "", "pl-s3"),
        ("OUTBOUND RULES", "", "sg-self", ""),
    ]
