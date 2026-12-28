"""aws_route53_resolver_dns_security reports each VPC's DNSSEC, DNS Firewall and query logging.

The test runs the real fetcher against a fake AWS. What it holds the fetcher to: only COMPLETE firewall and ACTIVE query-log associations count,
a DNS Firewall Advanced rule has no domain list name, and a failed call reads
null (never "off" or "none") and still writes the evidence file.
"""
from __future__ import annotations

from pathlib import Path

import pytest

pytest.importorskip("boto3")

from tests import aws_parity  # noqa: E402
from tests.aws_fake import on  # noqa: E402

# Each answer's list, keyed as RESPONSES below is.
LISTS = {"describe_vpcs": "Vpcs", "list_resolver_dnssec_configs": "ResolverDnssecConfigs",
         "list_firewall_rule_group_associations": "FirewallRuleGroupAssociations",
         "list_firewall_rules": "FirewallRules", "list_firewall_domain_lists": "FirewallDomainLists",
         "list_resolver_query_log_config_associations": "ResolverQueryLogConfigAssociations"}


def _rule(name, action, list_id=None, block=None, threat=None):
    tp_id, kind, conf = threat or (None, None, None)
    rule = {"Name": name, "Priority": 1, "Action": action, "BlockResponse": block, "FirewallDomainListId": list_id,
            "FirewallThreatProtectionId": tp_id, "DnsThreatProtection": kind, "ConfidenceThreshold": conf}
    return {k: v for k, v in rule.items() if v is not None}


RESPONSES = {
    "ec2 describe-vpcs": [
        {"VpcId": "vpc-prod", "IsDefault": False, "Tags": [{"Key": "Name", "Value": "prod"}]},
        {"VpcId": "vpc-stg", "IsDefault": False, "Tags": [{"Key": "Name", "Value": "staging"}]},
        {"VpcId": "vpc-default", "IsDefault": True},
    ],
    "route53resolver list-resolver-dnssec-configs": [
        {"Id": "rdsc-1", "ResourceId": "vpc-prod", "ValidationStatus": "ENABLED"},
        {"Id": "rdsc-2", "ResourceId": "vpc-default", "ValidationStatus": "USE_LOCAL_RESOURCE_SETTING"},
        {"Id": "rdsc-3", "ResourceId": "vpc-deleted", "ValidationStatus": "ENABLED"},
    ],
    "route53resolver list-firewall-rule-group-associations": [
        {"VpcId": "vpc-prod", "FirewallRuleGroupId": "rslvr-frg-1", "Name": "a", "Priority": 101,
         "Status": "COMPLETE", "MutationProtection": "ENABLED"},
        {"VpcId": "vpc-prod", "FirewallRuleGroupId": "rslvr-frg-2", "Name": "b", "Priority": 200,
         "Status": "COMPLETE", "MutationProtection": "DISABLED"},
        {"VpcId": "vpc-stg", "FirewallRuleGroupId": "rslvr-frg-1", "Name": "c", "Priority": 101,
         "Status": "UPDATING", "MutationProtection": "DISABLED"},
    ],
    "route53resolver list-firewall-rules rslvr-frg-1": [
        _rule("block-threats", "BLOCK", "rslvr-fdl-aws", "NODATA"),
        _rule("alert-unnamed", "ALERT", "rslvr-fdl-elsewhere"),
    ],
    "route53resolver list-firewall-rules rslvr-frg-2": [
        _rule("tunneling", "BLOCK", None, "NXDOMAIN", ("rslvr-ftp-1", "DNS_TUNNELING", "HIGH")),
    ],
    "route53resolver list-firewall-domain-lists": [
        {"Id": "rslvr-fdl-aws", "Name": "AWSManagedDomainsAggregateThreatList",
         "ManagedOwnerName": "Route 53 Resolver DNS Firewall"},
    ],
    "route53resolver list-resolver-query-log-config-associations": [
        {"ResourceId": "vpc-prod", "ResolverQueryLogConfigId": "rqlc-1", "Status": "ACTIVE", "Error": "NONE"},
        {"ResourceId": "vpc-stg", "ResolverQueryLogConfigId": "rqlc-2", "Status": "ACTION_NEEDED", "Error": "DESTINATION_NOT_FOUND"},
    ],
}


def _run(tmp_path: Path, responses: dict) -> tuple[dict, dict]:
    """A call with no answer in `responses` is denied."""
    rules = []
    for call, listed in responses.items():
        service, command, *group = call.split()
        operation = command.replace("-", "_")
        rules.append(on(service, operation, {LISTS[operation]: listed},
                        when={"FirewallRuleGroupId": group[0]} if group else None))
    run = aws_parity.run_python("route53_resolver_dns_security", aws_parity.case(*rules), tmp_path)
    ((name, evidence),) = run["files"].items()
    assert name == "aws_route53_resolver_dns_security_ambient_us-gov-west-1.json"
    return run, evidence


def test_each_vpc_reports_dnssec_firewall_and_query_logging(tmp_path):
    r, doc = _run(tmp_path, RESPONSES)
    assert r["exit"] == 0, r["stderr"]
    vpcs = {v["Id"]: v for v in doc["results"]}

    prod = vpcs["vpc-prod"]
    assert prod["DnssecValidation"] == "ENABLED"
    assert prod["DnsFirewall"]["Associated"] is True
    rules = {rule["Name"]: rule for g in prod["DnsFirewall"]["RuleGroups"] for rule in g["Rules"]}
    assert rules["block-threats"]["DomainListName"] == "AWSManagedDomainsAggregateThreatList"
    assert rules["alert-unnamed"]["DomainListName"] == "unknown"
    assert rules["tunneling"]["DomainListName"] is None
    assert rules["tunneling"]["FirewallThreatProtectionId"] == "rslvr-ftp-1"
    assert prod["QueryLogging"] == {"Enabled": True, "Associations": [
        {"ConfigId": "rqlc-1", "Status": "ACTIVE", "Error": "NONE"}]}

    stg = vpcs["vpc-stg"]
    assert stg["DnssecValidation"] == "NOT_CONFIGURED"
    # An association still UPDATING is listed but does not count as associated.
    assert stg["DnsFirewall"]["Associated"] is False
    assert [g["Status"] for g in stg["DnsFirewall"]["RuleGroups"]] == ["UPDATING"]
    assert stg["QueryLogging"]["Enabled"] is False
    assert stg["QueryLogging"]["Associations"][0]["Error"] == "DESTINATION_NOT_FOUND"

    default = vpcs["vpc-default"]
    assert default["Default"] is True and default["Name"] == ""
    assert default["DnssecValidation"] == "USE_LOCAL_RESOURCE_SETTING"
    assert default["DnsFirewall"] == {"Associated": False, "RuleGroups": []}

    assert [c["ResourceId"] for c in doc["OrphanedDnssecConfigs"]] == ["vpc-deleted"]


def test_a_failed_rule_group_read_is_null_not_empty(tmp_path):
    responses = {k: v for k, v in RESPONSES.items() if k != "route53resolver list-firewall-rules rslvr-frg-2"}
    r, doc = _run(tmp_path, responses)
    assert r["exit"] == 1
    assert "list-firewall-rules (rslvr-frg-2) failed" in r["failure"]["error"]
    prod = next(v for v in doc["results"] if v["Id"] == "vpc-prod")
    rules = {g["Id"]: g["Rules"] for g in prod["DnsFirewall"]["RuleGroups"]}
    assert rules["rslvr-frg-2"] is None and len(rules["rslvr-frg-1"]) == 2
    status = r["failure"]
    assert status["code"] == "not_authorized" and "rslvr-frg-2" in status["error"]


def test_failed_list_calls_read_null_not_off(tmp_path):
    failing = ("route53resolver list-resolver-dnssec-configs",
               "route53resolver list-firewall-rule-group-associations",
               "route53resolver list-resolver-query-log-config-associations")
    r, doc = _run(tmp_path, {k: v for k, v in RESPONSES.items() if k not in failing})
    assert r["exit"] == 1
    assert len(doc["results"]) == 3
    for vpc in doc["results"]:
        assert vpc["DnssecValidation"] is None
        assert vpc["DnsFirewall"] == {"Associated": None, "RuleGroups": None}
        assert vpc["QueryLogging"] == {"Enabled": None, "Associations": None}
    assert doc["OrphanedDnssecConfigs"] is None


def test_a_failed_vpc_list_does_not_mark_every_dnssec_config_orphaned(tmp_path):
    r, doc = _run(tmp_path, {k: v for k, v in RESPONSES.items() if k != "ec2 describe-vpcs"})
    assert r["exit"] == 1
    assert doc["results"] == [] and doc["OrphanedDnssecConfigs"] is None
