#!/usr/bin/env python3
"""AWS Route 53 Resolver DNS security.

For each VPC in the account and region: Resolver DNSSEC validation, the DNS
Firewall rule groups with their rules, and Resolver query logging. Maps to
KSI-SVC-VCM, KSI-CNA-RNT and KSI-MLA-LET.

A field whose call failed reads null, not "off" or empty.

Output: $EVIDENCE_DIR/aws_route53_resolver_dns_security_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

Items = List[Dict[str, Any]]


def items(answer: Optional[Dict[str, Any]], key: str) -> Optional[Items]:
    """The list in an answer; None when the call failed."""
    return None if answer is None else answer.get(key) or []


def rule_record(rule: Dict[str, Any], list_names: Dict[str, Any]) -> Dict[str, Any]:
    # A DNS Firewall Advanced rule has a threat protection in place of a domain list.
    list_id = rule.get("FirewallDomainListId")
    return {
        "Name": rule.get("Name"),
        "Priority": rule.get("Priority"),
        "Action": rule.get("Action"),
        "BlockResponse": rule.get("BlockResponse"),
        "DomainListId": list_id,
        "FirewallThreatProtectionId": rule.get("FirewallThreatProtectionId"),
        "DnsThreatProtection": rule.get("DnsThreatProtection"),
        "ConfidenceThreshold": rule.get("ConfidenceThreshold"),
        "DomainListName": None if list_id is None else list_names.get(list_id) or "unknown",
    }


def dnssec_validation(vpc_id: str, configs: Optional[Items]) -> Optional[str]:
    if configs is None:
        return None
    config = next((c for c in configs if c.get("ResourceId") == vpc_id), {})
    return config.get("ValidationStatus") or "NOT_CONFIGURED"


def dns_firewall(vpc_id: str, associations: Optional[Items], rules: Dict[str, Optional[Items]]) -> Dict[str, Any]:
    if associations is None:
        return {"Associated": None, "RuleGroups": None}
    own = [a for a in associations if a.get("VpcId") == vpc_id]
    return {
        # An association in another state, such as UPDATING, is listed but does not count.
        "Associated": any(a.get("Status") == "COMPLETE" for a in own),
        "RuleGroups": [{
            "Id": a["FirewallRuleGroupId"],
            "Name": a.get("Name"),
            "Priority": a.get("Priority"),
            "Status": a.get("Status"),
            "MutationProtection": a.get("MutationProtection"),
            "Rules": rules[a["FirewallRuleGroupId"]],
        } for a in own],
    }


def query_logging(vpc_id: str, associations: Optional[Items]) -> Dict[str, Any]:
    if associations is None:
        return {"Enabled": None, "Associations": None}
    own = [a for a in associations if a.get("ResourceId") == vpc_id]
    return {
        "Enabled": any(a.get("Status") == "ACTIVE" for a in own),
        "Associations": [{"ConfigId": a.get("ResolverQueryLogConfigId"), "Status": a.get("Status"),
                          "Error": a.get("Error")} for a in own],
    }


def collect(run: aws.Run) -> None:
    vpcs = items(run.call("ec2", "describe_vpcs"), "Vpcs")
    configs = items(run.call("route53resolver", "list_resolver_dnssec_configs"), "ResolverDnssecConfigs")
    groups = items(run.call("route53resolver", "list_firewall_rule_group_associations"),
                   "FirewallRuleGroupAssociations")
    lists = items(run.call("route53resolver", "list_firewall_domain_lists"), "FirewallDomainLists")
    logs = items(run.call("route53resolver", "list_resolver_query_log_config_associations"),
                 "ResolverQueryLogConfigAssociations")

    list_names = {entry["Id"]: entry.get("Name") for entry in lists or []}
    # The rules of each associated group; None for a group whose rules could not be read.
    rules: Dict[str, Optional[Items]] = {}
    for group in sorted({a["FirewallRuleGroupId"] for a in groups or []}):
        found = items(run.call("route53resolver", "list_firewall_rules", FirewallRuleGroupId=group,
                               label=f"aws route53resolver list-firewall-rules ({group}) failed"), "FirewallRules")
        rules[group] = None if found is None else [rule_record(rule, list_names) for rule in found]

    for vpc in vpcs or []:
        name = next((tag.get("Value") for tag in vpc.get("Tags") or [] if tag.get("Key") == "Name"), None)
        run.results.append({
            "Id": vpc["VpcId"],
            "Name": name or "",
            "Default": vpc.get("IsDefault"),
            "DnssecValidation": dnssec_validation(vpc["VpcId"], configs),
            "DnsFirewall": dns_firewall(vpc["VpcId"], groups, rules),
            "QueryLogging": query_logging(vpc["VpcId"], logs),
        })

    # Without the VPC list, every config would look like an orphan.
    orphans = None
    if vpcs is not None and configs is not None:
        known = {vpc["VpcId"] for vpc in vpcs}
        orphans = [{"Id": c.get("Id"), "ResourceId": c.get("ResourceId"), "ValidationStatus": c.get("ValidationStatus")}
                   for c in configs if c.get("ResourceId") not in known]
    run.evidence = {"metadata": run.metadata, "results": None if vpcs is None else run.results, "OrphanedDnssecConfigs": orphans}


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_route53_resolver_dns_security", collect, results=[]))
