#!/usr/bin/env python3
"""AWS WAF coverage of Application Load Balancers.

Which ALBs have a WAFv2 Web ACL, checked from both sides (the Web ACL that the
ALB names, and the ALBs that the Web ACL lists), and each such Web ACL's rules.
What could not be read is null, never "not protected".

Output: $EVIDENCE_DIR/aws_alb_waf_coverage_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

Record = Dict[str, Any]
WEB_ACL_DETAILS = ("Description", "DefaultAction", "ManagedByFirewallManager", "Capacity", "CloudWatchMetricsEnabled",
                   "SampledRequestsEnabled", "PreProcessFirewallManagerRuleGroups", "Rules",
                   "PostProcessFirewallManagerRuleGroups")
SUMMARY = ("total_albs", "internet_facing_albs", "albs_with_web_acl", "albs_without_web_acl",
           "internet_facing_albs_without_web_acl", "albs_unread", "total_web_acls", "albs_confirmed_both_ways",
           "internet_facing_albs_confirmed_both_ways", "all_internet_facing_albs_confirmed_both_ways",
           "albs_not_listed_by_their_web_acl", "web_acl_listings_not_matched", "web_acl_listings_unread")


# --- the Web ACL's rules ------------------------------------------------------

def action(value: Optional[Record]) -> Optional[str]:
    """AWS writes an action as an object with one key: {"Block": {}}."""
    return next(iter(value or {}), None)


def group_changes(group: Record) -> Record:
    """What a reference changes about the rule group: the rules it excludes (they only
    count) and the rules whose action it overrides (Count turns a block off)."""
    return {
        "ExcludedRules": [rule["Name"] for rule in group.get("ExcludedRules") or []],
        "RuleActionOverrides": [{"Name": rule.get("Name"), "Action": action(rule.get("ActionToUse"))}
                                for rule in group.get("RuleActionOverrides") or []],
    }


def rule_groups(statement: Record) -> Record:
    managed, custom = statement.get("ManagedRuleGroupStatement"), statement.get("RuleGroupReferenceStatement")
    return {
        "ManagedRuleGroup": None if managed is None else {
            "VendorName": managed.get("VendorName"), "Name": managed.get("Name"), "Version": managed.get("Version"),
            **group_changes(managed)},
        "RuleGroup": None if custom is None else {"ARN": custom.get("ARN"), **group_changes(custom)},
    }


def rule_record(rule: Record) -> Record:
    statement = rule.get("Statement") or {}
    return {
        "Name": rule.get("Name"),
        "Priority": rule.get("Priority"),
        "Action": action(rule.get("Action")),
        "OverrideAction": action(rule.get("OverrideAction")),
        **rule_groups(statement),
        "RateLimit": (statement.get("RateBasedStatement") or {}).get("Limit"),
    }


def firewall_manager_group(group: Record) -> Record:
    return {
        "Name": group.get("Name"),
        "Priority": group.get("Priority"),
        "OverrideAction": action(group.get("OverrideAction")),
        **rule_groups(group.get("FirewallManagerStatement") or {}),
    }


def web_acl_record(acl: Record) -> Record:
    visibility = acl.get("VisibilityConfig") or {}
    rules = acl.get("Rules")
    return {
        "Name": acl.get("Name"),
        "Id": acl.get("Id"),
        "ARN": acl.get("ARN"),
        "Description": acl.get("Description"),
        "DefaultAction": action(acl.get("DefaultAction")),
        "ManagedByFirewallManager": acl.get("ManagedByFirewallManager"),
        "Capacity": acl.get("Capacity"),
        "CloudWatchMetricsEnabled": visibility.get("CloudWatchMetricsEnabled"),
        "SampledRequestsEnabled": visibility.get("SampledRequestsEnabled"),
        # Firewall Manager rule groups run before (pre) and after (post) the Web ACL's own rules.
        "PreProcessFirewallManagerRuleGroups": [
            firewall_manager_group(g) for g in acl.get("PreProcessFirewallManagerRuleGroups") or []],
        "Rules": None if rules is None else [rule_record(rule) for rule in rules],
        "PostProcessFirewallManagerRuleGroups": [
            firewall_manager_group(g) for g in acl.get("PostProcessFirewallManagerRuleGroups") or []],
    }


# --- both sides of the association --------------------------------------------

def add_web_acl(lb: Record, attached: Dict[str, Optional[Record]], listed: Dict[str, List[str]]) -> None:
    """Add what each side says to an ALB's record; null where that side was not read."""
    arn = lb["LoadBalancerArn"]
    acl = attached.get(arn) or {}
    lb.update({
        "HasWebAcl": bool(acl) if arn in attached else None,
        "WebAclArn": acl.get("ARN"),
        "WebAclName": acl.get("Name"),
        "ListedByWebAcl": arn in listed[acl["ARN"]] if acl and acl["ARN"] in listed else None,
    })


def count_web_acl(albs: List[Record], has: bool) -> Optional[int]:
    """ALBs with or without a Web ACL; null when any of `albs` is unread."""
    if any(lb["HasWebAcl"] is None for lb in albs):
        return None
    return sum(lb["HasWebAcl"] is has for lb in albs)


def count_confirmed(albs: List[Record]) -> Optional[int]:
    """ALBs confirmed from both sides; null when any of `albs` is unread from either side."""
    if any(lb["HasWebAcl"] is None or (lb["HasWebAcl"] and lb["ListedByWebAcl"] is None) for lb in albs):
        return None
    return sum(lb["ListedByWebAcl"] is True for lb in albs)


def summarize(albs: List[Record], web_acls: List[Record], listed: Dict[str, List[str]]) -> Record:
    public = [lb for lb in albs if lb["Scheme"] == "internet-facing"]
    named = {lb["LoadBalancerArn"]: lb["WebAclArn"] for lb in albs}
    confirmed, public_confirmed = count_confirmed(albs), count_confirmed(public)
    return {
        "total_albs": len(albs),
        "internet_facing_albs": len(public),
        "albs_with_web_acl": count_web_acl(albs, True),
        "albs_without_web_acl": count_web_acl(albs, False),
        "internet_facing_albs_without_web_acl": count_web_acl(public, False),
        "albs_unread": sum(lb["HasWebAcl"] is None for lb in albs),
        "total_web_acls": len(web_acls),
        "albs_confirmed_both_ways": confirmed,
        "internet_facing_albs_confirmed_both_ways": public_confirmed,
        # null, not true, when there is no internet-facing ALB to confirm.
        "all_internet_facing_albs_confirmed_both_ways":
            None if public_confirmed is None or not public else public_confirmed == len(public),
        # Both null when any ALB is unread from either side: an unread list is not an empty one.
        "albs_not_listed_by_their_web_acl":
            None if confirmed is None else sum(lb["ListedByWebAcl"] is False for lb in albs),
        # Pairs a Web ACL lists whose ALB does not name that Web ACL back.
        "web_acl_listings_not_matched":
            None if confirmed is None else sum(named.get(arn) != acl for acl, arns in listed.items() for arn in arns),
        "web_acl_listings_unread": sum(acl["ARN"] not in listed for acl in web_acls),
    }


# --- collection ---------------------------------------------------------------

def collect(run: aws.Run) -> None:
    answer = run.call("elbv2", "describe_load_balancers")
    if answer is None:
        return
    albs = [{
        "LoadBalancerArn": lb["LoadBalancerArn"],
        "Name": lb.get("LoadBalancerName"),
        "Scheme": lb.get("Scheme"),
        "State": (lb.get("State") or {}).get("Code"),
        "VpcId": lb.get("VpcId"),
        "DNSName": lb.get("DNSName"),
    } for lb in answer.get("LoadBalancers") or [] if lb.get("Type") == "application"]

    # ALB ARN -> its Web ACL, None when it has none. A failed read leaves the ARN out.
    attached: Dict[str, Optional[Record]] = {}
    for arn in [lb["LoadBalancerArn"] for lb in albs]:
        found = run.call("wafv2", "get_web_acl_for_resource", ResourceArn=arn,
                         label=f"aws wafv2 get-web-acl-for-resource ({arn}) failed")
        if found is not None:
            attached[arn] = found.get("WebACL")

    # Each Web ACL is read once, in ARN order; a failed read keeps it with null details.
    distinct = {acl["ARN"]: acl for acl in attached.values() if acl}
    web_acls: List[Record] = []
    for arn, acl in sorted(distinct.items()):
        detail = run.call("wafv2", "get_web_acl", Name=acl["Name"], Scope="REGIONAL", Id=acl["Id"],
                          label=f"aws wafv2 get-web-acl ({acl['Name']}) failed")
        web_acls.append({"Name": acl["Name"], "Id": acl["Id"], "ARN": arn, **dict.fromkeys(WEB_ACL_DETAILS)}
                        if detail is None else web_acl_record(detail["WebACL"]))

    # The other side: Web ACL ARN -> the ALB ARNs it lists. A failed read leaves the ARN out.
    listed: Dict[str, List[str]] = {}
    for arn, acl in sorted(distinct.items()):
        resources = run.call("wafv2", "list_resources_for_web_acl", WebACLArn=arn, ResourceType="APPLICATION_LOAD_BALANCER",
                             label=f"aws wafv2 list-resources-for-web-acl ({acl['Name']}) failed")
        if resources is not None:
            listed[arn] = resources.get("ResourceArns") or []

    by_arn = {lb["LoadBalancerArn"]: lb for lb in albs}
    for lb in albs:
        add_web_acl(lb, attached, listed)
    for web_acl in web_acls:
        arns = listed.get(web_acl["ARN"])
        # Name and Scheme are null for an ALB that the region's list does not have.
        web_acl["LoadBalancers"] = None if arns is None else [
            {"LoadBalancerArn": arn, "Name": by_arn.get(arn, {}).get("Name"), "Scheme": by_arn.get(arn, {}).get("Scheme")}
            for arn in arns]
    run.results = {"load_balancers": albs, "web_acls": web_acls, "summary": summarize(albs, web_acls, listed)}


if __name__ == "__main__":
    # null, which is not the empty list of a region with no ALBs, until the list is read.
    sys.exit(aws.run_fetcher("aws_alb_waf_coverage", collect, results={
        "load_balancers": None, "web_acls": None, "summary": dict.fromkeys(SUMMARY)}))
