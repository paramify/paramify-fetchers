#!/usr/bin/env python3
"""AWS Network Firewall rules.

Each firewall with its endpoints, its policy's default actions, the stateless and
stateful rule groups the policy uses (with any override), and each group's rules
with their actions. A firewall or a policy that could not be read is null. Maps to KSI-CNA-RNT.

Output: $EVIDENCE_DIR/aws_network_firewall_rules_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

# Most characters of Suricata rule text kept for one rule group (about 1,000
# rules). AWS allows 2,000,000, and the text repeats for every firewall that
# uses the group. The counts always cover every rule.
SURICATA_TEXT_LIMIT = 200000
ACTIONS = ("PASS", "DROP", "REJECT", "ALERT")
DOMAIN_LIST_ACTIONS = {"ALLOWLIST": "PASS", "DENYLIST": "DROP", "REJECTLIST": "REJECT", "ALERTLIST": "ALERT"}


def by_action(actions: List[str]) -> Dict[str, int]:
    counts = dict.fromkeys((*ACTIONS, "OTHER"), 0)
    for action in actions:
        counts[action if action in ACTIONS else "OTHER"] += 1
    return counts


def suricata_rules(text: str) -> List[str]:
    """One rule per line that is not blank or a # comment, after joining
    backslash-continued lines."""
    lines = (line.strip() for line in re.sub(r"\\[ \t]*\r?\n", " ", text).split("\n"))
    return [line for line in lines if line and not line.startswith("#")]


def suricata_action(rule: str) -> str:
    return re.split(r"[ \t]", rule, maxsplit=1)[0].upper()


def split_at_limit(rules: List[str]) -> Tuple[List[str], List[str]]:
    """The rules that fit in SURICATA_TEXT_LIMIT and those that do not, each in the
    group's order. Pass rules spend the limit first: they are the allowed paths."""
    kept = set()
    used = 0
    for index in sorted(range(len(rules)), key=lambda i: suricata_action(rules[i]) != "PASS"):
        used += len(rules[index])
        if used <= SURICATA_TEXT_LIMIT:
            kept.add(index)
    return ([rule for i, rule in enumerate(rules) if i in kept],
            [rule for i, rule in enumerate(rules) if i not in kept])


def override_action(policy: Dict[str, Any], arn: str) -> Optional[str]:
    return next(((ref.get("Override") or {}).get("Action") for ref in policy.get("StatefulRuleGroupReferences") or []
                 if ref["ResourceArn"] == arn), None)


def group_record(answer: Dict[str, Any], managed: bool, override: Optional[str]) -> Dict[str, Any]:
    """One rule group. A stateful group's rules come from exactly one of three
    sources, and StatefulRuleSource names which one (null for a stateless group or a
    group with no rules source):

      StatefulRules   -- one rule per entry;
      RulesString     -- Suricata text;
      RulesSourceList -- a domain allow/deny list: one per domain in Targets (AWS
                         expands each into a rule per TargetType; the count is of
                         domains, not of those).

    RulesCollected says how much of the rules this entry holds:

      all           -- every rule;
      truncated     -- Suricata text over SURICATA_TEXT_LIMIT;
      counts-only   -- an AWS-managed group that AWS answered. Its rules belong to
                       AWS, change without notice and can number thousands, so only
                       the count for each action is kept;
      metadata-only -- an AWS-managed group that AWS rejected, see `metadata_record`;
      not-exposed   -- AWS returned no rules source for the group, so both counts
                       are null (not known), not 0.
    """
    described, group = answer.get("RuleGroupResponse") or {}, answer.get("RuleGroup") or {}
    source = group.get("RulesSource") or {}
    kind = next((k for k in ("StatefulRules", "RulesString", "RulesSourceList") if source.get(k) is not None), None)
    stateless = source.get("StatelessRulesAndCustomActions")
    domains = source.get("RulesSourceList") or {}

    rules: List[str] = []
    actions: List[str] = []
    if kind == "StatefulRules":
        actions = [(rule.get("Action") or "").upper() for rule in source["StatefulRules"]]
    elif kind == "RulesString":
        rules = suricata_rules(source["RulesString"])
        actions = [suricata_action(rule) for rule in rules]
    elif kind == "RulesSourceList":
        action = DOMAIN_LIST_ACTIONS.get(domains.get("GeneratedRulesType") or "", "OTHER")
        actions = [action] * len(domains.get("Targets") or [])
    kept, omitted = split_at_limit(rules)

    if kind is None and stateless is None:
        collected = "not-exposed"
    elif managed:
        collected = "counts-only"
    else:
        collected = "truncated" if omitted else "all"
    known = collected != "not-exposed"
    with_rules = collected in ("all", "truncated")
    with_text = with_rules and kind == "RulesString"
    shown = source if with_rules else {}
    shown_stateless = shown.get("StatelessRulesAndCustomActions") or {}
    return {
        "RuleGroupArn": described.get("RuleGroupArn"),
        "RuleGroupName": described.get("RuleGroupName"),
        "Type": described.get("Type"),
        "Capacity": described.get("Capacity"),
        "StatefulRuleCount": len(actions) if known else None,
        "StatelessRuleCount": len((stateless or {}).get("StatelessRules") or []) if known else None,
        "StatefulRuleSource": kind,
        "Managed": managed,
        "SourceRuleGroupArn": (described.get("SourceMetadata") or {}).get("SourceArn"),
        "OverrideAction": override,
        "RuleOrder": (group.get("StatefulRuleOptions") or {}).get("RuleOrder"),
        "RulesCollected": collected,
        "StatefulRuleActionCounts": by_action(actions) if kind else None,
        "StatelessRules": shown_stateless.get("StatelessRules"),
        "StatelessCustomActions": shown_stateless.get("CustomActions"),
        "StatefulRules": shown.get("StatefulRules"),
        "DomainList": shown.get("RulesSourceList"),
        "SuricataRules": kept if with_text else None,
        "SuricataRulesOmitted": by_action([suricata_action(rule) for rule in omitted]) if with_text else None,
        "RuleVariables": group.get("RuleVariables"),
        "ReferenceSets": group.get("ReferenceSets"),
    }


def metadata_record(answer: Dict[str, Any], override: Optional[str]) -> Dict[str, Any]:
    """An AWS-managed group known by its metadata only: that has no rules, so the
    counts are not known."""
    return {
        "RuleGroupArn": answer.get("RuleGroupArn"),
        "RuleGroupName": answer.get("RuleGroupName"),
        "Type": answer.get("Type"),
        "Capacity": answer.get("Capacity"),
        "StatefulRuleCount": None,
        "StatelessRuleCount": None,
        "StatefulRuleSource": None,
        "Managed": True,
        "SourceRuleGroupArn": None,
        "OverrideAction": override,
        "RuleOrder": (answer.get("StatefulRuleOptions") or {}).get("RuleOrder"),
        "RulesCollected": "metadata-only",
        "StatefulRuleActionCounts": None,
        "StatelessRules": None,
        "StatelessCustomActions": None,
        "StatefulRules": None,
        "DomainList": None,
        "SuricataRules": None,
        "SuricataRulesOmitted": None,
        "RuleVariables": None,
        "ReferenceSets": None,
    }


def read_group(run: aws.Run, arn: str, override: Optional[str]) -> Optional[Dict[str, Any]]:
    # A group is AWS-managed when its ARN has "aws-managed" in place of an account
    # ID. AWS answers describe-rule-group for some of these groups and rejects it
    # for others with InvalidRequestException: their metadata is read instead.
    managed = ":aws-managed:" in arn
    answer = run.call("network-firewall", "describe_rule_group", RuleGroupArn=arn, label=False)
    if answer is not None:
        return group_record(answer, managed, override)
    if managed and "InvalidRequestException" in run.error:
        metadata = run.call("network-firewall", "describe_rule_group_metadata", RuleGroupArn=arn,
                            label=f"aws network-firewall describe-rule-group-metadata ({arn}) failed")
        return None if metadata is None else metadata_record(metadata, override)
    run.fail(f"aws network-firewall describe-rule-group ({arn}) failed")
    return None


def policy_record(run: aws.Run, policy: Dict[str, Any]) -> Dict[str, Any]:
    stateless = policy.get("StatelessRuleGroupReferences") or []
    stateful = policy.get("StatefulRuleGroupReferences") or []
    groups, read = [], set()
    for reference in stateless + stateful:
        arn = reference["ResourceArn"]
        group = read_group(run, arn, override_action(policy, arn))
        if group is not None:
            groups.append(group)
            read.add(arn)
    return {
        "StatelessDefaultActions": policy.get("StatelessDefaultActions") or [],
        "StatelessFragmentDefaultActions": policy.get("StatelessFragmentDefaultActions") or [],
        "StatefulDefaultActions": policy.get("StatefulDefaultActions") or [],
        "StatefulEngineOptions": policy.get("StatefulEngineOptions") or {},
        "StatelessRuleGroups": [ref["ResourceArn"] for ref in stateless],
        "StatefulRuleGroups": [ref["ResourceArn"] for ref in stateful],
        # RuleGroups holds only the groups that could be read, and is absent when
        # there are none. The two reference lists hold every group the policy uses,
        # so a group that failed is visible.
        **({"RuleGroups": groups} if groups else {}),
        "StatelessRuleGroupReferences": [
            {"ResourceArn": ref["ResourceArn"], "Priority": ref.get("Priority"),
             "RuleGroupRead": ref["ResourceArn"] in read} for ref in stateless],
        "StatefulRuleGroupReferences": [
            {"ResourceArn": ref["ResourceArn"], "Priority": ref.get("Priority"),
             "OverrideAction": (ref.get("Override") or {}).get("Action"),
             "RuleGroupRead": ref["ResourceArn"] in read} for ref in stateful],
        "StatelessCustomActions": policy.get("StatelessCustomActions"),
        "PolicyVariables": policy.get("PolicyVariables"),
    }


def firewall_record(answer: Dict[str, Any]) -> Dict[str, Any]:
    """One firewall, its policy not read yet. FirewallEndpoints ties a route to it: the
    route's target is one of these endpoint IDs. [] means no endpoints yet. null means
    the endpoints are not in the answer, and FirewallEndpointsReason says why:

      no-firewall-status         -- the answer had no FirewallStatus;
      transit-gateway-attachment -- the firewall is attached to a transit gateway, so
                                    it has no SyncStates. Its attachment is in
                                    TransitGatewayAttachment.
    """
    firewall, status = answer.get("Firewall") or {}, answer.get("FirewallStatus")
    zones = (status or {}).get("SyncStates")
    transit = (status or {}).get("TransitGatewayAttachmentSyncState")
    reason = None
    if status is None:
        reason = "no-firewall-status"
    elif zones is None and firewall.get("TransitGatewayId") is not None:
        reason = "transit-gateway-attachment"
    return {
        "FirewallArn": firewall.get("FirewallArn"),
        "FirewallName": firewall.get("FirewallName"),
        "VpcId": firewall.get("VpcId"),
        "FirewallPolicyArn": firewall.get("FirewallPolicyArn"),
        "DeleteProtection": firewall.get("DeleteProtection") or False,
        "SubnetMappings": [{"SubnetId": subnet.get("SubnetId"), "IPAddressType": subnet.get("IPAddressType") or "IPV4"}
                           for subnet in firewall.get("SubnetMappings") or []],
        "FirewallPolicy": {},
        "FirewallEndpoints": None if reason else [{
            "AvailabilityZone": zone,
            "EndpointId": state["Attachment"].get("EndpointId"),
            "SubnetId": state["Attachment"].get("SubnetId"),
            "Status": state["Attachment"].get("Status"),
        } for zone, state in (zones or {}).items() if state.get("Attachment") is not None],
        "FirewallEndpointsReason": reason,
        "TransitGatewayId": firewall.get("TransitGatewayId"),
        "TransitGatewayAttachment": None if transit is None else {
            "AttachmentId": transit.get("AttachmentId"),
            "Status": transit.get("TransitGatewayAttachmentStatus"),
        },
    }


def collect(run: aws.Run) -> None:
    listed = run.call("network-firewall", "list_firewalls", label=False)
    if listed is None:
        if run.service_unavailable:
            run.results.append({"Status": "not-enabled",
                                "Detail": "AWS Network Firewall is not subscribed/enabled for this account"})
        else:
            run.results = None
            run.fail("aws network-firewall list-firewalls (list) failed")
        return
    for listing in listed.get("Firewalls") or []:
        arn = listing["FirewallArn"]
        answer = run.call("network-firewall", "describe_firewall", FirewallArn=arn,
                          label=f"aws network-firewall describe-firewall ({arn}) failed")
        if answer is None:
            run.results.append({**dict.fromkeys(firewall_record({})), "FirewallArn": arn,
                                "FirewallName": listing.get("FirewallName")})
            continue
        record = firewall_record(answer)
        policy_arn = record["FirewallPolicyArn"]
        if policy_arn:
            policy = run.call("network-firewall", "describe_firewall_policy", FirewallPolicyArn=policy_arn,
                              label=f"aws network-firewall describe-firewall-policy ({policy_arn}) failed")
            record["FirewallPolicy"] = None if policy is None else policy_record(run, policy.get("FirewallPolicy") or {})
        run.results.append(record)


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_network_firewall_rules", collect, results=[]))
