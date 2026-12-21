"""aws_network_firewall_rules counts the rules in every kind of stateful rule group.

A stateful rule group's rules come from one of three sources: a list of
StatefulRules, a Suricata RulesString, or a domain list (RulesSourceList).
Before 0.2.0 only the first was read, so a group written in Suricata or as a
domain list reported StatefulRuleCount 0, which reads as a group that does
nothing. Since 0.3.0 the evidence also holds the rules, their actions and the
policy's overrides. The tests run the real fetcher against a fake `aws` on PATH.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.aws_cli_fake import IDENTITY_RULE, run_fetcher

REPO_ROOT = Path(__file__).resolve().parent.parent
FETCHER = REPO_ROOT / "fetchers" / "aws" / "network_firewall_rules" / "fetcher.sh"

pytestmark = [pytest.mark.shell_only, pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("jq")), reason="requires bash and jq"
)]

# Keyed on "service operation", plus the ARN for the describe calls that take
# one. A string response is printed as-is (the fetcher asks for --output text).
FAKE_AWS = r"""#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
key = " ".join(args[:2])
for flag in ("--firewall-arn", "--firewall-policy-arn", "--rule-group-arn"):
    if flag in args:
        key += " " + args[args.index(flag) + 1]
responses = json.load(open(os.environ["FAKE_AWS_RESPONSES"]))
if key not in responses:
    sys.stderr.write("fake aws: no response for " + key + "\n")
    sys.exit(254)
r = responses[key]
print(r if isinstance(r, str) else json.dumps(r))
"""

FW = "arn:aws:network-firewall:us-east-1:111122223333:firewall/edge"
POLICY = "arn:aws:network-firewall:us-east-1:111122223333:firewall-policy/edge"


def _rg(name: str) -> str:
    return f"arn:aws:network-firewall:us-east-1:111122223333:stateful-rulegroup/{name}"


STATELESS = "arn:aws:network-firewall:us-east-1:111122223333:stateless-rulegroup/drop-frags"

SURICATA = "\n".join([
    "# Egress policy",
    "",
    'pass tls $HOME_NET any -> $EXTERNAL_NET 443 (tls.sni; content:"example.com"; \\',
    "    sid:1; rev:1;)",
    "  drop tcp $HOME_NET any -> $EXTERNAL_NET 22 (sid:2; rev:1;)",
    "   # drop udp any any -> any 53 (sid:3;)",
    'alert http any any -> any any (msg:"x"; sid:4; rev:1;)',
    "",
])


def _group(arn: str, kind: str, rules_source: dict) -> dict:
    return {
        "RuleGroupResponse": {"RuleGroupArn": arn, "RuleGroupName": arn.rsplit("/", 1)[1],
                              "Type": kind, "Capacity": 100},
        "RuleGroup": {"RulesSource": rules_source},
    }


def test_stateful_rule_count_reads_every_rules_source(tmp_path):
    groups = {
        _rg("five-tuple"): {"StatefulRules": [{"Action": "PASS"}, {"Action": "DROP"}]},
        _rg("suricata"): {"RulesString": SURICATA},
        _rg("domains"): {"RulesSourceList": {
            "Targets": [".example.com", "updates.example.org", "api.example.net"],
            "TargetTypes": ["TLS_SNI", "HTTP_HOST"], "GeneratedRulesType": "ALLOWLIST",
        }},
    }
    responses = {
        "sts get-caller-identity": {"Account": "111122223333", "Arn": "arn:aws:iam::111122223333:role/test"},
        "network-firewall list-firewalls": FW,
        f"network-firewall describe-firewall {FW}": {"Firewall": {
            "FirewallArn": FW, "FirewallName": "edge", "VpcId": "vpc-1",
            "FirewallPolicyArn": POLICY, "SubnetMappings": [{"SubnetId": "subnet-1"}],
        }},
        f"network-firewall describe-firewall-policy {POLICY}": {"FirewallPolicy": {
            "StatelessDefaultActions": ["aws:forward_to_sfe"],
            "StatelessFragmentDefaultActions": ["aws:drop"],
            "StatelessRuleGroupReferences": [{"ResourceArn": STATELESS, "Priority": 1}],
            "StatefulRuleGroupReferences": [{"ResourceArn": arn} for arn in groups],
        }},
        f"network-firewall describe-rule-group {STATELESS}": _group(STATELESS, "STATELESS", {
            "StatelessRulesAndCustomActions": {"StatelessRules": [{"Priority": 1}, {"Priority": 2}, {"Priority": 3}]},
        }),
        **{f"network-firewall describe-rule-group {arn}": _group(arn, "STATEFUL", src) for arn, src in groups.items()},
    }

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    exe = bin_dir / "aws"
    exe.write_text(FAKE_AWS)
    exe.chmod(0o755)
    resp_file = tmp_path / "responses.json"
    resp_file.write_text(json.dumps(responses))
    evidence = tmp_path / "evidence"
    env = {k: v for k, v in os.environ.items() if not k.startswith("AWS_")} | {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "FAKE_AWS_RESPONSES": str(resp_file),
        "EVIDENCE_DIR": str(evidence),
        "AWS_DEFAULT_REGION": "us-east-1",
    }
    # cwd is tmp_path so the fetcher's `[ -f .env ]` never sources the repo's.
    r = subprocess.run(["bash", str(FETCHER)], cwd=tmp_path, env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    (out,) = evidence.glob("*.json")
    (firewall,) = json.loads(out.read_text())["results"]

    counted = {
        g["RuleGroupName"]: (g["Type"], g["StatefulRuleCount"], g["StatelessRuleCount"], g["StatefulRuleSource"])
        for g in firewall["FirewallPolicy"]["RuleGroups"]
    }
    assert counted == {
        "drop-frags": ("STATELESS", 0, 3, None),
        "five-tuple": ("STATEFUL", 2, 0, "StatefulRules"),
        # Blank lines and comments (indented or not) are not rules; a rule
        # continued onto a second line with a backslash is one rule.
        "suricata": ("STATEFUL", 3, 0, "RulesString"),
        # One per domain, not one per domain per target type.
        "domains": ("STATEFUL", 3, 0, "RulesSourceList"),
    }
    # New keys are appended; the existing ones keep their order.
    assert list(firewall["FirewallPolicy"]["RuleGroups"][0])[:7] == [
        "RuleGroupArn", "RuleGroupName", "Type", "Capacity",
        "StatefulRuleCount", "StatelessRuleCount", "StatefulRuleSource",
    ]


# --- the rules, their actions and the overrides (0.3.0) ------------------------------

GOV = "arn:aws-us-gov:network-firewall:us-gov-west-1"
FW2, POLICY2 = f"{GOV}:111111111111:firewall/example", f"{GOV}:111111111111:firewall-policy/example"
MANAGED = f"{GOV}:aws-managed:stateful-rulegroup/ThreatSignaturesExampleStrictOrder"
DENIED = "An error occurred (AccessDeniedException) when calling the DescribeRuleGroup operation: not authorized"
INVALID = ("An error occurred (InvalidRequestException) when calling the DescribeRuleGroup operation: "
           "AWS managed rule groups are not supported")


def _own(name: str, kind: str = "stateful") -> str:
    return f"{GOV}:111111111111:{kind}-rulegroup/{name}"


def _rules(groups: dict[str, dict], policy: dict | None = None, override: dict[str, dict] | None = None) -> list[dict]:
    """Fake CLI answers for one firewall whose policy uses these groups. A group is
    {"source": RulesSource, ...RuleGroup keys} or {"error": stderr}."""
    refs: dict[str, list] = {"Stateless": [], "Stateful": []}
    rules = [
        IDENTITY_RULE,
        {"match": ["list-firewalls"], "body": FW2},
        {"match": ["describe-firewall ", FW2], "body": {"Firewall": {
            "FirewallArn": FW2, "FirewallName": "example", "VpcId": "vpc-1",
            "FirewallPolicyArn": POLICY2, "SubnetMappings": [{"SubnetId": "subnet-1"}]}}},
    ]
    for n, (arn, group) in enumerate(groups.items(), 1):
        kind = "Stateless" if ":stateless-rulegroup/" in arn else "Stateful"
        refs[kind].append({"ResourceArn": arn, "Priority": n, **(override or {}).get(arn, {})})
        if "metadata" in group:
            # AWS rejects describe-rule-group for an AWS-managed group.
            rules.append({"match": ["describe-rule-group-metadata", arn], **group["metadata"]})
            rules.append({"match": ["describe-rule-group ", arn], "error": INVALID})
            continue
        if "error" in group:
            rules.append({"match": ["describe-rule-group ", arn], "error": group["error"]})
            continue
        extra = {k: v for k, v in group.items() if k not in ("source", "response")}
        rules.append({"match": ["describe-rule-group ", arn], "body": {
            "RuleGroupResponse": {"RuleGroupArn": arn, "RuleGroupName": arn.rsplit("/", 1)[1],
                                  "Type": kind.upper(), "Capacity": 100, **group.get("response", {})},
            "RuleGroup": {"RulesSource": group["source"], **extra}}})
    rules.append({"match": ["describe-firewall-policy", POLICY2], "body": {"FirewallPolicy": {
        "StatelessDefaultActions": ["aws:forward_to_sfe"],
        "StatelessFragmentDefaultActions": ["aws:forward_to_sfe"],
        "StatelessRuleGroupReferences": refs["Stateless"],
        "StatefulRuleGroupReferences": refs["Stateful"],
        **(policy or {})}}})
    return rules


def _policy(run) -> dict:
    (firewall,) = run.evidence["results"]
    return firewall["FirewallPolicy"]


def _counts(**n: int) -> dict[str, int]:
    return {"PASS": 0, "DROP": 0, "REJECT": 0, "ALERT": 0, "OTHER": 0} | n


def test_customer_rules_are_kept_with_their_actions(tmp_path):
    stateless = [{"Priority": 10, "RuleDefinition": {
        "MatchAttributes": {"Sources": [{"AddressDefinition": "0.0.0.0/0"}],
                            "DestinationPorts": [{"FromPort": 443, "ToPort": 443}], "Protocols": [6]},
        "Actions": ["aws:forward_to_sfe", "CountIt"]}}]
    custom = [{"ActionName": "CountIt", "ActionDefinition": {"PublishMetricAction": {"Dimensions": [{"Value": "x"}]}}}]
    five_tuple = [{"Action": "PASS", "Header": {
        "Protocol": "TCP", "Source": "ANY", "SourcePort": "ANY", "Direction": "FORWARD",
        "Destination": "10.0.1.0/24", "DestinationPort": "443"},
        "RuleOptions": [{"Keyword": "sid", "Settings": ["1"]}]}]
    domains = {"Targets": [".example.com", "example.org"], "TargetTypes": ["TLS_SNI"], "GeneratedRulesType": "ALLOWLIST"}
    variables = {"IPSets": {"HOME_NET": {"Definition": ["10.0.0.0/16"]}}}
    references = {"IPSetReferences": {"PARTNERS": {"ReferenceArn": "arn:aws-us-gov:ec2:us-gov-west-1:111111111111:prefix-list/pl-1"}}}
    policy_variables = {"RuleVariables": {"HOME_NET": {"Definition": ["10.0.0.0/8"]}}}

    run = run_fetcher("network_firewall_rules", tmp_path, _rules({
        _own("edge", "stateless"): {"source": {"StatelessRulesAndCustomActions": {
            "StatelessRules": stateless, "CustomActions": custom}}},
        _own("inbound"): {"source": {"StatefulRules": five_tuple}, "StatefulRuleOptions": {"RuleOrder": "STRICT_ORDER"}},
        _own("egress"): {"source": {"RulesSourceList": domains}, "RuleVariables": variables},
        _own("suricata"): {"source": {"RulesString": SURICATA}, "ReferenceSets": references,
                           "response": {"SourceMetadata": {"SourceArn": MANAGED}}},
    }, policy={"StatefulDefaultActions": ["aws:drop_established"],
               "StatefulEngineOptions": {"RuleOrder": "STRICT_ORDER", "StreamExceptionPolicy": "DROP"},
               "StatelessCustomActions": custom, "PolicyVariables": policy_variables}))
    assert run.proc.returncode == 0, run.proc.stderr

    policy = _policy(run)
    assert policy["StatefulDefaultActions"] == ["aws:drop_established"]
    assert policy["StatelessCustomActions"] == custom
    assert policy["PolicyVariables"] == policy_variables
    edge, inbound, egress, suricata = policy["RuleGroups"]
    assert {g["RulesCollected"] for g in policy["RuleGroups"]} == {"all"}
    assert [g["Managed"] for g in policy["RuleGroups"]] == [False] * 4

    assert (edge["StatelessRules"], edge["StatelessCustomActions"]) == (stateless, custom)
    assert edge["StatefulRuleActionCounts"] is None
    assert inbound["StatefulRules"] == five_tuple
    assert inbound["RuleOrder"] == "STRICT_ORDER"
    assert inbound["StatefulRuleActionCounts"] == _counts(PASS=1)
    assert egress["DomainList"] == domains
    assert egress["RuleVariables"] == variables
    assert egress["RuleOrder"] is None
    assert egress["StatefulRuleActionCounts"] == _counts(PASS=2)
    # Comments go, and a continued rule is one entry.
    assert [r.split()[0] for r in suricata["SuricataRules"]] == ["pass", "drop", "alert"]
    assert 'content:"example.com"' in suricata["SuricataRules"][0] and "sid:1;" in suricata["SuricataRules"][0]
    assert suricata["StatefulRuleActionCounts"] == _counts(PASS=1, DROP=1, ALERT=1)
    assert suricata["SuricataRulesOmitted"] == _counts()
    assert suricata["ReferenceSets"] == references
    assert suricata["SourceRuleGroupArn"] == MANAGED


def _metadata(arn: str) -> dict:
    return {"body": {"RuleGroupArn": arn, "RuleGroupName": arn.rsplit("/", 1)[1], "Type": "STATEFUL",
                     "Capacity": 15000, "StatefulRuleOptions": {"RuleOrder": "STRICT_ORDER"},
                     "VendorName": "AWS"}}


def test_aws_managed_group_is_read_from_its_metadata(tmp_path):
    hidden = _own("hidden")
    domain = f"{GOV}:111111111111:stateful-domain-rulegroup/example"
    run = run_fetcher("network_firewall_rules", tmp_path, _rules(
        {MANAGED: {"metadata": _metadata(MANAGED)}, hidden: {"source": {}},
         domain: {"source": {"RulesSourceList": {"Targets": ["a.example"], "TargetTypes": ["TLS_SNI"],
                                                 "GeneratedRulesType": "DENYLIST"}}}},
        override={MANAGED: {"Override": {"Action": "DROP_TO_ALERT"}}}))
    assert run.proc.returncode == 0, run.proc.stderr

    policy = _policy(run)
    threat, not_exposed, domains = policy["RuleGroups"]
    assert [g["Managed"] for g in policy["RuleGroups"]] == [True, False, False]
    # The metadata has no rules, so the counts are not known.
    assert threat["RulesCollected"] == "metadata-only"
    assert (threat["StatefulRuleCount"], threat["StatelessRuleCount"], threat["StatefulRuleActionCounts"]) == (None, None, None)
    assert threat["SuricataRules"] is None and threat["Capacity"] == 15000 and threat["RuleOrder"] == "STRICT_ORDER"
    # The override sits beside the group it changes, and on the policy's reference.
    assert threat["OverrideAction"] == "DROP_TO_ALERT"
    assert [r["OverrideAction"] for r in policy["StatefulRuleGroupReferences"]] == ["DROP_TO_ALERT", None, None]
    assert all(r["RuleGroupRead"] for r in policy["StatefulRuleGroupReferences"])
    # No rules source in the answer is not a group with no rules.
    assert not_exposed["RulesCollected"] == "not-exposed"
    assert (not_exposed["StatefulRuleCount"], not_exposed["StatelessRuleCount"]) == (None, None)
    assert not_exposed["StatefulRuleActionCounts"] is None
    # A domain-list group in a customer account is a customer group: its rules are kept.
    assert domains["RulesCollected"] == "all"
    assert domains["StatefulRuleActionCounts"] == _counts(DROP=1) and domains["DomainList"]["Targets"] == ["a.example"]


def test_an_aws_managed_group_that_aws_answers_keeps_its_counts(tmp_path):
    text = "\n".join(f'{a} tcp any any -> any any (msg:"example"; sid:{i};)'
                     for i, a in enumerate(["drop"] * 3 + ["alert", "reject"], 1))
    run = run_fetcher("network_firewall_rules", tmp_path, _rules({MANAGED: {"source": {"RulesString": text}}}))
    assert run.proc.returncode == 0, run.proc.stderr
    assert not run.called("describe-rule-group-metadata")
    (threat,) = _policy(run)["RuleGroups"]
    assert threat["Managed"] is True and threat["RulesCollected"] == "counts-only"
    assert threat["StatefulRuleCount"] == 5 and threat["SuricataRules"] is None
    assert threat["StatefulRuleActionCounts"] == _counts(DROP=3, ALERT=1, REJECT=1)


def test_a_denied_aws_managed_group_is_not_read_from_its_metadata(tmp_path):
    run = run_fetcher("network_firewall_rules", tmp_path, _rules({MANAGED: {"error": DENIED}}))
    assert run.proc.returncode == 1
    assert not run.called("describe-rule-group-metadata")
    assert [r["RuleGroupRead"] for r in _policy(run)["StatefulRuleGroupReferences"]] == [False]


def test_a_stateless_group_has_no_stateful_rules(tmp_path):
    run = run_fetcher("network_firewall_rules", tmp_path, _rules({
        _own("edge", "stateless"): {"source": {"StatelessRulesAndCustomActions": {"StatelessRules": []}}}}))
    assert run.proc.returncode == 0, run.proc.stderr
    (group,) = _policy(run)["RuleGroups"]
    assert (group["StatefulRuleCount"], group["StatelessRuleCount"], group["RulesCollected"]) == (0, 0, "all")


def test_an_unread_managed_group_is_named_and_fails_the_run(tmp_path):
    run = run_fetcher("network_firewall_rules", tmp_path, _rules(
        {MANAGED: {"metadata": {"error": DENIED.replace("DescribeRuleGroup", "DescribeRuleGroupMetadata")}},
         _own("ok"): {"source": {"StatefulRules": []}}}))
    assert run.proc.returncode == 1
    assert "describe-rule-group-metadata" in run.status["error"]
    policy = _policy(run)
    assert [r["RuleGroupRead"] for r in policy["StatefulRuleGroupReferences"]] == [False, True]
    assert [g["RuleGroupName"] for g in policy["RuleGroups"]] == ["ok"]


def test_a_large_rule_group_is_cut_and_says_so(tmp_path):
    """Past the limit the drop rules go first: the pass rules are the allowed paths.
    The text is also larger than one argument may be, so it must not go through argv."""
    filler = "x" * 100
    lines = [f'drop tcp any any -> any any (msg:"{filler}"; sid:{i};)' for i in range(1, 12001)]
    lines.append("pass tcp any any -> 10.0.1.0/24 443 (sid:20000;)")
    run = run_fetcher("network_firewall_rules", tmp_path, _rules(
        {_own("big"): {"source": {"RulesString": "\n".join(lines)}}}))
    assert run.proc.returncode == 0, run.proc.stderr

    (group,) = _policy(run)["RuleGroups"]
    assert group["StatefulRuleCount"] == 12001
    assert group["StatefulRuleActionCounts"] == _counts(PASS=1, DROP=12000)
    assert group["RulesCollected"] == "truncated"
    kept = group["SuricataRules"]
    assert kept[-1] == lines[-1]
    assert kept[:-1] == lines[:len(kept) - 1]
    assert sum(map(len, kept)) <= 200_000
    assert group["SuricataRulesOmitted"] == _counts(DROP=12001 - len(kept))


def test_structured_rules_larger_than_argv_are_kept(tmp_path):
    targets = [f"host-{i}.{'x' * 60}.example.com" for i in range(15000)]
    run = run_fetcher("network_firewall_rules", tmp_path, _rules({_own("domains"): {"source": {"RulesSourceList": {
        "Targets": targets, "TargetTypes": ["TLS_SNI"], "GeneratedRulesType": "ALLOWLIST"}}}}))
    assert run.proc.returncode == 0, run.proc.stderr
    (group,) = _policy(run)["RuleGroups"]
    assert group["DomainList"]["Targets"] == targets


def test_a_denied_rule_group_is_named_and_fails_the_run(tmp_path):
    run = run_fetcher("network_firewall_rules", tmp_path, _rules({
        _own("readable"): {"source": {"RulesString": SURICATA}},
        _own("denied"): {"error": DENIED},
    }))
    assert run.proc.returncode == 1
    assert run.status["code"] == "not_authorized"
    policy = _policy(run)
    assert [g["RuleGroupName"] for g in policy["RuleGroups"]] == ["readable"]
    assert [(r["ResourceArn"], r["Priority"], r["RuleGroupRead"]) for r in policy["StatefulRuleGroupReferences"]] == [
        (_own("readable"), 1, True), (_own("denied"), 2, False)]
    assert policy["StatelessRuleGroupReferences"] == []


def test_a_policy_with_no_rule_groups_is_not_a_failure(tmp_path):
    run = run_fetcher("network_firewall_rules", tmp_path, _rules({}))
    assert run.proc.returncode == 0, run.proc.stderr
    policy = _policy(run)
    assert "RuleGroups" not in policy
    assert policy["StatefulRuleGroupReferences"] == []
    assert policy["PolicyVariables"] is None


def test_every_page_of_firewalls_is_read(tmp_path):
    """With --output text the CLI prints each page on its own line."""
    second = FW2.replace("/example", "/second")
    rules = _rules({_own("a"): {"source": {"RulesString": SURICATA}}})
    rules[1]["body"] = f"{FW2}\n{second}"
    rules.insert(2, {"match": ["describe-firewall ", second], "body": {"Firewall": {
        "FirewallArn": second, "FirewallName": "second", "VpcId": "vpc-2", "FirewallPolicyArn": POLICY2}}})
    run = run_fetcher("network_firewall_rules", tmp_path, rules)
    assert run.proc.returncode == 0, run.proc.stderr
    assert [f["FirewallName"] for f in run.evidence["results"]] == ["example", "second"]
    # The second firewall gets its own rule groups, not the first one's as well.
    assert [len(f["FirewallPolicy"]["RuleGroups"]) for f in run.evidence["results"]] == [1, 1]


@pytest.mark.parametrize("answer, expected", [
    ({"FirewallStatus": {"Status": "READY", "SyncStates": {
        "us-gov-west-1a": {"Attachment": {"SubnetId": "subnet-1", "EndpointId": "vpce-1", "Status": "READY"}, "Config": {}},
        "us-gov-west-1b": {"Attachment": {"SubnetId": "subnet-2", "Status": "CREATING"}}}}},
     [{"AvailabilityZone": "us-gov-west-1a", "EndpointId": "vpce-1", "SubnetId": "subnet-1", "Status": "READY"},
      {"AvailabilityZone": "us-gov-west-1b", "EndpointId": None, "SubnetId": "subnet-2", "Status": "CREATING"}]),
    ({"FirewallStatus": {"Status": "PROVISIONING"}}, []),
    ({"FirewallStatus": {"Status": "PROVISIONING", "SyncStates": {"us-gov-west-1a": {"Config": {}}}}}, []),
    ({}, None),
], ids=["endpoints", "no-sync-states", "no-attachment", "no-status"])
def test_firewall_endpoints_tie_a_route_to_the_firewall(tmp_path, answer, expected):
    rules = _rules({})
    rules[2]["body"] |= answer
    run = run_fetcher("network_firewall_rules", tmp_path, rules)
    assert run.proc.returncode == 0, run.proc.stderr
    (firewall,) = run.evidence["results"]
    assert firewall["FirewallEndpoints"] == expected
    assert firewall["FirewallEndpointsReason"] == (None if expected is not None else "no-firewall-status")
    assert (firewall["TransitGatewayId"], firewall["TransitGatewayAttachment"]) == (None, None)
    assert firewall["VpcId"] == "vpc-1"


def test_a_transit_gateway_firewall_records_its_attachment(tmp_path):
    rules = _rules({})
    rules[2]["body"]["Firewall"] |= {"TransitGatewayId": "tgw-0example", "VpcId": None, "SubnetMappings": []}
    rules[2]["body"]["FirewallStatus"] = {"Status": "READY", "TransitGatewayAttachmentSyncState": {
        "AttachmentId": "tgw-attach-0example", "TransitGatewayAttachmentStatus": "READY", "StatusMessage": ""}}
    run = run_fetcher("network_firewall_rules", tmp_path, rules)
    assert run.proc.returncode == 0, run.proc.stderr
    (firewall,) = run.evidence["results"]
    # No SyncStates is not "no endpoints yet": the traffic goes through the attachment.
    assert firewall["FirewallEndpoints"] is None
    assert firewall["FirewallEndpointsReason"] == "transit-gateway-attachment"
    assert firewall["TransitGatewayId"] == "tgw-0example"
    assert firewall["TransitGatewayAttachment"] == {"AttachmentId": "tgw-attach-0example", "Status": "READY"}


def test_an_unread_firewall_fails_the_run_and_keeps_the_others(tmp_path):
    second = FW2.replace("/example", "/denied")
    rules = _rules({})
    rules[1]["body"] = f"{FW2}\n{second}"
    run = run_fetcher("network_firewall_rules", tmp_path, rules)
    assert run.proc.returncode == 1
    assert run.status["code"] == "not_authorized" and second in run.status["error"]
    assert [f["FirewallName"] for f in run.evidence["results"]] == ["example"]
