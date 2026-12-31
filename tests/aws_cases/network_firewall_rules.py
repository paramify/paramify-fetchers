from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty"

NAME = "network-firewall"
LIST, FIREWALL, POLICY, GROUP, METADATA = ((NAME, op) for op in (
    "list_firewalls", "describe_firewall", "describe_firewall_policy", "describe_rule_group",
    "describe_rule_group_metadata"))
ARN = "arn:aws-us-gov:network-firewall:us-gov-west-1"
CUSTOM_ACTIONS = [{"ActionName": "Count", "ActionDefinition": {"PublishMetricAction": {"Dimensions": [{"Value": "x"}]}}}]
VARIABLES = {"IPSets": {"HOME_NET": {"Definition": ["10.0.0.0/8"]}}}
SURICATA = "\n".join([
    "# Egress policy", "", 'drop tcp any any -> any 22 (msg:"é"; sid:1;)', "  pass tls any any -> any 443 (sid:2; \\  ",
    "    rev:1;)\r", "   # drop udp any any -> any 53 (sid:3;)", "reject\thttp any any -> any any (sid:4;)", "Alert ip any any",
    "rejectsrc ip any any", "\t"])


def group_arn(name: str, kind: str = "stateful", account: str = "111122223333") -> str:
    return f"{ARN}:{account}:{kind}-rulegroup/{name}"


MANAGED = group_arn("ThreatSignatures", account="aws-managed")


def firewalls(*names: str) -> dict:
    return {"Firewalls": [{"FirewallName": n, "FirewallArn": f"{ARN}:111122223333:firewall/{n}"} for n in names]}


def firewall(name: str, policy: str = "", status: dict | None = None, **extra) -> dict:
    arn = f"{ARN}:111122223333:firewall/{name}"
    answer = {"Firewall": {"FirewallArn": arn, "FirewallName": name, "FirewallId": "id", "SubnetMappings": [], "VpcId": "vpc-1",
                           "FirewallPolicyArn": policy} | extra}
    if status is not None:
        answer["FirewallStatus"] = {"Status": "READY", "ConfigurationSyncStateSummary": "IN_SYNC"} | status
    if not policy:
        del answer["Firewall"]["FirewallPolicyArn"]
    return on(*FIREWALL, answer, when={"FirewallArn": arn})


def policy(name: str, *, stateless: list | None = None, stateful: list | None = None, **extra) -> dict:
    body = {"StatelessDefaultActions": ["aws:forward_to_sfe"], "StatelessFragmentDefaultActions": ["aws:drop"], **extra}
    if stateless is not None:
        body["StatelessRuleGroupReferences"] = stateless
    if stateful is not None:
        body["StatefulRuleGroupReferences"] = stateful
    return on(*POLICY, {"UpdateToken": "t", "FirewallPolicy": body, "FirewallPolicyResponse": {
        "FirewallPolicyName": name, "FirewallPolicyArn": name, "FirewallPolicyId": "id"}}, when={"FirewallPolicyArn": name})


def group(arn: str, source: dict | None, response: dict | None = None, **extra) -> dict:
    answer = {"UpdateToken": "t", "RuleGroupResponse": {
        "RuleGroupArn": arn, "RuleGroupName": arn.rsplit("/", 1)[1], "RuleGroupId": "id",
        "Type": "STATELESS" if "stateless" in arn else "STATEFUL", "Capacity": 100, **(response or {})}}
    if source is not None:
        answer["RuleGroup"] = {"RulesSource": source, **extra}
    return on(*GROUP, answer, when={"RuleGroupArn": arn})


def refs(*arns: str) -> list[dict]:
    return [{"ResourceArn": arn} for arn in arns]


def one(*rules: dict, **references) -> dict:
    """One firewall whose policy has these rule groups."""
    return case(on(*LIST, firewalls("edge")), firewall("edge", "policy-edge", {}), policy("policy-edge", **references), *rules)


def rejected(arn: str) -> dict:
    return on(*GROUP, error="InvalidRequestException", message="AWS managed rule groups are not supported",
              when={"RuleGroupArn": arn})


HEADER = {"Protocol": "TCP", "Source": "ANY", "SourcePort": "ANY", "Direction": "FORWARD", "Destination": "10.0.1.0/24",
          "DestinationPort": "443"}
FIVE_TUPLE = [{"Action": a, "Header": HEADER, "RuleOptions": [{"Keyword": "sid", "Settings": ["1"]}]}
              for a in ("PASS", "DROP", "DROP", "ALERT", "REJECT", "unknown")] + [
                  {"Header": HEADER, "RuleOptions": []}]
STATELESS = {"StatelessRules": [{"Priority": n, "RuleDefinition": {
    "MatchAttributes": {"Protocols": [6]}, "Actions": ["aws:pass", "Count"]}} for n in (1, 2)], "CustomActions": CUSTOM_ACTIONS}
SOURCES = {
    group_arn("edge", "stateless"): {"StatelessRulesAndCustomActions": STATELESS},
    group_arn("bare", "stateless"): {"StatelessRulesAndCustomActions": {"StatelessRules": []}},
    group_arn("no-rules", "stateless"): {"StatelessRulesAndCustomActions": {}},
    group_arn("five-tuple"): {"StatefulRules": FIVE_TUPLE},
    group_arn("suricata"): {"RulesString": SURICATA},
    group_arn("only-comments"): {"RulesString": "# nothing"},
    group_arn("empty-text"): {"RulesString": ""},
    group_arn("no-stateful-rules"): {"StatefulRules": []},
    **{group_arn(kind): {"RulesSourceList": {"Targets": ["a.example", "b.example"], "TargetTypes": ["TLS_SNI"],
                                             "GeneratedRulesType": kind}}
       for kind in ("ALLOWLIST", "DENYLIST", "REJECTLIST", "ALERTLIST", "FUTURELIST")},
    group_arn("bare-list"): {"RulesSourceList": {}},
    group_arn("not-exposed"): {},
}
ALL_GROUPS = [group(arn, source) for arn, source in SOURCES.items()]
LONG = "alert ip any any " + "x" * 200_000
CASES = {
    "empty": case(on(*LIST, {"Firewalls": []})),
    "populated": case(
        on(*LIST, firewalls("one", "two"), firewalls(), firewalls("three", "one")),
        firewall("one", "policy-one", {"SyncStates": {
            "us-gov-west-1b": {"Attachment": {"SubnetId": "subnet-2", "EndpointId": "vpce-2", "Status": "READY"}, "Config": {}},
            "us-gov-west-1a": {"Attachment": {"SubnetId": "subnet-1", "Status": "CREATING"}},
            "us-gov-west-1c": {"Config": {}}}}, DeleteProtection=True,
                 SubnetMappings=[{"SubnetId": "subnet-1", "IPAddressType": "DUALSTACK"}, {"SubnetId": "subnet-2"}]),
        firewall("two", "policy-two", {}, DeleteProtection=False),
        firewall("three"),
        policy("policy-one", stateless=[{"ResourceArn": arn, "Priority": n} for n, arn in enumerate(SOURCES) if "stateless" in arn],
               stateful=[{"ResourceArn": arn, "Priority": n, "Override": {"Action": "DROP_TO_ALERT"}} if n % 2
                         else {"ResourceArn": arn} for n, arn in enumerate(SOURCES) if "stateless" not in arn],
               StatefulDefaultActions=["aws:drop_established"], StatelessCustomActions=CUSTOM_ACTIONS,
               StatefulEngineOptions={"RuleOrder": "STRICT_ORDER", "StreamExceptionPolicy": "DROP"},
               PolicyVariables={"RuleVariables": VARIABLES["IPSets"]}),
        policy("policy-two"), *ALL_GROUPS),
    "group_details": one(
        group(group_arn("a"), {"StatefulRules": FIVE_TUPLE[:1]}, {"SourceMetadata": {"SourceArn": MANAGED}},
              RuleVariables=VARIABLES, ReferenceSets={"IPSetReferences": {"P": {"ReferenceArn": "arn:pl"}}},
              StatefulRuleOptions={"RuleOrder": "DEFAULT_ACTION_ORDER"}),
        group(group_arn("no-rule-group"), None),
        stateful=[{"ResourceArn": group_arn("a"), "Override": {}}, {"ResourceArn": group_arn("no-rule-group")}]),
    # More rule text than the evidence keeps: pass rules first, the rest until the limit.
    "long_rules": one(group(group_arn("long"), {"RulesString": "\n".join(
        ["drop ip any any (sid:1;)", LONG, "reject ip any any", "other x", "pass ip any any (sid:2;)", "drop ip any any"])}),
        stateful=refs(group_arn("long"))),
    "transit_gateway": case(
        on(*LIST, firewalls("tgw", "tgw-synced")),
        firewall("tgw", status={"TransitGatewayAttachmentSyncState": {
            "AttachmentId": "tgw-attach-1", "TransitGatewayAttachmentStatus": "READY"}}, TransitGatewayId="tgw-1"),
        firewall("tgw-synced", status={"SyncStates": {}, "TransitGatewayAttachmentSyncState": {}}, TransitGatewayId="tgw-1")),
    "managed_groups": one(
        group(MANAGED, {"RulesString": SURICATA}), group(MANAGED + "Tuple", {"StatefulRules": FIVE_TUPLE}),
        group(MANAGED + "Domains", SOURCES[group_arn("DENYLIST")]), group(MANAGED + "Hidden", {}),
        rejected(MANAGED + "Rejected"),
        on(*METADATA, {"RuleGroupArn": MANAGED + "Rejected", "RuleGroupName": "Rejected", "Type": "STATEFUL", "Capacity": 0,
                       "StatefulRuleOptions": {"RuleOrder": "STRICT_ORDER"}}, when={"RuleGroupArn": MANAGED + "Rejected"}),
        rejected(MANAGED + "Bare"),
        on(*METADATA, {"RuleGroupArn": MANAGED + "Bare", "RuleGroupName": "Bare"}, when={"RuleGroupArn": MANAGED + "Bare"}),
        stateful=[{"ResourceArn": MANAGED + name, "Override": {"Action": "DROP_TO_ALERT"}}
                  for name in ("", "Tuple", "Domains", "Hidden", "Rejected")] + refs(MANAGED + "Bare")),
    # Only an AWS-managed group that AWS rejects is read from its metadata.
    "groups_fail": one(
        on(*GROUP, error="AccessDenied", when={"RuleGroupArn": MANAGED}), rejected(MANAGED + "Rejected"),
        on(*METADATA, error="ThrottlingException"), rejected(group_arn("own")), group(group_arn("ok"), {"StatefulRules": []}),
        on(*GROUP, error="AccessDenied", when={"RuleGroupArn": group_arn("denied", "stateless")}),
        stateless=[{"ResourceArn": group_arn("denied", "stateless"), "Priority": 1}],
        stateful=refs(MANAGED, MANAGED + "Rejected", group_arn("own"), group_arn("ok"))),
    "all_groups_fail": one(on(*GROUP, error="AccessDenied"), stateful=refs(group_arn("a"))),
    "one_firewall_and_one_policy_denied": case(
        on(*LIST, firewalls("denied", "no-policy", "good")),
        on(*FIREWALL, error="AccessDenied", when={"FirewallArn": f"{ARN}:111122223333:firewall/denied"}),
        firewall("no-policy", "policy-denied"), firewall("good", "policy-good"), policy("policy-good", stateful=[], stateless=[]),
        on(*POLICY, error="AccessDenied")),
    "list_denied": case(on(*LIST, error="AccessDenied")),
    "second_page_fails": case(on(*LIST, firewalls("edge"), error="ThrottlingException", on_page=1)),
    "not_subscribed": case(on(*LIST, error="SubscriptionRequiredException")),
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*LIST, error="ExpiredToken")),
    "no_region": case(region=""),
}
