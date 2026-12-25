from tests.aws_parity import case, on

LBS, FOR_ALB = ("elbv2", "describe_load_balancers"), ("wafv2", "get_web_acl_for_resource")
GET, LISTED = ("wafv2", "get_web_acl"), ("wafv2", "list_resources_for_web_acl")
PREFIX = "arn:aws-us-gov:{}:us-gov-west-1:111122223333:{}"
VISIBLE = {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": "m"}


def alb(name: str) -> str:
    return PREFIX.format("elasticloadbalancing", f"loadbalancer/app/{name}/1")


def acl_arn(name: str) -> str:
    return PREFIX.format("wafv2", f"regional/webacl/{name}/id-{name}")


def lb(name: str, scheme: str = "internet-facing", **extra) -> dict:
    return {"LoadBalancerArn": alb(name), "LoadBalancerName": name, "Scheme": scheme, "Type": "application",
            "State": {"Code": "active"}, "VpcId": "vpc-1", "DNSName": f"{name}.example.com", **extra}


def acl(name: str, **extra) -> dict:
    return {"Name": name, "Id": f"id-{name}", "ARN": acl_arn(name), "DefaultAction": {"Allow": {}}, "VisibilityConfig": VISIBLE, **extra}


def attached(name: str, web_acl: str = "") -> dict:
    return on(*FOR_ALB, {"WebACL": acl(web_acl)} if web_acl else {}, when={"ResourceArn": alb(name)})


def read(name: str, **extra) -> dict:
    return on(*GET, {"WebACL": acl(name, **extra), "LockToken": "t"}, when={"Name": name, "Scope": "REGIONAL", "Id": f"id-{name}"})


def lists(name: str, *albs: str) -> dict:
    return on(*LISTED, {"ResourceArns": [alb(a) for a in albs]},
              when={"WebACLArn": acl_arn(name), "ResourceType": "APPLICATION_LOAD_BALANCER"})


def rule(name: str, priority: int, statement: dict, **extra) -> dict:
    return {"Name": name, "Priority": priority, "Statement": statement, "VisibilityConfig": VISIBLE, **extra}


CHANGES = {"ExcludedRules": [{"Name": "SizeRestrictions_BODY"}, {"Name": "Other"}],
           "RuleActionOverrides": [{"Name": "XSS", "ActionToUse": {"Count": {}}}, {"Name": "Agent", "ActionToUse": {"Block": {}}}]}
MANAGED = {"VendorName": "AWS", "Name": "AWSManagedRulesCommonRuleSet"}
GROUP = {"ARN": PREFIX.format("wafv2", "regional/rulegroup/custom/1")}
RULES = [
    rule("managed", 0, {"ManagedRuleGroupStatement": MANAGED}, OverrideAction={"None": {}}),
    rule("managed-changed", 1, {"ManagedRuleGroupStatement": {**MANAGED, "Version": "Version_1.10", **CHANGES}}, OverrideAction={"Count": {}}),
    rule("group", 2, {"RuleGroupReferenceStatement": GROUP}, OverrideAction={"None": {}}),
    rule("group-changed", 3, {"RuleGroupReferenceStatement": {**GROUP, **CHANGES}}, OverrideAction={"None": {}}),
    rule("rate", 4, {"RateBasedStatement": {"Limit": 2000, "AggregateKeyType": "IP"}}, Action={"Block": {}}),
    rule("geo", 5, {"GeoMatchStatement": {"CountryCodes": ["US"]}}, Action={"Allow": {}}),
    rule("neither", 6, {"GeoMatchStatement": {"CountryCodes": ["US"]}})]
FMS = [{"Name": "fms-managed", "Priority": 0, "OverrideAction": {"None": {}}, "VisibilityConfig": VISIBLE,
        "FirewallManagerStatement": {"ManagedRuleGroupStatement": {**MANAGED, **CHANGES}}},
       {"Name": "fms-group", "Priority": 1, "OverrideAction": {"Count": {}}, "VisibilityConfig": VISIBLE,
        "FirewallManagerStatement": {"RuleGroupReferenceStatement": GROUP}}]
# `zeta` is met first, but the Web ACLs are in ARN order.
FLEET = on(*LBS, {"LoadBalancers": [lb("web"), lb("nlb", Type="network"), lb("api")]},
           {"LoadBalancers": [lb("inside", "internal"), lb("bare"), {"LoadBalancerArn": alb("minimal"), "Type": "application"}]})
SIDES = [attached("web", "zeta"), attached("api", "alpha"), attached("inside", "zeta"), attached("bare"), attached("minimal")]
FULL = read("zeta", Description="Edge", Capacity=750, ManagedByFirewallManager=True, DefaultAction={"Block": {}}, Rules=RULES,
            VisibilityConfig={**VISIBLE, "SampledRequestsEnabled": False},
            PreProcessFirewallManagerRuleGroups=FMS, PostProcessFirewallManagerRuleGroups=FMS[1:])
PLAIN = read("alpha", Description="", Capacity=0, ManagedByFirewallManager=False, Rules=[])
BOTH_LISTS = [lists("zeta", "web", "inside"), lists("alpha", "api")]
CASES = {
    "empty": case(on(*LBS, {"LoadBalancers": []})),
    "only_other_types": case(on(*LBS, {"LoadBalancers": [lb("nlb", Type="network"), lb("gw", Type="gateway")]})),
    "populated": case(FLEET, *SIDES, FULL, PLAIN, *BOTH_LISTS),
    "web_acl_without_optional_parts": case(on(*LBS, {"LoadBalancers": [lb("web")]}), attached("web", "alpha"), read("alpha"),
                                           on(*LISTED, {})),
    "every_public_alb_confirmed": case(on(*LBS, {"LoadBalancers": [lb("web"), lb("api"), lb("inside", "internal")]}),
                                       attached("web", "alpha"), attached("api", "alpha"), attached("inside"), PLAIN,
                                       lists("alpha", "api", "web")),
    "only_internal_albs": case(on(*LBS, {"LoadBalancers": [lb("inside", "internal")]}), attached("inside")),
    # zeta does not list `inside`, and lists `bare` (which has no Web ACL), `api`
    # (which names another) and one that is not in the region's list.
    "sides_disagree": case(FLEET, *SIDES, FULL, PLAIN, lists("zeta", "web", "bare", "api", "elsewhere"), lists("alpha", "api")),
    "load_balancers_denied": case(on(*LBS, error="AccessDenied")),
    "load_balancers_second_page_fails": case(on(*LBS, {"LoadBalancers": [lb("web")]}, error="Throttling", on_page=1)),
    "public_association_denied": case(FLEET, on(*FOR_ALB, when={"ResourceArn": alb("web")}, error="WAFInternalErrorException"),
                                      *SIDES[1:], FULL, PLAIN, *BOTH_LISTS),
    # The internet-facing counts do not cover it, so they are still known.
    "internal_association_denied": case(FLEET, on(*FOR_ALB, when={"ResourceArn": alb("inside")}, error="AccessDeniedException"),
                                        *SIDES, FULL, PLAIN, *BOTH_LISTS),
    "web_acl_denied": case(FLEET, *SIDES, on(*GET, when={"Name": "alpha"}, error="AccessDeniedException"), FULL, *BOTH_LISTS),
    "listing_denied": case(FLEET, *SIDES, FULL, PLAIN, on(*LISTED, when={"WebACLArn": acl_arn("alpha")}, error="AccessDeniedException"),
                           BOTH_LISTS[0]),
    "everything_after_the_list_denied": case(FLEET, on(*FOR_ALB, error="AccessDeniedException")),
    "no_identity": case(on("sts", "get_caller_identity", error="AccessDenied"), on(*LBS, {"LoadBalancers": []})),
}
