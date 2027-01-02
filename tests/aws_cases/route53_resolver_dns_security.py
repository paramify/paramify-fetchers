from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty"

R = "route53resolver"
VPCS, DNSSEC = ("ec2", "describe_vpcs"), (R, "list_resolver_dnssec_configs")
GROUPS, RULES = (R, "list_firewall_rule_group_associations"), (R, "list_firewall_rules")
LISTS, LOGS = (R, "list_firewall_domain_lists"), (R, "list_resolver_query_log_config_associations")


def vpc(ident: str, *tags: tuple, default: bool = False) -> dict:
    return {"VpcId": ident, "IsDefault": default, "Tags": [{"Key": k, "Value": v} for k, v in tags]}


def config(ident: str, resource: str, status: str) -> dict:
    return {"Id": ident, "ResourceId": resource, "OwnerId": "111122223333", "ValidationStatus": status}


def association(vpc_id: str, group: str, status: str = "COMPLETE", **extra) -> dict:
    return {"Id": "a", "VpcId": vpc_id, "FirewallRuleGroupId": group, "Name": f"n-{group}", "Priority": 0, "Status": status,
            "MutationProtection": "DISABLED", "StatusMessage": "m", **extra}


def rule(name: str, **extra) -> dict:
    return {"Name": name, "FirewallRuleGroupId": "g", "Priority": 0, "Action": "BLOCK", "CreatorRequestId": "c", **extra}


def log(vpc_id: str, status: str, error: str = "NONE") -> dict:
    return {"Id": "q", "ResourceId": vpc_id, "ResolverQueryLogConfigId": f"rqlc-{status}", "Status": status, "Error": error}


FULL = {
    "vpcs": on(*VPCS, {"Vpcs": [vpc("vpc-b", ("Env", "x"), ("Name", "prod é")), vpc("vpc-a", default=True)]}, {"Vpcs": [vpc("vpc-c", ("Name", ""))]}),
    "dnssec": on(*DNSSEC, {"ResolverDnssecConfigs": [config("1", "vpc-b", "ENABLED"), config("2", "vpc-gone", "ENABLED"),
                                                     config("3", "vpc-b", "DISABLED")]},
                 {"ResolverDnssecConfigs": [config("4", "vpc-c", "USE_LOCAL_RESOURCE_SETTING"), {"Id": "5"}]}),
    "groups": on(*GROUPS, {"FirewallRuleGroupAssociations": [association("vpc-b", "g-2", "UPDATING"), association("vpc-b", "g-1")]},
                 {"FirewallRuleGroupAssociations": [association("vpc-a", "g-2", "DELETING"), association("vpc-gone", "g-3")]}),
    "rules": on(*RULES, {"FirewallRules": [rule("list", FirewallDomainListId="l-1", BlockResponse="NODATA"),
                                           rule("unknown", Action="ALERT", FirewallDomainListId="l-9")]},
                {"FirewallRules": [rule("no-name", FirewallDomainListId="l-2")]}, when={"FirewallRuleGroupId": "g-1"}),
    "rules2": on(*RULES, {"FirewallRules": [rule("advanced", FirewallThreatProtectionId="t-1", DnsThreatProtection="DGA",
                                                 ConfidenceThreshold="HIGH")]}, when={"FirewallRuleGroupId": "g-2"}),
    "rules3": on(*RULES, {"FirewallRules": []}, when={"FirewallRuleGroupId": "g-3"}),
    "lists": on(*LISTS, {"FirewallDomainLists": [{"Id": "l-1", "Name": "threats", "ManagedOwnerName": "AWS"}]}, {"FirewallDomainLists": [{"Id": "l-2"}]}),
    "logs": on(*LOGS, {"ResolverQueryLogConfigAssociations": [log("vpc-b", "FAILED", "ACCESS_DENIED"), log("vpc-b", "ACTIVE")]},
               {"ResolverQueryLogConfigAssociations": [log("vpc-a", "ACTION_NEEDED"), log("vpc-gone", "ACTIVE")]}),
}
NONE = [on(*DNSSEC, {"ResolverDnssecConfigs": []}), on(*GROUPS, {"FirewallRuleGroupAssociations": []}),
        on(*LISTS, {"FirewallDomainLists": []}), on(*LOGS, {"ResolverQueryLogConfigAssociations": []})]


def full(**changed: dict) -> dict:
    """The populated account, with some of its answers changed."""
    return case(*(FULL | changed).values())


DENIED = {"error": "AccessDeniedException"}
CASES = {
    "empty": case(on(*VPCS, {"Vpcs": []}), *NONE),
    "populated": full(),
    "vpcs_with_nothing": case(FULL["vpcs"], *NONE),
    "missing_fields": case(on(*VPCS, {"Vpcs": [{"VpcId": "vpc-1", "Tags": [{"Key": "Name"}]}]}),
                           on(*DNSSEC, {"ResolverDnssecConfigs": [{"ResourceId": "vpc-1"}]}),
                           on(*GROUPS, {"FirewallRuleGroupAssociations": [{"VpcId": "vpc-1", "FirewallRuleGroupId": "g"}]}),
                           on(*RULES, {"FirewallRules": [{}]}), on(*LISTS, {}),
                           on(*LOGS, {"ResolverQueryLogConfigAssociations": [{"ResourceId": "vpc-1"}]})),
    "vpcs_denied": full(vpcs=on(*VPCS, error="UnauthorizedOperation")),
    "dnssec_denied": full(dnssec=on(*DNSSEC, **DENIED)),
    # Without the associations, no rule group is known, so no rules are read.
    "groups_denied": full(groups=on(*GROUPS, **DENIED)),
    "rules_denied": full(rules=on(*RULES, when={"FirewallRuleGroupId": "g-1"}, **DENIED)),
    "lists_denied": full(lists=on(*LISTS, **DENIED)),
    "logs_denied": full(logs=on(*LOGS, **DENIED)),
    "second_page_fails": full(dnssec=on(*DNSSEC, {"ResolverDnssecConfigs": [config("1", "vpc-b", "ENABLED")]}, error="ThrottlingException", on_page=1)),
    "all_denied": case(on(*VPCS, error="UnauthorizedOperation"), *(on(*op, **DENIED) for op in (DNSSEC, GROUPS, LISTS, LOGS))),
}
