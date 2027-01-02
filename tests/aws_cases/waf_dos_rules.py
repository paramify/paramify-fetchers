from tests.aws_cases.waf_all_rules import (
    ARN,
    BOTH,
    GET,
    LIST,
    MATCH,
    RATE,
    got,
    rule,
    summary,
)
from tests.aws_parity import case, on

SINCE_BASH = "every page of the list is read, not only the first; an empty answer is a failure; what was not read is null, not empty"


def managed(name: str) -> dict:
    return rule(name, {"ManagedRuleGroupStatement": {"VendorName": "AWS", "Name": name}}, OverrideAction={"None": {}})


# One of each: the kept rules, then those that only look like them.
KEPT = [rule("rate", RATE), rule("empty-rate", {"RateBasedStatement": {}}), managed("AWSManagedRulesAntiDDoSRuleSet"),
        managed("MyDoSGroup"), managed("xRateLimitx"), managed("AWSManagedRulesATPRuleSet"),
        managed("AWSManagedRulesBotControlRuleSet")]
DROPPED = [managed("AWSManagedRulesCommonRuleSet"), managed("ddos-ratelimit"), rule("DDoS", MATCH),
           rule("no-name", {"ManagedRuleGroupStatement": {"VendorName": "AWS"}}), {"Name": "no-statement"},
           rule("nested", {"NotStatement": {"Statement": RATE}}),
           rule("DoS", {"RuleGroupReferenceStatement": {"ARN": "arn:aws:wafv2:us-east-1:111122223333:regional/rulegroup/DDoS/1"}})]
CASES = {
    "empty": case(on(*LIST, {"WebACLs": []})),
    "no_list_in_answer": case(on(*LIST, {})),
    "populated": case(BOTH, got("web-b", "id-b", Rules=[DROPPED[0], *KEPT, *DROPPED[1:]], TokenDomains=["example.com"]),
                      got("web-a", "id-a", Rules=DROPPED)),
    # An ACL with no rules is stored whole: Rules stays absent, or stays [].
    "no_rules": case(BOTH, got("web-b", "id-b"), got("web-a", "id-a", Rules=[])),
    "several_pages": case(on(*LIST, {"WebACLs": [summary("web-a", "id-a")]}, {"WebACLs": [summary("web-b", "id-b")]}, {"WebACLs": []}),
                          got("web-a", "id-a", Rules=KEPT), got("web-b", "id-b", Rules=KEPT)),
    "second_page_fails": case(on(*LIST, {"WebACLs": [summary("web-a", "id-a")]}, error="ThrottlingException", on_page=1)),
    "id_is_an_arn": case(on(*LIST, {"WebACLs": [summary("web-a", f"{ARN}/web-a/id-a"), summary("web-x", f"{ARN}/web-x/")]}),
                         got("web-a", "id-a", Rules=KEPT)),
    "no_name_or_id": case(on(*LIST, {"WebACLs": [{"Name": "", "Id": "id-1"}, {"Name": "web-1", "Id": ""}, summary("web-a", "id-a")]}),
                          got("web-a", "id-a", Rules=KEPT)),
    "list_denied": case(on(*LIST, error="AccessDeniedException")),
    "one_acl_denied": case(BOTH, on(*GET, error="AccessDeniedException", when={"Name": "web-b"}), got("web-a", "id-a", Rules=KEPT)),
}
