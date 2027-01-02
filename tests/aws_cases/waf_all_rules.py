from tests.aws_parity import case, on

SINCE_BASH = "every page of the list is read, not only the first; an empty answer is a failure; what was not read is null, not empty"

LIST, GET = ("wafv2", "list_web_acls"), ("wafv2", "get_web_acl")
ARN = "arn:aws-us-gov:wafv2:us-gov-west-1:111122223333:regional/webacl"
VISIBILITY = {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": True, "MetricName": "m"}


def summary(name: str, ident: str) -> dict:
    return {"Name": name, "Id": ident, "Description": "", "LockToken": "t", "ARN": f"{ARN}/{name}/{ident}"}


def rule(name: str, statement: dict, **extra) -> dict:
    return {"Name": name, "Priority": 0, "Statement": statement, "VisibilityConfig": VISIBILITY, **extra}


def acl(name: str, ident: str, **extra) -> dict:
    return {"Name": name, "Id": ident, "ARN": f"{ARN}/{name}/{ident}", "DefaultAction": {"Allow": {}}, "Description": "é",
            "VisibilityConfig": VISIBILITY, "Capacity": 0, "ManagedByFirewallManager": False, **extra}


def got(name: str, ident: str, **extra) -> dict:
    """The answer for one Web ACL."""
    return on(*GET, {"WebACL": acl(name, ident, **extra), "LockToken": "t"}, when={"Name": name, "Id": ident, "Scope": "REGIONAL"})


# SearchString is bytes: the CLI prints it as base64.
MATCH = {"ByteMatchStatement": {"SearchString": "YmFkYm90", "FieldToMatch": {"UriPath": {}}, "PositionalConstraint": "CONTAINS",
                                "TextTransformations": [{"Priority": 0, "Type": "NONE"}]}}
RATE = {"RateBasedStatement": {"Limit": 2000, "AggregateKeyType": "IP"}}
BOTH = on(*LIST, {"WebACLs": [summary("web-b", "id-b"), summary("web-a", "id-a")]})
CASES = {
    "empty": case(on(*LIST, {"WebACLs": []})),
    "no_list_in_answer": case(on(*LIST, {})),
    "populated": case(BOTH, got("web-b", "id-b", Rules=[rule("match", MATCH, Action={"Block": {}}), rule("rate", RATE)]),
                      got("web-a", "id-a", Rules=[])),
    # boto3 has no paginator for this list.
    "several_pages": case(on(*LIST, {"WebACLs": [summary("web-a", "id-a")]}, {"WebACLs": [summary("web-b", "id-b")]}, {"WebACLs": []}),
                          got("web-a", "id-a"), got("web-b", "id-b")),
    "second_page_fails": case(on(*LIST, {"WebACLs": [summary("web-a", "id-a")]}, error="ThrottlingException", on_page=1)),
    "id_is_an_arn": case(on(*LIST, {"WebACLs": [summary("web-a", f"{ARN}/web-a/id-a"), summary("web-x", f"{ARN}/web-x/")]}),
                         got("web-a", "id-a")),
    "no_name_or_id": case(on(*LIST, {"WebACLs": [{"Name": "", "Id": "id-1"}, {"Name": "web-1", "Id": ""}, summary("web-a", "id-a")]}),
                          got("web-a", "id-a")),
    "list_denied": case(on(*LIST, error="WAFUnavailableEntityException", message="not authorized to perform: wafv2:ListWebACLs")),
    "one_acl_denied": case(BOTH, on(*GET, error="AccessDeniedException", when={"Name": "web-b"}), got("web-a", "id-a", Rules=[rule("rate", RATE)])),
    "every_acl_denied": case(on(*LIST, {"WebACLs": [summary(f"web-{i}", f"id-{i}") for i in range(5)]}), on(*GET, error="ThrottlingException")),
}
