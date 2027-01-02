from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty"

OP = ("codeartifact", "list_domains")
KEY = "arn:aws:kms:us-east-1:111122223333:key/example"


def domain(name: str, **extra) -> dict:
    return {"name": name, "owner": "111122223333", "arn": f"arn:aws:codeartifact:us-east-1:111122223333:domain/{name}",
            "status": "Active", "createdTime": "2026-01-01T00:00:00+00:00", **extra}


CASES = {
    "empty": case(on(*OP, {"domains": []})),
    "list_absent": case(on(*OP, {})),
    "populated": case(on(*OP, {"domains": [domain("a", encryptionKey=KEY), domain("b")]},
                              {"domains": [domain("c", encryptionKey=""), {}, domain("d", encryptionKey=KEY)]})),
    "not_subscribed": case(on(*OP, error="SubscriptionRequiredException")),
    "not_in_use_and_no_identity": case(on("sts", "get_caller_identity", error="AccessDenied"),
                                       on(*OP, error="OptInRequired")),
    "denied": case(on(*OP, error="AccessDenied")),
    "second_page_fails": case(on(*OP, {"domains": [domain("a")]}, error="ThrottlingException", on_page=1)),
    "unreachable": case(on(*OP, error="EndpointConnectionError")),
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*OP, error="ExpiredToken")),
}
