from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty; a domain that AWS did not return keeps its row and fails the run"

LIST, DESCRIBE = ("opensearch", "list_domain_names"), ("opensearch", "describe_domains")


def names(*found: str) -> dict:
    return on(*LIST, {"DomainNames": [{"DomainName": n, "EngineType": "OpenSearch"} for n in found]})


def domain(name: str, **extra) -> dict:
    return {"DomainId": f"111122223333/{name}", "DomainName": name, "ARN": f"arn:aws-us-gov:es:us-gov-west-1:111122223333:domain/{name}",
            "ClusterConfig": {}, **extra}


def options(enabled: bool) -> dict:
    return {"EngineVersion": "OpenSearch_2.11", "EncryptionAtRestOptions": {"Enabled": enabled},
            "NodeToNodeEncryptionOptions": {"Enabled": enabled}, "DomainEndpointOptions": {"EnforceHTTPS": enabled}}


def batch(*asked: str, answer: list | None = None, **failure) -> dict:
    return on(*DESCRIBE, {"DomainStatusList": [domain(n) for n in asked] if answer is None else answer},
              when={"DomainNames": list(asked)}, **failure)


SEVEN = ["golf", "fox", "echo", "delta", "cat", "bravo", "alpha"]
CASES = {
    "empty": case(names()),
    "no_list": case(on(*LIST)),
    # The answer's order is not the list's: rows follow the list.
    "populated": case(names("logs", "search", "bare"),
                      batch("logs", "search", "bare", answer=[domain("bare"), domain("search", **options(False)), domain("logs", **options(True))])),
    "seven_domains": case(names(*SEVEN), batch(*SEVEN[:5]), batch(*SEVEN[5:], answer=[domain("alpha", **options(True)), domain("bravo")])),
    "five_domains": case(names(*SEVEN[:5]), batch(*SEVEN[:5])),
    "first_batch_denied": case(names(*SEVEN), batch(*SEVEN[:5], error="AccessDenied"), batch(*SEVEN[5:])),
    "second_batch_throttled": case(names(*SEVEN), batch(*SEVEN[:5]), batch(*SEVEN[5:], error="ThrottlingException")),
    "both_batches_denied": case(names(*SEVEN), on(*DESCRIBE, error="AccessDenied")),
    "domain_not_answered": case(names("here", "gone"), batch("here", "gone", answer=[domain("here")])),
    "missing_fields": case(names("bare", "blank"), batch("bare", "blank", answer=[
        {"DomainName": "bare"}, {"DomainName": "blank", "ARN": "", "EngineVersion": "", "EncryptionAtRestOptions": {},
                                 "NodeToNodeEncryptionOptions": {}, "DomainEndpointOptions": {}}])),
    "no_status_list": case(names("logs"), on(*DESCRIBE)),
    "list_denied": case(on(*LIST, error="AccessDenied")),
    # No not-in-use answer here: such an error is a failure.
    "not_subscribed": case(on(*LIST, error="SubscriptionRequiredException")),
}
