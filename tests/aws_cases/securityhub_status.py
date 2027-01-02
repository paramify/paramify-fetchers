from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty"

HUB, STANDARDS, PRODUCTS = (("securityhub", "describe_hub"), ("securityhub", "get_enabled_standards"),
                            ("securityhub", "list_enabled_products_for_import"))
ACCOUNT = "arn:aws:securityhub:us-gov-west-1:111122223333:"
ENABLED = on(*HUB, {"HubArn": ACCOUNT + "hub/default", "SubscribedAt": "2026-01-01T00:00:00.000Z", "AutoEnableControls": False})


def standard(name: str, status: str = "READY") -> dict:
    return {"StandardsSubscriptionArn": f"{ACCOUNT}subscription/{name}", "StandardsArn": f"arn:aws:securityhub:::standards/{name}",
            "StandardsInput": {}, "StandardsStatus": status}


def product(name: str) -> str:
    return f"{ACCOUNT}product-subscription/{name}"


CASES = {
    "empty": case(ENABLED, on(*STANDARDS, {"StandardsSubscriptions": []}), on(*PRODUCTS, {"ProductSubscriptions": []})),
    "populated": case(ENABLED,
                      on(*STANDARDS, {"StandardsSubscriptions": [standard("nist"), standard("fsbp", "INCOMPLETE")]},
                         {"StandardsSubscriptions": [standard("cis")]}),
                      # Security Hub's integration with itself is left out.
                      on(*PRODUCTS, {"ProductSubscriptions": [product("aws/securityhub"), product("aws/guardduty")]},
                         {"ProductSubscriptions": [product("example/scanner")]})),
    "answers_without_lists": case(ENABLED, on(*STANDARDS), on(*PRODUCTS)),
    "not_enabled": case(on(*HUB, error="InvalidAccessException")),
    "not_opted_in": case(on(*HUB, error="OptInRequired")),
    "hub_denied": case(on(*HUB, error="AccessDenied")),
    "standards_denied": case(ENABLED, on(*STANDARDS, error="AccessDenied"), on(*PRODUCTS, {"ProductSubscriptions": [product("a/b")]})),
    "products_second_page_fails": case(ENABLED, on(*STANDARDS, {"StandardsSubscriptions": [standard("nist")]}),
                                       on(*PRODUCTS, {"ProductSubscriptions": [product("a/b")]},
                                          error="ThrottlingException", on_page=1)),
}
