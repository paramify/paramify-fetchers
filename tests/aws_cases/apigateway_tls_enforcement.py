from tests.aws_parity import case, on

APIS, STAGES = ("apigateway", "get_rest_apis"), ("apigateway", "get_stages")
DOMAINS = ("apigateway", "get_domain_names")
NO_DOMAINS = on(*DOMAINS, {"items": []})
ACL = "arn:aws-us-gov:wafv2:us-gov-west-1:111122223333:regional/webacl/web/1"


def api(ident: str, *types: str, **extra) -> dict:
    if types:
        extra["endpointConfiguration"] = {"types": list(types)}
    return {"id": ident, "name": f"{ident}-api", **extra}


def stages(ident: str, *given: dict) -> dict:
    return on(*STAGES, {"item": list(given)}, when={"restApiId": ident})


def settings(**methods) -> dict:
    return {"stageName": "s", "methodSettings": {k.replace("_", "/"): v for k, v in methods.items()}}


CASES = {
    "empty": case(on(*APIS, {"items": []}), NO_DOMAINS),
    # No list at all in the answers: no APIs, and null for the domains.
    "lists_absent": case(on(*APIS, {}), on(*DOMAINS, {})),
    "populated": case(
        on(*APIS, {"items": [api("pub", "REGIONAL", disableExecuteApiEndpoint=True, minimumCompressionSize=0),
                             api("priv", "PRIVATE", disableExecuteApiEndpoint=False)]},
                  {"items": [api("both", "PRIVATE", "REGIONAL"), {"id": "bare"}]}),
        stages("pub", {"stageName": "prod", "clientCertificateId": "abc", "webAclArn": ACL, "tracingEnabled": True,
                       "cacheClusterEnabled": True,
                       "methodSettings": {"*/*": {"loggingLevel": "INFO", "cacheDataEncrypted": True}}},
               {"stageName": "dev", "tracingEnabled": False, "cacheClusterEnabled": False,
                "methodSettings": {"*/*": {"loggingLevel": "OFF", "cacheDataEncrypted": False}}}),
        stages("priv", {"stageName": "only"}), stages("both"), stages("bare", {}),
        on(*DOMAINS, {"items": [{"domainName": "api.example.com", "securityPolicy": "TLS_1_2",
                                 "endpointConfiguration": {"types": ["REGIONAL"]}, "domainNameStatus": "AVAILABLE"}]},
                     {"items": [{"domainName": "old.example.com", "securityPolicy": "TLS_1_0"}, {}]})),
    "method_settings": case(
        on(*APIS, {"items": [api("a", "EDGE")]}), NO_DOMAINS,
        stages("a", settings(), settings(a_GET={}), settings(a_GET={"loggingLevel": "OFF"}, b_GET={"loggingLevel": "ERROR"}),
               settings(a_GET={"loggingLevel": ""}), settings(a_GET={"cacheDataEncrypted": False}, b_GET={"cacheDataEncrypted": True}),
               {"stageName": "blank", "clientCertificateId": "", "webAclArn": ""})),
    # Kept from the bash: an API whose answer has no stage list is left out of the evidence.
    "stage_list_absent": case(on(*APIS, {"items": [api("a", "EDGE"), api("b", "EDGE")]}), NO_DOMAINS,
                              on(*STAGES, {}, when={"restApiId": "a"}), stages("b", {"stageName": "prod"})),
    "apis_denied": case(on(*APIS, error="AccessDenied"), on(*DOMAINS, {"items": [{"domainName": "d"}]})),
    "apis_second_page_fails": case(on(*APIS, {"items": [api("a")]}, error="TooManyRequestsException", on_page=1), NO_DOMAINS),
    "one_stage_list_denied": case(on(*APIS, {"items": [api("a", "EDGE"), api("b", "PRIVATE")]}), NO_DOMAINS,
                                  on(*STAGES, error="AccessDenied", when={"restApiId": "a"}), stages("b", {"stageName": "prod"})),
    "domains_denied": case(on(*APIS, {"items": [api("a", "EDGE")]}), stages("a", {"stageName": "prod"}),
                           on(*DOMAINS, error="AccessDenied")),
    "everything_fails": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*APIS, error="ExpiredToken"),
                             on(*DOMAINS, error="ExpiredToken")),
}
