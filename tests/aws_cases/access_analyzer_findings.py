from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty"

LIST, ONE = ("accessanalyzer", "list_analyzers"), ("accessanalyzer", "get_analyzer")
V1, V2 = ("accessanalyzer", "list_findings"), ("accessanalyzer", "list_findings_v2")
PREFIX = "arn:aws-us-gov:access-analyzer:us-gov-west-1:111122223333:analyzer/"
DATE = "2026-10-01T00:00:00+00:00"
ACTIVE = {"status": {"eq": ["ACTIVE"]}}


def analyzer(name: str, kind: str, status: str = "ACTIVE") -> dict:
    return {"arn": PREFIX + name, "name": name, "type": kind, "createdAt": DATE, "status": status, "tags": {}}


def config(name: str, unused: dict | None) -> dict:
    return on(*ONE, {"analyzer": analyzer(name, "ACCOUNT_UNUSED_ACCESS") | ({} if unused is None else {"configuration": {"unusedAccess": unused}})},
              when={"analyzerName": name})


def external(name: str, *pages: list, **kwargs) -> dict:
    return on(*V1, *({"findings": page} for page in pages), when={"analyzerArn": PREFIX + name, "filter": ACTIVE}, **kwargs)


def unused(name: str, *pages: list, **kwargs) -> dict:
    return on(*V2, *({"findings": page} for page in pages), when={"analyzerArn": PREFIX + name, "filter": ACTIVE}, **kwargs)


def finding(ident: str, kind: str | None, **extra) -> dict:
    return {"id": ident, "status": "ACTIVE", "resource": "arn:role/" + ident, "resourceType": "AWS::IAM::Role", "resourceOwnerAccount": "1",
            "createdAt": DATE, "updatedAt": DATE, "analyzedAt": DATE, **({} if kind is None else {"findingType": kind}), **extra}


PUBLIC = {"id": "e1", "status": "ACTIVE", "resource": "arn:aws:s3:::b", "resourceType": "AWS::S3::Bucket", "principal": {"AWS": "*"},
          "isPublic": True, "action": ["s3:GetObject"], "condition": {}, "createdAt": DATE, "analyzedAt": DATE, "updatedAt": DATE,
          "resourceOwnerAccount": "1"}
SHARED = PUBLIC | {"id": "e2", "isPublic": False}
BARE = {"id": "e3", "status": "ACTIVE", "resourceType": "AWS::KMS::Key"}
AGE = {"unusedAccessAge": 90, "analysisRule": {"exclusions": [{"accountIds": ["1"], "resourceTags": [{"k": "v"}]}]}}
UNUSED = [finding("r", "UnusedIAMRole"), finding("k1", "UnusedIAMUserAccessKey"), finding("k2", "UnusedIAMUserAccessKey"),
          finding("n", "SomethingNew"), finding("p", "UnusedPermission", error="ACCESS_DENIED"), finding("x", None)]
CASES = {
    "empty": case(on(*LIST, {"analyzers": []})),
    "populated": case(on(*LIST, {"analyzers": [analyzer("un", "ACCOUNT_UNUSED_ACCESS"), analyzer("ext", "ACCOUNT")]},
                         {"analyzers": [analyzer("org", "ORGANIZATION"), analyzer("un-org", "ORGANIZATION_UNUSED_ACCESS")]}),
                      config("un", AGE), unused("un", UNUSED[:3], UNUSED[3:]), external("ext", [PUBLIC], [SHARED, BARE]), external("org", []),
                      config("un-org", {"unusedAccessAge": 0}), unused("un-org", [])),
    "not_active": case(on(*LIST, {"analyzers": [analyzer("un", "ACCOUNT_UNUSED_ACCESS", "DISABLED"), analyzer("ext", "ACCOUNT", "CREATING"),
                                                analyzer("in", "ACCOUNT_INTERNAL_ACCESS", "FAILED")]}), config("un", AGE)),
    "other_types": case(on(*LIST, {"analyzers": [analyzer("a", "ACCOUNT_INTERNAL_ACCESS"), analyzer("b", "ORGANIZATION_INTERNAL_ACCESS"),
                                                 analyzer("c", "ACCOUNT_SOMETHING_NEW"), {"arn": PREFIX + "d", "name": "d"}]})),
    "no_unused_configuration": case(on(*LIST, {"analyzers": [analyzer("a", "ACCOUNT_UNUSED_ACCESS"), analyzer("b", "ACCOUNT_UNUSED_ACCESS"),
                                                             analyzer("c", "ACCOUNT_UNUSED_ACCESS")]}),
                                    config("a", None), config("b", {}), config("c", {"analysisRule": {}}),
                                    unused("a", []), unused("b", UNUSED[:1]), unused("c", [])),
    # An answer with no list in it is not an empty list.
    "list_missing": case(on(*LIST, {})),
    "findings_missing": case(on(*LIST, {"analyzers": [analyzer("ext", "ACCOUNT"), analyzer("un", "ACCOUNT_UNUSED_ACCESS")]}),
                             on(*V1, {}), config("un", AGE), on(*V2, {})),
    "list_denied": case(on(*LIST, error="AccessDeniedException")),
    "list_second_page_fails": case(on(*LIST, {"analyzers": [analyzer("ext", "ACCOUNT")]}, error="ThrottlingException", on_page=1)),
    "external_denied": case(on(*LIST, {"analyzers": [analyzer("ext", "ACCOUNT"), analyzer("org", "ORGANIZATION")]}),
                            external("ext", error="AccessDeniedException"), external("org", [PUBLIC])),
    "external_second_page_fails": case(on(*LIST, {"analyzers": [analyzer("ext", "ACCOUNT")]}),
                                       external("ext", [PUBLIC], error="ThrottlingException", on_page=1)),
    "unused_denied": case(on(*LIST, {"analyzers": [analyzer("un", "ACCOUNT_UNUSED_ACCESS")]}), on(*ONE, error="AccessDeniedException"),
                          unused("un", error="AccessDeniedException")),
    "unused_findings_denied": case(on(*LIST, {"analyzers": [analyzer("un", "ACCOUNT_UNUSED_ACCESS")]}), config("un", AGE),
                                   unused("un", UNUSED, error="ThrottlingException", on_page=1)),
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*LIST, {"analyzers": []})),
    "unreachable": case(on(*LIST, error="EndpointConnectionError")),
    "no_region": case(region=""),
}
