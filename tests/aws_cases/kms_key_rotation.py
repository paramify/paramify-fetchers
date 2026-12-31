from tests.aws_parity import case, on

SINCE_BASH = "the Config rule is found by its AWS identifier, not by the name it has in one account; what was not read is null, not empty"

KEYS, KEY, ROTATION, POLICY = (("kms", op) for op in ("list_keys", "describe_key", "get_key_rotation_status", "get_key_policy"))
STORES, RULES = ("kms", "describe_custom_key_stores"), ("config", "describe_config_rules")
RULE = ("config", "describe_compliance_by_config_rule")
NO_STORES = on(*STORES, {"CustomKeyStores": []})
NO_RULE = on(*RULES, {"ConfigRules": []})
START = [NO_STORES, NO_RULE]
STORE_PAGES = [
    {"CustomKeyStores": [{"CustomKeyStoreId": "cks-1", "CustomKeyStoreName": "hsm", "CustomKeyStoreType": "AWS_CLOUDHSM",
                          "CloudHsmClusterId": "cluster-1", "TrustAnchorCertificate": "SECRET", "ConnectionState": "FAILED",
                          "ConnectionErrorCode": "INSUFFICIENT_CLOUDHSM_HSMS", "CreationDate": "2026-01-01T00:00:00+00:00"}]},
    {"CustomKeyStores": [{"CustomKeyStoreId": "cks-2", "CustomKeyStoreName": "", "XksProxyConfiguration": {"UriPath": "/x"}}]}]


def listed(*pages: list[str], **kwargs) -> dict:
    return on(*KEYS, *({"Keys": [{"KeyId": k, "KeyArn": "arn:" + k} for k in page]} for page in pages), **kwargs)


def key(ident: str, rotated: bool | None = True, **extra) -> list[dict]:
    """The three answers for one key. rotated=None: the status has no flag."""
    at = {"KeyId": ident}
    return [on(*KEY, {"KeyMetadata": {"KeyId": ident, "Arn": "arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/" + ident, "Enabled": True,
                                      "KeyState": "Enabled", "KeyUsage": "ENCRYPT_DECRYPT", "Origin": "AWS_KMS", "KeyManager": "CUSTOMER",
                                      **extra}}, when=at),
            on(*ROTATION, {"KeyId": ident} | ({} if rotated is None else {"KeyRotationEnabled": rotated}), when=at),
            on(*POLICY, {"Policy": '{"Statement": "' + ident + '"}', "PolicyName": "default"}, when=at | {"PolicyName": "default"})]


def denied(ident: str, *operations: tuple[str, str], error: str = "AccessDeniedException") -> list[dict]:
    return [on(*op, error=error, when={"KeyId": ident}) for op in operations]


CASES = {
    "empty": case(*START, listed([])),
    "populated": case(on(*STORES, *STORE_PAGES), on(*RULES, {"ConfigRules": [
        {"ConfigRuleName": name, "Source": {"Owner": "AWS", "SourceIdentifier": ident}} for name, ident in (
            ("other", "S3_BUCKET_VERSIONING_ENABLED"), ("cmk", "CMK_BACKING_KEY_ROTATION_ENABLED"))]}), on(*RULE, {"ComplianceByConfigRules": [
        {"ConfigRuleName": "cmk", "Compliance": {"ComplianceType": "NON_COMPLIANT", "ComplianceContributorCount": {"CappedCount": 2, "CapExceeded": False}}}]}),
        listed(["b", "a"], ["hsm", "imported", "primary"]), *key("b"), *key("a", False, KeyManager="AWS"),
        *key("hsm", False, KeyState="PendingDeletion", Origin="AWS_CLOUDHSM", CustomKeyStoreId="cks-1", CloudHsmClusterId="cluster-1",
             DeletionDate="2026-12-30T10:00:00+00:00"),
        *key("imported", None, Origin="EXTERNAL", ExpirationModel="KEY_MATERIAL_EXPIRES", ValidTo="2027-06-01T00:00:00+00:00"),
        *key("primary", KeyState="PendingReplicaDeletion", PendingDeletionWindowInDays=0)),
    "two_of_three": case(*START, listed(["a", "b", "c"]), *key("a"), *key("b"), *key("c", False)),
    "missing_fields": case(*START, listed(["bare", "none", "no-metadata"]), on(*KEY, {"KeyMetadata": {"KeyId": "bare"}}, when={"KeyId": "bare"}),
                           on(*KEY, {"KeyMetadata": {}}, when={"KeyId": "none"}), on(*KEY, {}), on(*ROTATION, {"KeyRotationEnabled": True}),
                           on(*POLICY, {})),
    "blank_values": case(*START, listed(["a"]), *key("a", KeyState="", KeyUsage="", Arn="a" * 20, CustomKeyStoreId="", CloudHsmClusterId="")),
    # AWS answered with nothing at all: the CLI prints nothing.
    "blank_rotation": case(*START, listed(["a", "b"]), on(*ROTATION, {}, when={"KeyId": "a"}), *key("a"), *key("b")),
    "key_denied": case(*START, listed(["a", "b", "c", "d"]), *denied("a", KEY, ROTATION, POLICY), *denied("b", KEY), *key("b"),
                       *denied("c", ROTATION, error="KMSInvalidStateException"), *key("c"), *denied("d", POLICY), *key("d", False)),
    "every_key_unreadable": case(*START, listed(["a", "b"]), *denied("a", ROTATION), *key("a"), *denied("b", ROTATION, POLICY), *key("b")),
    "key_unreachable": case(*START, listed(["a", "b"]), *denied("a", KEY, error="EndpointConnectionError"), *key("a"), *key("b")),
    "list_denied": case(*START, listed(error="AccessDeniedException")),
    "list_second_page_fails": case(*START, listed(["a"], error="ThrottlingException", on_page=1)),
    "stores_denied": case(on(*STORES, error="AccessDeniedException"), NO_RULE, listed(["a"]), *key("a")),
    "stores_second_page_fails": case(on(*STORES, STORE_PAGES[0], error="ThrottlingException", on_page=1), NO_RULE, listed([])),
    "stores_without_a_list": case(on(*STORES, {}), on(*RULES, {}), listed([])),
    # Not a failure of the run, but its text still takes part in the failure code.
    "rule_denied": case(NO_STORES, on(*RULES, error="AccessDeniedException"), listed(error="ThrottlingException")),
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), *START, listed([])),
    "no_region": case(region=""),
}
