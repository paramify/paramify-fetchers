from tests.aws_parity import case, on

SINCE_BASH = "every page of the list is read, not only the first; a workgroup named None is a workgroup; an empty answer is a failure; what was not read is null, not empty"

LIST, GET = ("athena", "list_work_groups"), ("athena", "get_work_group")


def names(*given: str) -> dict:
    return {"WorkGroups": [{"Name": n, "State": "ENABLED"} for n in given]}


def group(name: str, option: str = "", **extra) -> dict:
    """get-work-group for one workgroup; `extra` is its Configuration."""
    if option:
        extra["ResultConfiguration"] = {"EncryptionConfiguration": {"EncryptionOption": option}}
    return on(*GET, {"WorkGroup": {"Name": name, "State": "ENABLED", "Configuration": extra}}, when={"WorkGroup": name})


CASES = {
    "empty": case(on(*LIST, {"WorkGroups": []})),
    "populated": case(
        on(*LIST, names("primary", "sse-kms", "cse", "plain", "s3-only")),
        group("primary", "SSE_S3", EnforceWorkGroupConfiguration=True),
        group("sse-kms", "SSE_KMS", EnforceWorkGroupConfiguration=False), group("cse", "CSE_KMS"),
        group("plain", EnforceWorkGroupConfiguration=True),
        group("s3-only", ResultConfiguration={"OutputLocation": "s3://example/"})),
    "missing_fields": case(
        on(*LIST, {"WorkGroups": [{"Name": "bare"}, {"State": "ENABLED"}, {"Name": "off"}, {"Name": "other"}]}),
        on(*GET, {"WorkGroup": {"Name": "bare"}}, when={"WorkGroup": "bare"}),
        on(*GET, {"WorkGroup": {"Name": "off", "State": "DISABLED", "Configuration": {}}}, when={"WorkGroup": "off"}),
        group("other", "NEW_OPTION")),
    # An answer without anything is a failure.
    "empty_details": case(on(*LIST, names("a", "b")), on(*GET, {}, when={"WorkGroup": "a"}), group("b", "SSE_S3")),
    "lone_group_named_none": case(on(*LIST, names("None")), group("None", "SSE_S3")),
    "group_named_none": case(on(*LIST, names("None", "b")), group("None", "SSE_S3"), group("b")),
    "list_denied": case(on(*LIST, error="AccessDenied")),
    # boto3 has no paginator for this list.
    "several_pages": case(on(*LIST, names("a"), names("b"), names("c")), group("a", "SSE_S3"), group("b", "SSE_KMS"), group("c")),
    "second_page_fails": case(on(*LIST, names("a"), error="ThrottlingException", on_page=1)),
    "one_group_denied": case(on(*LIST, names("a", "b", "c")), group("a", "SSE_S3"),
                             on(*GET, error="AccessDenied", when={"WorkGroup": "b"}), group("c", "SSE_KMS")),
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*LIST, error="ExpiredToken")),
}
