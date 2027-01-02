from tests.aws_parity import case, on

SINCE_BASH = "a table named None is a table; what was not read is null, not empty"

LIST, DESCRIBE = ("dynamodb", "list_tables"), ("dynamodb", "describe_table")
KEY = "arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/example"


def table(name: str, **sse) -> dict:
    body = {"TableName": name, "ItemCount": 0, **({"SSEDescription": sse} if sse else {})}
    return on(*DESCRIBE, {"Table": body}, when={"TableName": name})


KMS = {"SSEType": "KMS", "KMSMasterKeyArn": KEY, "Status": "ENABLED"}
CASES = {
    "empty": case(on(*LIST, {"TableNames": []})),
    "populated": case(on(*LIST, {"TableNames": ["zeta", "plain"]}, {"TableNames": ["aes", "turning-off"]}),
                      table("zeta", **KMS), table("plain"), table("aes", SSEType="AES256", Status="ENABLED"),
                      table("turning-off", Status="DISABLING")),
    "two_of_three": case(on(*LIST, {"TableNames": ["a", "b", "c"]}), table("a", **KMS), table("b", **KMS), table("c")),
    # An answer without anything is a failure, not a table on the default key.
    "empty_details": case(on(*LIST, {"TableNames": ["a", "b"]}), on(*DESCRIBE, {}, when={"TableName": "a"}), table("b", **KMS)),
    "lone_table_named_none": case(on(*LIST, {"TableNames": ["None"]}), table("None", **KMS)),
    "table_named_none": case(on(*LIST, {"TableNames": ["None", "b"]}), table("None", **KMS), table("b")),
    "list_denied": case(on(*LIST, error="AccessDeniedException")),
    "list_second_page_fails": case(on(*LIST, {"TableNames": ["a"]}, error="ThrottlingException", on_page=1)),
    # The table that could not be described still counts in the total.
    "one_table_denied": case(on(*LIST, {"TableNames": ["a", "b", "c"]}), table("a", **KMS),
                             on(*DESCRIBE, error="AccessDeniedException", when={"TableName": "b"}), table("c", **KMS)),
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*LIST, error="ExpiredToken")),
}
