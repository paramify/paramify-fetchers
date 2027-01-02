from tests.aws_parity import case, on

SINCE_BASH = "a stream named None is a stream; an empty answer is a failure; what was not read is null, not empty"

LIST, DESCRIBE = ("kinesis", "list_streams"), ("kinesis", "describe_stream_summary")
KEY = "arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/example"


def names(*found: str) -> dict:
    return {"StreamNames": list(found)}


def stream(name: str, **extra) -> dict:
    return on(*DESCRIBE, {"StreamDescriptionSummary": {
        "StreamName": name, "StreamARN": f"arn:aws-us-gov:kinesis:us-gov-west-1:111122223333:stream/{name}",
        "StreamStatus": "ACTIVE", **extra}}, when={"StreamName": name})


KMS = stream("zeta", EncryptionType="KMS", KeyId=KEY)
CASES = {
    "empty": case(on(*LIST, names())),
    "no_list": case(on(*LIST)),
    "populated": case(on(*LIST, names("zeta", "alpha"), names("bare", "gamma")), KMS, stream("alpha", EncryptionType="NONE"),
                      stream("bare"), stream("gamma", EncryptionType="KMS", KeyId="alias/aws/kinesis")),
    # An answer without anything is a failure, not a stream without encryption.
    "empty_details": case(on(*LIST, names("nothing", "zeta")), on(*DESCRIBE, when={"StreamName": "nothing"}), KMS),
    "missing_fields": case(on(*LIST, names("no-summary", "blank")),
                           on(*DESCRIBE, {"StreamDescriptionSummary": {}}, when={"StreamName": "no-summary"}),
                           on(*DESCRIBE, {"StreamDescriptionSummary": {"StreamARN": "", "StreamStatus": "", "EncryptionType": "", "KeyId": ""}},
                              when={"StreamName": "blank"})),
    "stream_named_none": case(on(*LIST, names("None", "zeta")), stream("None"), KMS),
    "only_stream_named_none": case(on(*LIST, names("None")), stream("None")),
    "stream_denied": case(on(*LIST, names("locked", "zeta")), on(*DESCRIBE, when={"StreamName": "locked"}, error="AccessDenied"), KMS),
    "stream_deleted": case(on(*LIST, names("gone")), on(*DESCRIBE, error="ResourceNotFoundException")),
    "list_denied": case(on(*LIST, error="AccessDenied")),
    "second_page_fails": case(on(*LIST, names("zeta"), error="LimitExceededException", on_page=1), KMS),
    "not_in_use": case(on(*LIST, error="SubscriptionRequiredException")),
    "not_in_use_no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"),
                                   on(*LIST, error="SubscriptionRequiredException")),
}
