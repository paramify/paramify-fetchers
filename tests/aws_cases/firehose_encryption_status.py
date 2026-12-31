from tests.aws_parity import case, on

SINCE_BASH = "a later page cannot say that the service is not in use; an empty answer is a failure; what was not read is null, not empty"

LIST, DESCRIBE = ("firehose", "list_delivery_streams"), ("firehose", "describe_delivery_stream")
KEY = "arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/example"


def names(*found: str, more: bool = False, after: str = "", **failure) -> dict:
    """One page of the list, the one after stream `after`."""
    return on(*LIST, {"DeliveryStreamNames": list(found), "HasMoreDeliveryStreams": more},
              when={"ExclusiveStartDeliveryStreamName": after} if after else None, **failure)


def stream(name: str, **extra) -> dict:
    return on(*DESCRIBE, {"DeliveryStreamDescription": {
        "DeliveryStreamName": name, "DeliveryStreamARN": f"arn:aws-us-gov:firehose:us-gov-west-1:111122223333:deliverystream/{name}",
        "DeliveryStreamStatus": "ACTIVE", "DeliveryStreamType": "DirectPut", **extra}}, when={"DeliveryStreamName": name})


ENABLED = stream("app", DeliveryStreamEncryptionConfiguration={"Status": "ENABLED", "KeyARN": KEY, "KeyType": "CUSTOMER_MANAGED_CMK"})
CASES = {
    "empty": case(names()),
    "no_list": case(on(*LIST)),
    "populated": case(names("app", "raw", "owned"), ENABLED, stream("raw"),
                      stream("owned", DeliveryStreamEncryptionConfiguration={"Status": "ENABLED", "KeyType": "AWS_OWNED_CMK"})),
    # The rules for later pages come first: the first rule that matches answers.
    "three_pages": case(names("raw", after="b"), names("a", "b", more=True, after="app"), names("app", more=True),
                        ENABLED, stream("a"), stream("b"), stream("raw")),
    "more_without_names": case(names(more=True)),
    "more_without_names_later": case(names(more=True, after="app"), names("app", more=True), ENABLED),
    "missing_fields": case(names("bare", "blank"),
                           on(*DESCRIBE, {"DeliveryStreamDescription": {}}, when={"DeliveryStreamName": "bare"}),
                           stream("blank", DeliveryStreamEncryptionConfiguration={"Status": "", "KeyARN": ""})),
    "empty_details": case(names("nothing", "app"), on(*DESCRIBE, when={"DeliveryStreamName": "nothing"}), ENABLED),
    "stream_denied": case(names("locked", "app"), on(*DESCRIBE, when={"DeliveryStreamName": "locked"}, error="AccessDenied"), ENABLED),
    "stream_deleted": case(names("gone"), on(*DESCRIBE, error="ResourceNotFoundException")),
    "list_denied": case(on(*LIST, error="AccessDenied")),
    "second_page_fails": case(names(after="app", error="ThrottlingException"), names("app", more=True), ENABLED),
    "not_in_use": case(on(*LIST, error="SubscriptionRequiredException")),
    "not_in_use_second_page": case(names(after="app", error="OptInRequired"), names("app", more=True), ENABLED),
}
