from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty"

LIST, ATTRIBUTES = ("sns", "list_topics"), ("sns", "get_topic_attributes")
ARN = "arn:aws-us-gov:sns:us-gov-west-1:111122223333:"


def topics(*names: str) -> dict:
    return {"Topics": [{"TopicArn": ARN + n} for n in names]}


def topic(name: str, *answer: dict, **attributes) -> dict:
    return on(*ATTRIBUTES, *(answer or [{"Attributes": {"TopicArn": ARN + name, **attributes}}]), when={"TopicArn": ARN + name})


CASES = {
    "empty": case(on(*LIST, topics())),
    "no_list": case(on(*LIST, {})),
    "populated": case(on(*LIST, topics("orders", "alerts"), topics("audit.fifo", "blank")),
                      topic("orders", KmsMasterKeyId="alias/aws/sns"), topic("alerts"),
                      topic("audit.fifo", KmsMasterKeyId="1234abcd-example"), topic("blank", KmsMasterKeyId="")),
    "attributes_missing": case(on(*LIST, topics("a", "b", "c")), topic("a", {}), topic("b", {"Attributes": {}}),
                               topic("c", KmsMasterKeyId="alias/key")),
    # A topic that could not be read still counts in the total.
    "topic_denied": case(on(*LIST, topics("a", "b", "c")), topic("a", KmsMasterKeyId="alias/key"),
                         on(*ATTRIBUTES, error="AuthorizationError", when={"TopicArn": ARN + "b"}),
                         topic("c", KmsMasterKeyId="alias/key")),
    "list_denied": case(on(*LIST, error="AuthorizationError")),
    "list_second_page_fails": case(on(*LIST, topics("a"), error="Throttling", on_page=1)),
}
