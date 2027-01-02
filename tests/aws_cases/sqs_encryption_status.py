from tests.aws_parity import case, on

SINCE_BASH = "a queue with no attributes is not encrypted; what was not read is null, not empty"

LIST, ATTRIBUTES = ("sqs", "list_queues"), ("sqs", "get_queue_attributes")
URL = "https://sqs.us-gov-west-1.amazonaws.com/111122223333/"


def queues(*names: str) -> dict:
    return {"QueueUrls": [URL + n for n in names]}


def queue(name: str, *answer: dict, **attributes) -> dict:
    return on(*ATTRIBUTES, *(answer or [{"Attributes": attributes}]), when={"QueueUrl": URL + name})


CASES = {
    "empty": case(on(*LIST, {})),
    "empty_list": case(on(*LIST, queues())),
    "populated": case(on(*LIST, queues("orders", "alerts"), queues("audit.fifo", "plain", "both")),
                      queue("orders", KmsMasterKeyId="alias/aws/sqs", SqsManagedSseEnabled="false"),
                      queue("alerts", SqsManagedSseEnabled="true"), queue("audit.fifo", KmsMasterKeyId="1234abcd-example"),
                      queue("plain", SqsManagedSseEnabled="false"),
                      queue("both", KmsMasterKeyId="", SqsManagedSseEnabled="true")),
    "blank_values": case(on(*LIST, queues("a", "b", "c")), queue("a", KmsMasterKeyId=""), queue("b", {"Attributes": {}}),
                         queue("c", SqsManagedSseEnabled="")),
    # An answer with neither attribute: the queue is not encrypted. AWS sends SqsManagedSseEnabled today.
    "no_attributes": case(on(*LIST, queues("a", "b")), queue("a", {}), queue("b", SqsManagedSseEnabled="true")),
    # A queue that could not be read still counts in the total.
    "queue_denied": case(on(*LIST, queues("a", "b", "c")), queue("a", SqsManagedSseEnabled="true"),
                         on(*ATTRIBUTES, error="AccessDenied", when={"QueueUrl": URL + "b"}),
                         queue("c", SqsManagedSseEnabled="true")),
    "list_denied": case(on(*LIST, error="AccessDenied")),
    "list_second_page_fails": case(on(*LIST, queues("a"), error="RequestThrottled", on_page=1)),
}
