from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty"

STATUS, RECORDERS, CHANNELS = (("config", "describe_configuration_recorder_status"), ("config", "describe_configuration_recorders"),
                               ("config", "describe_delivery_channels"))
TIME = "2026-01-01T00:00:00.123000+00:00"


def aws(status: list, recorders: list, channels: list) -> dict:
    return case(on(*STATUS, {"ConfigurationRecordersStatus": status}), on(*RECORDERS, {"ConfigurationRecorders": recorders}),
                on(*CHANNELS, {"DeliveryChannels": channels}))


def recorder(**group) -> dict:
    return {"name": "default", "roleARN": "arn:role", "recordingGroup": group}


GOOD = {"name": "default", "recording": True, "lastStatus": "SUCCESS", "lastStartTime": TIME}
CHANNEL = {"name": "default", "s3BucketName": "bucket-é"}
CASES = {
    "empty": aws([], [], []),
    "answers_without_lists": case(on(*STATUS), on(*RECORDERS), on(*CHANNELS)),
    # The summary reads the first of each list.
    "populated": aws([GOOD, {"name": "b", "recording": False}],
                     [recorder(allSupported=True, includeGlobalResourceTypes=True, resourceTypes=[]), recorder()],
                     [CHANNEL | {"snsTopicARN": "arn:topic", "configSnapshotDeliveryProperties": {"deliveryFrequency": "Six_Hours"}},
                      CHANNEL]),
    "stopped": aws([{"name": "default", "recording": False, "lastStatus": "FAILURE", "lastErrorCode": "AccessDenied"}, GOOD],
                   [recorder(allSupported=False, includeGlobalResourceTypes=False)], [CHANNEL]),
    "no_channel": aws([GOOD], [recorder(allSupported=True)], []),
    "bare_and_empty_fields": aws([{"name": "default", "lastErrorCode": ""}], [{"name": "default"}],
                                 [{"name": "default", "s3BucketName": "", "snsTopicARN": ""}]),
    "status_denied": case(on(*STATUS, error="AccessDenied"), on(*RECORDERS, {"ConfigurationRecorders": [recorder(allSupported=True)]}),
                          on(*CHANNELS, {"DeliveryChannels": [CHANNEL]})),
    "everything_denied": case(on(*STATUS, error="AccessDenied"), on(*RECORDERS, error="AccessDenied"), on(*CHANNELS, error="AccessDenied")),
}
