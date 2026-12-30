import json

from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null or UNKNOWN"

RECORDERS, STATUS, CHANNELS = (("config", "describe_configuration_recorders"), ("config", "describe_configuration_recorder_status"),
                               ("config", "describe_delivery_channels"))
RULES, RULE, TARGETS = ("events", "list_rules"), ("events", "describe_rule"), ("events", "list_targets_by_rule")
TOPICS, SUBSCRIPTIONS = ("sns", "list_topics"), ("sns", "list_subscriptions_by_topic")
NAME, TOPIC_NAME = "New-Resource-Launched-Alert-Rule", "New_AWS_Resource_Launch_Detected"
PREFIX = "arn:aws-us-gov:sns:us-gov-west-1:111122223333:"
TOPIC = {"TopicArn": PREFIX + TOPIC_NAME}
PATTERN = json.dumps({"source": ["aws.config"]})
NO_CONFIG = [on(*RECORDERS, {"ConfigurationRecorders": []}), on(*STATUS, {"ConfigurationRecordersStatus": []}),
             on(*CHANNELS, {"DeliveryChannels": []})]
CONFIG = [on(*RECORDERS, {"ConfigurationRecorders": [{"name": "default", "recordingGroup": {"allSupported": True}}]}),
          on(*STATUS, {"ConfigurationRecordersStatus": [{"name": "default", "recording": True,
                                                         "lastStartTime": "2026-01-01T00:00:00.123000+00:00"}]}),
          on(*CHANNELS, {"DeliveryChannels": [{"name": "default", "s3BucketName": "bucket"}]})]
OTHER_RULE = {"Name": NAME + "-2", "State": "DISABLED"}
NO_TOPICS = on(*TOPICS, {"Topics": []})


def rule(state: str = "ENABLED", name: str = NAME, **extra) -> list[dict]:
    fields = {"Name": name, "State": state, **extra}
    return [on(*RULES, {"Rules": [OTHER_RULE]}, {"Rules": [fields]}),
            on(*RULE, {**fields, "CreatedBy": "111122223333"}, when={"Name": name})]


def targets(*arns: str) -> dict:
    return on(*TARGETS, *({"Targets": [{"Id": "t", "Arn": arn}]} for arn in arns))


GOOD_TARGET = targets("arn:aws:lambda:x", TOPIC["TopicArn"])
SNS = [on(*TOPICS, {"Topics": [{"TopicArn": TOPIC["TopicArn"] + "-2"}]}, {"Topics": [TOPIC]}),
       on(*SUBSCRIPTIONS, {"Subscriptions": [{"Protocol": "email", "Endpoint": "é@example.com"}]},
          {"Subscriptions": [{"Protocol": "sqs"}]}, when=TOPIC)]


def schedule(expression: str, **extra) -> dict:
    return case(*NO_CONFIG, *rule(ScheduleExpression=expression, **extra), GOOD_TARGET, *SNS)


CASES = {
    "empty": case(*NO_CONFIG, on(*RULES, {"Rules": []}), NO_TOPICS),
    "answers_without_lists": case(on(*RECORDERS), on(*STATUS), on(*CHANNELS), on(*RULES, {"Rules": []}), on(*TOPICS)),
    "populated": case(*CONFIG, *rule(EventPattern=PATTERN, Description="é"), GOOD_TARGET, *SNS),
    "other_names": case(*NO_CONFIG, *rule(name="r", EventPattern=PATTERN), targets(PREFIX + "t"),
                        on(*TOPICS, {"Topics": [TOPIC, {"TopicArn": PREFIX + "t"}]}), on(*SUBSCRIPTIONS, {"Subscriptions": []}),
                        env={"AWS_DETECT_NEW_RESOURCE_RULE_NAME": "r", "AWS_DETECT_NEW_RESOURCE_TOPIC_NAME": "t"}),
    "empty_names": case(*NO_CONFIG, *rule(EventPattern=PATTERN), GOOD_TARGET, *SNS,
                        env={"AWS_DETECT_NEW_RESOURCE_RULE_NAME": "", "AWS_DETECT_NEW_RESOURCE_TOPIC_NAME": ""}),
    "disabled_with_another_target": case(*NO_CONFIG, *rule("DISABLED", EventPattern=PATTERN), targets(PREFIX + "other"), *SNS),
    "enabled_with_management_events": case(*NO_CONFIG, *rule("ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS", EventPattern="{}"),
                                           on(*TARGETS, {"Targets": []}), *SNS),
    "missing_topic": case(*NO_CONFIG, *rule(EventPattern=PATTERN), GOOD_TARGET, NO_TOPICS),
    "missing_topic_and_empty_target": case(*NO_CONFIG, *rule(EventPattern=PATTERN), targets(""), NO_TOPICS),
    "missing_rule": case(*NO_CONFIG, on(*RULES, {"Rules": [OTHER_RULE]}), *SNS),
    "no_trigger": case(*NO_CONFIG, *rule(), GOOD_TARGET, *SNS),
    "bad_pattern": case(*NO_CONFIG, *rule(EventPattern="{"), GOOD_TARGET, *SNS),
    "pattern_not_an_object": case(*NO_CONFIG, *rule(EventPattern='["aws.config"]'), GOOD_TARGET, *SNS),
    "every_minute": schedule("rate(1 minute)"),
    "every_5_minutes": schedule("rate(5 minutes)"),
    "every_6_minutes": schedule("rate(6 minutes)"),
    "every_15_minutes": schedule("rate(15 minutes)"),
    "text_before_the_rate": schedule("at rate(5 minutes)"),
    "text_after_the_rate": schedule("rate(5 minutes) UTC"),
    "cron": schedule("cron(0/5 * * * ? *)"),
    "both_triggers": schedule("rate(2 minutes)", EventPattern=PATTERN),
    "schedule_and_bad_pattern": schedule("rate(2 minutes)", EventPattern="{"),
    "lists_denied": case(on(*RECORDERS, error="AccessDenied"), on(*STATUS, error="AccessDenied"), on(*CHANNELS, error="AccessDenied"),
                         on(*RULES, error="AccessDenied"), on(*TOPICS, error="AccessDenied")),
    # The schedule comes from describe-rule: without it, a scheduled rule reads as unconfigured.
    "details_denied": case(*NO_CONFIG, rule(ScheduleExpression="rate(5 minutes)")[0], on(*RULE, error="AccessDenied"),
                           on(*TARGETS, error="AccessDenied"), SNS[0], on(*SUBSCRIPTIONS, error="ThrottlingException")),
}
