"""The checks aws_detect_new_aws_resource makes of the rule's trigger and target.

Each case runs the real fetcher against a fake AWS.
"""
from __future__ import annotations

import json

import pytest

pytest.importorskip("boto3")

from tests import aws_parity  # noqa: E402
from tests.aws_fake import on  # noqa: E402

NAME = "audit-resource-config-changes"
TOPIC = "arn:aws:sns:us-east-1:123456789012:" + NAME
RULE = {"Name": NAME, "State": "ENABLED", "EventPattern": json.dumps({"source": ["aws.config"]})}
# label, changes to the rule, then the expected interval, enabled, event_pattern and sns_target statuses.
CASES = [
    ("event", {}, "NOT_APPLICABLE", "PASS", "PASS", "PASS"),
    ("disabled", {"State": "DISABLED"}, "NOT_APPLICABLE", "FAIL", "PASS", "PASS"),
    ("wrong_target", {}, "NOT_APPLICABLE", "PASS", "PASS", "FAIL"),
    ("missing_topic", {}, "NOT_APPLICABLE", "PASS", "PASS", "FAIL"),
    ("missing_rule", {}, "FAIL", "FAIL", "FAIL", "FAIL"),
    ("no_trigger", {"EventPattern": ""}, "FAIL", "PASS", "FAIL", "PASS"),
    ("bad_pattern", {"EventPattern": "{"}, "FAIL", "PASS", "FAIL", "PASS"),
    ("empty_pattern", {"EventPattern": "{}"}, "FAIL", "PASS", "FAIL", "PASS"),
    ("scheduled", {"EventPattern": "", "ScheduleExpression": "rate(5 minutes)"}, "PASS", "PASS", "NOT_APPLICABLE", "PASS"),
    ("slow_schedule", {"EventPattern": "", "ScheduleExpression": "rate(10 minutes)"}, "FAIL", "PASS", "NOT_APPLICABLE", "PASS"),
    ("both_triggers", {"ScheduleExpression": "rate(10 minutes)"}, "FAIL", "PASS", "PASS", "PASS"),
]


@pytest.mark.parametrize(("label", "changes", "interval", "enabled", "pattern", "target"), CASES,
                         ids=[case[0] for case in CASES])
def test_trigger_validation(tmp_path, label, changes, interval, enabled, pattern, target):
    rule = RULE | changes
    # A similarly named rule must never be selected.
    rules = [] if label == "missing_rule" else [rule]
    rules.append({"Name": NAME + "-other", "State": "DISABLED"})
    run = aws_parity.run_python("detect_new_aws_resource", aws_parity.case(
        on("config", "describe_configuration_recorders", {"ConfigurationRecorders": []}),
        on("config", "describe_configuration_recorder_status", {"ConfigurationRecordersStatus": []}),
        on("config", "describe_delivery_channels", {"DeliveryChannels": []}),
        on("events", "list_rules", {"Rules": rules}),
        on("events", "describe_rule", rule, when={"Name": NAME}),
        on("events", "list_targets_by_rule",
           {"Targets": [{"Id": "topic", "Arn": TOPIC + ("-other" if label == "wrong_target" else "")}]}, when={"Rule": NAME}),
        on("sns", "list_topics", {"Topics": [] if label == "missing_topic" else [{"TopicArn": TOPIC}]}),
        on("sns", "list_subscriptions_by_topic", {"Subscriptions": []}, when={"TopicArn": TOPIC}),
        region="us-east-1",
        env={"AWS_DETECT_NEW_RESOURCE_RULE_NAME": NAME, "AWS_DETECT_NEW_RESOURCE_TOPIC_NAME": NAME}), tmp_path)
    assert run["exit"] == 0, run["stderr"]
    (output,) = run["files"].values()
    checks = output["results"]["validation_results"]
    assert checks["interval_checks"][NAME]["status"] == interval
    actual = checks["rule_checks"][NAME]
    assert actual["enabled"] == enabled
    assert actual["event_pattern"] == pattern
    assert actual["sns_target"] == target
    assert actual["present"] == ("FAIL" if label == "missing_rule" else "PASS")
    assert NAME + "-other" not in output["results"]["eventbridge"]["rules"]
