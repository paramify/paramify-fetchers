#!/usr/bin/env python3
"""AWS new-resource detection.

The AWS Config recorders, one EventBridge rule with its targets and schedule, and
one SNS topic with its subscriptions, then checks of the rule: it is enabled, it
has an event pattern or a schedule, and it sends to the topic. A scheduled rule
must run every 5 minutes or more often. A rule or topic that does not exist is
valid evidence that the control is not in place, not a failure.

The checks read the configuration. They do not prove that events are delivered
or that the pattern covers every resource.

Output: $EVIDENCE_DIR/aws_detect_new_aws_resource_<target>.json
Optional env: AWS_DETECT_NEW_RESOURCE_RULE_NAME (default New-Resource-Launched-Alert-Rule)
Optional env: AWS_DETECT_NEW_RESOURCE_TOPIC_NAME (default New_AWS_Resource_Launch_Detected)
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

ENABLED_STATES = ("ENABLED", "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS")


def config_setup(run: aws.Run) -> Dict[str, Any]:
    # The labels keep the CLI's name for the service.
    recorders = run.call("config", "describe_configuration_recorders",
                         label="aws configservice describe-configuration-recorders failed") or {}
    status = run.call("config", "describe_configuration_recorder_status",
                      label="aws configservice describe-configuration-recorder-status failed") or {}
    channels = run.call("config", "describe_delivery_channels",
                        label="aws configservice describe-delivery-channels failed") or {}
    return {
        "recorders": recorders.get("ConfigurationRecorders") or [],
        "status": status.get("ConfigurationRecordersStatus") or [],
        "delivery_channels": channels.get("DeliveryChannels") or [],
    }


def rules_named(run: aws.Run, name: str) -> Dict[str, Any]:
    found = {}
    for rule in (run.call("events", "list_rules") or {}).get("Rules") or []:
        if rule.get("Name") != name:
            continue
        targets = run.call("events", "list_targets_by_rule", Rule=name,
                           label=f"aws events list-targets-by-rule ({name}) failed") or {}
        details = run.call("events", "describe_rule", Name=name, label=f"aws events describe-rule ({name}) failed") or {}
        found[name] = {
            "rule": rule,
            "targets": targets.get("Targets") or [],
            "schedule": details.get("ScheduleExpression") or "",
        }
    return found


def topics_named(run: aws.Run, name: str) -> Dict[str, Any]:
    found = {}
    for topic in (run.call("sns", "list_topics") or {}).get("Topics") or []:
        if topic.get("TopicArn", "").split(":")[-1] != name:
            continue
        subscriptions = run.call("sns", "list_subscriptions_by_topic", TopicArn=topic["TopicArn"],
                                 label=f"aws sns list-subscriptions-by-topic ({name}) failed") or {}
        found[name] = {"topic": topic, "subscriptions": subscriptions.get("Subscriptions") or []}
    return found


def is_event_pattern(text: str) -> bool:
    """A JSON object with at least one field."""
    try:
        pattern = json.loads(text)
    except ValueError:
        return False
    return isinstance(pattern, dict) and bool(pattern)


def passed(ok: bool) -> str:
    return "PASS" if ok else "FAIL"


def rule_check(entry: Dict[str, Any], topic_arn: str) -> Dict[str, str]:
    """`entry` is empty when the rule was not found, `topic_arn` when the topic was not."""
    rule = entry.get("rule") or {}
    pattern = rule.get("EventPattern", "")
    has_pattern, has_schedule = is_event_pattern(pattern), bool(entry.get("schedule"))
    triggers = [name for name, given in (("event", has_pattern), ("schedule", has_schedule)) if given]
    return {
        "present": passed(bool(entry)),
        "enabled": passed(rule.get("State") in ENABLED_STATES),
        "event_pattern": "NOT_APPLICABLE" if not pattern and has_schedule else passed(has_pattern),
        "sns_target": passed(topic_arn != "" and any(target.get("Arn") == topic_arn for target in entry.get("targets") or [])),
        "trigger_type": "_and_".join(triggers) or "unconfigured",
    }


def interval_check(entry: Dict[str, Any]) -> Dict[str, str]:
    schedule = entry.get("schedule") or ""
    if schedule:
        status = passed(re.search(r"^rate\((1 minute|[2-5] minutes)\)$", schedule) is not None)
        reason = "Scheduled rules must use rate(1 minute) through rate(5 minutes)."
    elif is_event_pattern((entry.get("rule") or {}).get("EventPattern", "")):
        status, reason = "NOT_APPLICABLE", "Event-driven rule; no monitoring schedule is required."
    else:
        status, reason = "FAIL", "No valid event pattern or schedule found."
    return {"status": status, "schedule": schedule, "reason": reason}


def collect(run: aws.Run) -> None:
    rule_name = os.environ.get("AWS_DETECT_NEW_RESOURCE_RULE_NAME") or "New-Resource-Launched-Alert-Rule"
    topic_name = os.environ.get("AWS_DETECT_NEW_RESOURCE_TOPIC_NAME") or "New_AWS_Resource_Launch_Detected"

    run.results["aws_config"] = config_setup(run)
    rules = run.results["eventbridge"]["rules"] = rules_named(run, rule_name)
    topics = run.results["sns"]["topics"] = topics_named(run, topic_name)

    entry = rules.get(rule_name) or {}
    topic_arn = topics[topic_name]["topic"]["TopicArn"] if topic_name in topics else ""
    run.results["validation_results"] = {
        "interval_checks": {rule_name: interval_check(entry)},
        "rule_checks": {rule_name: rule_check(entry, topic_arn)},
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_detect_new_aws_resource", collect, results={
        "aws_config": {"recorders": [], "status": [], "delivery_channels": []}, "eventbridge": {"rules": {}},
        "sns": {"topics": {}}, "validation_results": {"interval_checks": {}}}))
