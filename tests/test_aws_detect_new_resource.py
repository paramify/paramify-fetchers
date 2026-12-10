"""Run the real fetcher against AWS fixtures without credentials or network access.

Run: pytest tests/test_aws_detect_new_resource.py
Requires Bash and jq.

One test per case, not one test with a subTest loop: each case runs the whole
fetcher, so eleven in a row made this the slowest test in the suite, and
pytest-xdist can only spread separate tests over its workers.
"""
import copy
import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[1]
NAME = "audit-resource-config-changes"
TOPIC = "arn:aws:sns:us-east-1:123456789012:" + NAME

pytestmark = pytest.mark.skipif(not (shutil.which("bash") and shutil.which("jq")), reason="requires bash and jq")

RULE = {"Name": NAME, "State": "ENABLED", "EventPattern": json.dumps({"source": ["aws.config"]})}
BASE = {
    "sts get-caller-identity": {"Account": "123456789012", "Arn": "arn:aws:iam::123456789012:role/test"},
    "configservice describe-configuration-recorders": [],
    "configservice describe-configuration-recorder-status": [],
    "configservice describe-delivery-channels": [],
    "events list-rules": [RULE],
    "events describe-rule": RULE,
    "events list-targets-by-rule": [{"Arn": TOPIC}],
    "sns list-topics": [{"TopicArn": TOPIC}],
    "sns list-subscriptions-by-topic": [],
}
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

# The fake `aws` answers `aws <service> <operation> ...` with the fixture's entry for "<service> <operation>".
# jq, not Python: the fetcher calls it about ten times a case, and jq starts several times faster. A call with
# no fixture entry fails, as a KeyError did when this was a Python script.
FAKE_AWS = """#!/bin/sh
exec jq -c --arg k "$1 $2" 'if has($k) then .[$k] else error("no fixture for \\($k)") end' "$AWS_FIXTURE"
"""


@pytest.fixture(scope="module")
def staged(tmp_path_factory):
    """The fetcher and the fake aws CLI, staged once for every case."""
    tmp = tmp_path_factory.mktemp("detect_new_resource")
    # Stage with Unix newlines so Windows checkouts can run under WSL.
    for relative in ["aws/detect_new_aws_resource/fetcher.sh", "aws/detect_new_aws_resource/validate.jq",
                     "aws/_shared/aws.sh", "_lib/status.sh"]:
        dest = tmp / "fetchers" / relative
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text((ROOT / "fetchers" / relative).read_text())
    fake_bin = tmp / "bin"
    fake_bin.mkdir()
    fake = fake_bin / "aws"
    fake.write_text(FAKE_AWS)
    fake.chmod(0o755)
    return tmp


@pytest.mark.parametrize(("label", "changes", "interval", "enabled", "pattern", "target"), CASES,
                         ids=[case[0] for case in CASES])
def test_trigger_validation(staged, tmp_path, label, changes, interval, enabled, pattern, target):
    env = dict(os.environ, PATH=str(staged / "bin") + os.pathsep + os.environ["PATH"],
               AWS_FIXTURE=str(tmp_path / "fixture.json"), EVIDENCE_DIR=str(tmp_path / "evidence"),
               AWS_PROFILE="", AWS_DEFAULT_REGION="us-east-1",
               AWS_DETECT_NEW_RESOURCE_RULE_NAME=NAME, AWS_DETECT_NEW_RESOURCE_TOPIC_NAME=NAME)
    data = copy.deepcopy(BASE)
    data["events list-rules"][0].update(changes)
    data["events describe-rule"] = data["events list-rules"][0]
    if label == "wrong_target":
        data["events list-targets-by-rule"] = [{"Arn": TOPIC + "-other"}]
    if label == "missing_topic":
        data["sns list-topics"] = []
    if label == "missing_rule":
        data["events list-rules"] = []
    # A similarly named rule must never be selected.
    data["events list-rules"].append({"Name": NAME + "-other", "State": "DISABLED"})
    (tmp_path / "fixture.json").write_text(json.dumps(data))
    result = subprocess.run(["bash", str(staged / "fetchers/aws/detect_new_aws_resource/fetcher.sh")],
                            cwd=tmp_path, env=env, text=True, capture_output=True)
    assert result.returncode == 0, result.stderr
    output = json.loads(next((tmp_path / "evidence").glob("*.json")).read_text())
    checks = output["results"]["validation_results"]
    assert checks["interval_checks"][NAME]["status"] == interval
    actual = checks["rule_checks"][NAME]
    assert actual["enabled"] == enabled
    assert actual["event_pattern"] == pattern
    assert actual["sns_target"] == target
    assert actual["present"] == ("FAIL" if label == "missing_rule" else "PASS")
    assert NAME + "-other" not in output["results"]["eventbridge"]["rules"]
