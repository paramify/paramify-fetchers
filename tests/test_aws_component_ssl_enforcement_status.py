"""aws_component_ssl_enforcement_status: which bucket policies deny every plain HTTP request."""
from __future__ import annotations

import json

import pytest

from tests import aws_parity
from tests.aws_fake import on

ARN = "arn:aws:s3:::web"
RULE = {"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": [ARN, ARN + "/*"],
        "Condition": {"Bool": {"aws:SecureTransport": "false"}}}
ENFORCED = {
    "plain": RULE,
    "aws_principal": {**RULE, "Principal": {"AWS": "*"}},
    "principal_in_a_list": {**RULE, "Principal": {"AWS": ["*"]}},
    "any_action": {**RULE, "Action": ["*"]},
    "if_exists": {**RULE, "Condition": {"BoolIfExists": {"aws:SecureTransport": "false"}}},
    "value_forms": {**RULE, "Condition": {"Bool": {"AWS:securetransport": [False]}}},
    "not_aws_services": {**RULE, "Condition": {"Bool": {"aws:SecureTransport": "false", "aws:PrincipalIsAWSService": "false"}}},
    "not_aws_services_if_exists": {**RULE, "Condition": {
        "Bool": {"aws:SecureTransport": "false"}, "BoolIfExists": {"aws:PrincipalIsAWSService": "false"}}},
    "not_aws_services_value_forms": {**RULE, "Condition": {
        "BoolIfExists": {"AWS:principalisawsservice": [False], "AWS:securetransport": False}}},
    "two_halves": [{**RULE, "Resource": ARN}, {**RULE, "Resource": ARN + "/*"}],
}
NOT_ENFORCED = {
    "one_user": {**RULE, "Principal": {"AWS": "arn:aws:iam::111122223333:role/app"}},
    "all_but_one_user": {**{k: v for k, v in RULE.items() if k != "Principal"}, "NotPrincipal": {"AWS": "arn:aws:iam::111122223333:root"}},
    "some_actions": {**RULE, "Action": ["s3:GetObject", "s3:PutObject"]},
    "objects_only": {**RULE, "Resource": ARN + "/*"},
    "bucket_only": {**RULE, "Resource": ARN},
    "one_folder": {**RULE, "Resource": [ARN, ARN + "/logs/*"]},
    "second_condition": {**RULE, "Condition": {**RULE["Condition"], "StringEquals": {"aws:PrincipalAccount": "111122223333"}}},
    "only_aws_services": {**RULE, "Condition": {"Bool": {"aws:SecureTransport": "false", "aws:PrincipalIsAWSService": "true"}}},
    "not_aws_services_other_operator": {**RULE, "Condition": {**RULE["Condition"], "Null": {"aws:PrincipalIsAWSService": "false"}}},
    "not_aws_services_over_https_too": {**RULE, "Condition": {"Bool": {"aws:PrincipalIsAWSService": "false"}}},
    "third_condition": {**RULE, "Condition": {
        "Bool": {"aws:SecureTransport": "false", "aws:PrincipalIsAWSService": "false", "aws:ViaAWSService": "false"}}},
    "denies_https": {**RULE, "Condition": {"Bool": {"aws:SecureTransport": "true"}}},
    "allow": {**RULE, "Effect": "Allow"},
}


@pytest.mark.parametrize("name", [*ENFORCED, *NOT_ENFORCED])
def test_only_a_rule_for_every_request_enforces_tls(tmp_path, name):
    policy = json.dumps({"Version": "2012-10-17", "Statement": (ENFORCED | NOT_ENFORCED)[name]})
    run = aws_parity.run_python("component_ssl_enforcement_status", aws_parity.case(
        on("s3", "list_buckets", {"Buckets": [{"Name": "web", "CreationDate": "2026-01-01T00:00:00+00:00"}]}),
        on("s3", "get_bucket_policy", {"Policy": policy}), on("rds", "describe_db_instances", {"DBInstances": []})), tmp_path)
    (evidence,) = run["files"].values()
    assert run["exit"] == 0, run["stderr"]
    assert evidence["results"]["s3"][0]["ssl_enforced"] is (name in ENFORCED)
    assert evidence["summary"]["s3_ssl_enforced"] == int(name in ENFORCED)


@pytest.mark.parametrize("denied, read", [("s3", "rds"), ("rds", "s3")])
def test_a_denied_list_has_no_totals(tmp_path, denied, read):
    calls = {"s3": ("list_buckets", {"Buckets": []}), "rds": ("describe_db_instances", {"DBInstances": []})}
    run = aws_parity.run_python("component_ssl_enforcement_status", aws_parity.case(
        *(on(service, call, error="AccessDenied") if service == denied else on(service, call, answer)
          for service, (call, answer) in calls.items())), tmp_path)
    (evidence,) = run["files"].values()
    summary = evidence["summary"]
    assert run["exit"] == 1
    assert (summary[f"{denied}_total"], summary[f"{denied}_ssl_enforced"]) == (None, None)
    assert (summary[f"{read}_total"], summary[f"{read}_ssl_enforced"]) == (0, 0)
    assert summary["formatted_summary"].count("unknown") == 2
