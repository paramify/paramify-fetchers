"""aws_secrets_manager_rotation: each secret's resource policy, and no secret value.

A secret with no policy is normal. It must read differently from a secret whose
policy could not be read, so most of these tests are about that difference.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

pytest.importorskip("boto3")

from tests import aws_parity  # noqa: E402
from tests.aws_fake import IDENTITY, on  # noqa: E402

FETCHER = "secrets_manager_rotation"
PREFIX = f"arn:aws-us-gov:secretsmanager:us-gov-west-1:{IDENTITY['Account']}:secret:"
DENIED = {"error": "AccessDeniedException", "message": "not authorized to perform: secretsmanager:GetResourcePolicy"}
POLICY = ("secretsmanager", "get_resource_policy")


def _secret(name: str, **extra) -> dict:
    return {"ARN": PREFIX + name, "Name": name, "Description": "free text, not collected",
            "Tags": [{"Key": "owner", "Value": "tag, not collected"}],
            "SecretVersionsToStages": {"version-1": ["AWSCURRENT"]}} | extra


def _statement(principal, **extra) -> dict:
    return {"Effect": "Allow", "Principal": principal, "Action": "secretsmanager:GetSecretValue", "Resource": "*"} | extra


def _policy(*statements: dict) -> dict:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def _policy_rule(name: str, policy: dict | str | None) -> dict:
    body = {"ARN": PREFIX + name, "Name": name}
    if policy is not None:
        body["ResourcePolicy"] = policy if isinstance(policy, str) else json.dumps(policy)
    return on(*POLICY, body, when={"SecretId": PREFIX + name})


def _list_rules(*pages: list[dict]) -> list[dict]:
    return [on("secretsmanager", "list_secrets", *({"SecretList": page} for page in pages))]


ROTATED = _secret("rotated", RotationEnabled=True, RotationRules={"AutomaticallyAfterDays": 30},
                  LastRotatedDate="2026-12-01T05:00:00-07:00", KmsKeyId="alias/example-key",
                  OwningService="rds", PrimaryRegion="us-gov-west-1")


class _Run:
    """One run of the fetcher: its evidence, the operations it called and what it reported."""

    def __init__(self, tmp_path: Path, rules: list[dict]) -> None:
        tmp_path.mkdir(exist_ok=True)
        outcome = aws_parity.run_python(FETCHER, aws_parity.case(*rules), tmp_path)
        self.exit, self.stderr, self.status = outcome["exit"], outcome["stderr"], outcome["failure"]
        self.requests, self.called = outcome["requests"], {operation for _, operation, *_ in outcome["requests"]}
        (self.evidence,) = outcome["files"].values()
        self.metadata = self.evidence["metadata"]


def _by_name(run: _Run) -> dict:
    return {r["name"]: r for r in run.evidence["results"]}


def test_each_policy_shows_who_can_read_the_secret(tmp_path):
    wildcard = _policy(_statement("*", Condition={"StringEquals": {"aws:PrincipalOrgID": "o-example"}}))
    other_account = _policy(_statement({"AWS": ["arn:aws-us-gov:iam::222222222222:root", "333333333333"]}))
    rules = _list_rules([ROTATED, _secret("open")], [_secret("shared"), _secret("plain")]) + [
        _policy_rule("rotated", None), _policy_rule("open", wildcard),
        _policy_rule("shared", other_account), _policy_rule("plain", None)]
    run = _Run(tmp_path, rules)
    assert run.exit == 0, run.stderr

    assert run.evidence["results"][0] == {
        "arn": PREFIX + "rotated", "name": "rotated", "rotation_enabled": True, "rotation_interval_days": 30,
        "last_rotated_date": "2026-12-01T05:00:00-07:00", "kms_key_id": "alias/example-key",
        "owning_service": "rds", "primary_region": "us-gov-west-1",
        "has_resource_policy": False, "resource_policy": None}
    secrets = _by_name(run)
    assert list(secrets) == ["rotated", "open", "shared", "plain"]  # both pages, in list order
    # Parsed, whole, conditions included: a wildcard can be narrowed by its condition.
    assert secrets["open"]["has_resource_policy"] is True and secrets["open"]["resource_policy"] == wildcard
    assert secrets["shared"]["resource_policy"] == other_account
    assert secrets["plain"]["has_resource_policy"] is False and secrets["plain"]["resource_policy"] is None
    assert secrets["plain"]["owning_service"] is None and secrets["plain"]["primary_region"] is None
    assert run.metadata["partial_failure"] is False and run.metadata["api_failures"] == []


def test_no_secret_value_description_or_tag_is_read(tmp_path):
    rules = _list_rules([ROTATED]) + [_policy_rule("rotated", None)]
    run = _Run(tmp_path, rules)
    assert run.evidence["results"][0]["has_resource_policy"] is False
    assert run.called == {"get_caller_identity", "list_secrets", "get_resource_policy"}
    # Secrets scheduled for deletion stay out, as list-secrets leaves them out by default.
    assert not any("IncludePlannedDeletion" in asked for *_, asked in run.requests)
    assert "not collected" not in json.dumps(run.evidence)


def test_a_denied_policy_read_is_null_and_not_the_same_as_no_policy(tmp_path):
    rules = _list_rules([ROTATED, _secret("denied"), _secret("open")]) + [
        _policy_rule("rotated", None),
        on(*POLICY, when={"SecretId": PREFIX + "denied"}, **DENIED),
        _policy_rule("open", _policy(_statement("*")))]
    run = _Run(tmp_path, rules)
    assert run.exit == 1 and run.status["code"] == "not_authorized"
    secrets = _by_name(run)
    assert secrets["denied"]["has_resource_policy"] is None and secrets["denied"]["resource_policy"] is None
    assert secrets["rotated"]["has_resource_policy"] is False
    # The secret after the unread one keeps its own policy.
    assert secrets["open"]["resource_policy"]["Statement"][0]["Principal"] == "*"
    assert secrets["rotated"]["rotation_enabled"] is True
    (failure,) = run.metadata["api_failures"]
    assert run.metadata["partial_failure"] is True
    assert failure["operation"] == "secretsmanager:GetResourcePolicy" and failure["type"] == "not_authorized"


@pytest.mark.parametrize("document", ["{not json", '"a string"'])
def test_a_policy_that_is_not_a_json_object_is_a_failure(tmp_path, document):
    rules = _list_rules([_secret("odd")]) + [_policy_rule("odd", document)]
    run = _Run(tmp_path, rules)
    assert run.exit == 1
    assert run.evidence["results"][0]["has_resource_policy"] is None
    assert "no readable policy document" in run.metadata["api_failures"][0]["message"]


def test_an_account_with_no_secrets_succeeds(tmp_path):
    run = _Run(tmp_path, _list_rules([]))
    assert run.exit == 0, run.stderr
    assert run.evidence["results"] == [] and run.metadata["partial_failure"] is False


def test_a_denied_list_still_writes_evidence(tmp_path):
    rules = [on("secretsmanager", "list_secrets", error="AccessDeniedException")]
    run = _Run(tmp_path, rules)
    assert run.exit == 1
    assert run.evidence["results"] == []
    assert [f["operation"] for f in run.metadata["api_failures"]] == ["secretsmanager:ListSecrets"]


def test_policies_larger_than_an_argument_list_are_kept(tmp_path):
    # 120 secrets at about 18 KB each is over 2 MB.
    names = [f"secret-{i}" for i in range(120)]
    big = [_statement({"AWS": f"arn:aws-us-gov:iam::222222222222:role/example-{i}"}) for i in range(120)]
    rules = _list_rules([_secret(n) for n in names]) + [
        on(*POLICY, {"ResourcePolicy": json.dumps(_policy(*big))})]
    run = _Run(tmp_path, rules)
    assert run.exit == 0, run.stderr
    assert all(len(r["resource_policy"]["Statement"]) == 120 for r in run.evidence["results"])
