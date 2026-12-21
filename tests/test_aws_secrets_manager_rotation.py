"""aws_secrets_manager_rotation: each secret's resource policy, and no secret value.

A secret with no policy is normal. It must read differently from a secret whose
policy could not be read, so most of these tests are about that difference.
"""
from __future__ import annotations

import json
import shutil

import pytest

from tests.aws_cli_fake import IDENTITY, IDENTITY_RULE, run_fetcher

pytestmark = [pytest.mark.shell_only, pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("jq")), reason="requires bash and jq"
)]

PREFIX = f"arn:aws-us-gov:secretsmanager:us-gov-west-1:{IDENTITY['Account']}:secret:"
DENIED = ("An error occurred (AccessDeniedException) when calling the GetResourcePolicy operation: "
          "not authorized to perform: secretsmanager:GetResourcePolicy")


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
    return {"match": ["secretsmanager get-resource-policy", PREFIX + name], "body": body}


def _list_rules(*pages: list[dict]) -> list[dict]:
    """The real CLI merges every page unless the caller turns paging off."""
    return [IDENTITY_RULE,
            {"match": ["secretsmanager list-secrets", "--no-paginate"], "body": pages[0]},
            {"match": ["secretsmanager list-secrets", "--max-items"], "body": pages[0]},
            {"match": ["secretsmanager list-secrets"], "body": [s for page in pages for s in page]}]


ROTATED = _secret("rotated", RotationEnabled=True, RotationRules={"AutomaticallyAfterDays": 30},
                  LastRotatedDate="2026-12-01T05:00:00-07:00", KmsKeyId="alias/example-key",
                  OwningService="rds", PrimaryRegion="us-gov-west-1")


def _by_name(run) -> dict:
    return {r["name"]: r for r in run.evidence["results"]}


def test_each_policy_shows_who_can_read_the_secret(tmp_path):
    wildcard = _policy(_statement("*", Condition={"StringEquals": {"aws:PrincipalOrgID": "o-example"}}))
    other_account = _policy(_statement({"AWS": ["arn:aws-us-gov:iam::222222222222:root", "333333333333"]}))
    rules = _list_rules([ROTATED, _secret("open")], [_secret("shared"), _secret("plain")]) + [
        _policy_rule("rotated", None), _policy_rule("open", wildcard),
        _policy_rule("shared", other_account), _policy_rule("plain", None)]
    run = run_fetcher("secrets_manager_rotation", tmp_path, rules)
    assert run.proc.returncode == 0, run.proc.stderr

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
    run = run_fetcher("secrets_manager_rotation", tmp_path, rules)
    assert run.evidence["results"][0]["has_resource_policy"] is False
    assert {c.split()[1] for c in run.calls} == {"get-caller-identity", "list-secrets", "get-resource-policy"}
    # Secrets scheduled for deletion stay out, as list-secrets leaves them out by default.
    assert not run.called("--include-planned-deletion")
    assert "not collected" not in json.dumps(run.evidence)


def test_a_denied_policy_read_is_null_and_not_the_same_as_no_policy(tmp_path):
    rules = _list_rules([ROTATED, _secret("denied"), _secret("open")]) + [
        _policy_rule("rotated", None),
        {"match": ["get-resource-policy", PREFIX + "denied"], "error": DENIED},
        _policy_rule("open", _policy(_statement("*")))]
    run = run_fetcher("secrets_manager_rotation", tmp_path, rules)
    assert run.proc.returncode == 1 and run.status["code"] == "not_authorized"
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
    run = run_fetcher("secrets_manager_rotation", tmp_path, rules)
    assert run.proc.returncode == 1
    assert run.evidence["results"][0]["has_resource_policy"] is None
    assert "no readable policy document" in run.metadata["api_failures"][0]["message"]


def test_an_account_with_no_secrets_succeeds(tmp_path):
    run = run_fetcher("secrets_manager_rotation", tmp_path, _list_rules([]))
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.evidence["results"] == [] and run.metadata["partial_failure"] is False


def test_a_denied_list_still_writes_evidence(tmp_path):
    rules = [IDENTITY_RULE, {"match": ["list-secrets"], "error": DENIED.replace("GetResourcePolicy", "ListSecrets")}]
    run = run_fetcher("secrets_manager_rotation", tmp_path, rules)
    assert run.proc.returncode == 1
    assert run.evidence["results"] == []
    assert [f["operation"] for f in run.metadata["api_failures"]] == ["secretsmanager:ListSecrets"]


def test_policies_larger_than_an_argument_list_are_kept(tmp_path):
    # Policies go through files: 120 secrets at about 18 KB each is over 2 MB.
    names = [f"secret-{i}" for i in range(120)]
    big = [_statement({"AWS": f"arn:aws-us-gov:iam::222222222222:role/example-{i}"}) for i in range(120)]
    rules = _list_rules([_secret(n) for n in names]) + [
        {"match": ["get-resource-policy"], "body": {"ResourcePolicy": json.dumps(_policy(*big))}}]
    run = run_fetcher("secrets_manager_rotation", tmp_path, rules)
    assert run.proc.returncode == 0, run.proc.stderr
    assert all(len(r["resource_policy"]["Statement"]) == 120 for r in run.evidence["results"])
