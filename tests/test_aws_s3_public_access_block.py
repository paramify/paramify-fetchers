"""aws_s3_public_access_block makes a deliberate public bucket an explicit exception.

This came out of an audit where account-level Block Public Access had been
turned off to host a public site from S3, and nobody found out until a GuardDuty
finding review. So the test holds the fetcher to the three distinctions that
turn "it's off" into usable evidence: no BPA configuration at all is not the
same as having its flags set to false; no bucket policy at all is not-public
rather than unknown; and a policy status that could not be read is unknown and
counted apart, because a lookup that failed is not a bucket that passed.
"""
from __future__ import annotations

import shutil

import pytest

from tests.aws_cli_fake import IDENTITY, IDENTITY_RULE, run_fetcher

pytestmark = [pytest.mark.shell_only, pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("jq")), reason="requires bash and jq"
)]

FETCHER = "s3_public_access_block"
ACCOUNT = IDENTITY["Account"]
NO_ACCOUNT_BPA = ("An error occurred (NoSuchPublicAccessBlockConfiguration) when calling the "
                  "GetPublicAccessBlock operation: The public access block configuration was not found")
NO_BUCKET_BPA = ("An error occurred (NoSuchPublicAccessBlockConfiguration) when calling the "
                 "GetPublicAccessBlock operation: The public access block configuration was not found")
NO_POLICY = ("An error occurred (NoSuchBucketPolicy) when calling the GetBucketPolicyStatus "
             "operation: The bucket policy does not exist")
DENIED_POLICY = ("An error occurred (AccessDenied) when calling the GetBucketPolicyStatus "
                 "operation: Access Denied")

ALL_ON = {"BlockPublicAcls": True, "IgnorePublicAcls": True,
          "BlockPublicPolicy": True, "RestrictPublicBuckets": True}
ALL_OFF = {"BlockPublicAcls": False, "IgnorePublicAcls": False,
           "BlockPublicPolicy": False, "RestrictPublicBuckets": False}


def _run(tmp_path, buckets, *, account_bpa=ALL_ON, env=None):
    """buckets: {name: {"bpa": dict|None, "public": bool|"denied"}}."""
    rules = [IDENTITY_RULE]
    if account_bpa is None:
        rules.append({"match": [f"s3control get-public-access-block --account-id {ACCOUNT}"],
                      "error": NO_ACCOUNT_BPA})
    else:
        rules.append({"match": [f"s3control get-public-access-block --account-id {ACCOUNT}"],
                      "body": {"PublicAccessBlockConfiguration": account_bpa}})
    rules.append({"match": ["s3api list-buckets"],
                  "body": {"Buckets": [{"Name": n} for n in buckets]}})
    for name, spec in buckets.items():
        if spec.get("bpa") is None:
            rules.append({"match": [f"s3api get-public-access-block --bucket {name}"], "error": NO_BUCKET_BPA})
        else:
            rules.append({"match": [f"s3api get-public-access-block --bucket {name}"],
                          "body": {"PublicAccessBlockConfiguration": spec["bpa"]}})
        public = spec.get("public", False)
        if public == "denied":
            rules.append({"match": [f"s3api get-bucket-policy-status --bucket {name}"], "error": DENIED_POLICY})
        elif public == "no-policy":
            rules.append({"match": [f"s3api get-bucket-policy-status --bucket {name}"], "error": NO_POLICY})
        else:
            rules.append({"match": [f"s3api get-bucket-policy-status --bucket {name}"],
                          "body": {"PolicyStatus": {"IsPublic": public}}})
    return run_fetcher(FETCHER, tmp_path, rules, env=env)


def test_account_blocking_on_and_no_public_bucket(tmp_path):
    run = _run(tmp_path, {"example-logs": {"bpa": ALL_ON, "public": False}})
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.evidence["account_bpa"] == {
        "block_public_acls": True, "ignore_public_acls": True,
        "block_public_policy": True, "restrict_public_buckets": True}
    assert run.summary["account_bpa_configured"] is True
    assert run.summary["account_bpa_full"] is True
    assert run.summary["public_buckets"] == 0 and run.summary["public_not_allowlisted"] == 0
    assert run.evidence["results"][0]["status"] == "not-public"
    assert run.path.name == "aws_s3_public_access_block_ambient.json", \
        "bucket naming is global, so the file is per profile and carries no region"


def test_account_blocking_never_configured_is_a_fact_not_a_failure(tmp_path):
    """This is the case the fetcher exists for: BPA switched off to host a public site."""
    run = _run(tmp_path, {"example-public-site": {"bpa": ALL_OFF, "public": True}}, account_bpa=None)
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.evidence["account_bpa"] is None
    assert run.summary["account_bpa_configured"] is False
    assert run.summary["account_bpa_full"] is False
    assert run.metadata["partial_failure"] is False
    assert run.summary["public_buckets"] == 1
    assert run.summary["public_not_allowlisted_buckets"] == ["example-public-site"]


def test_an_allowlisted_public_bucket_is_still_reported_but_leaves_the_count(tmp_path):
    run = _run(tmp_path,
               {"example-public-site": {"bpa": ALL_OFF, "public": True},
                "example-leak": {"bpa": ALL_OFF, "public": True}},
               account_bpa=None,
               env={"S3_PUBLIC_BUCKET_ALLOWLIST": " example-public-site "})
    assert run.proc.returncode == 0, run.proc.stderr
    rows = {r["name"]: r for r in run.evidence["results"]}
    assert rows["example-public-site"]["allowlisted"] is True
    assert rows["example-public-site"]["status"] == "public", "still reported as public"
    assert run.summary["public_buckets"] == 2
    assert run.summary["public_not_allowlisted"] == 1
    assert run.summary["public_not_allowlisted_buckets"] == ["example-leak"]
    assert run.summary["allowlisted_buckets"] == ["example-public-site"]


def test_no_bpa_configuration_is_not_the_same_as_flags_set_to_false(tmp_path):
    run = _run(tmp_path, {"example-unset": {"bpa": None, "public": False},
                          "example-off": {"bpa": ALL_OFF, "public": False}})
    assert run.proc.returncode == 0, run.proc.stderr
    rows = {r["name"]: r for r in run.evidence["results"]}
    assert rows["example-unset"]["bucket_bpa"] is None
    assert rows["example-unset"]["bucket_bpa_configured"] is False
    assert rows["example-off"]["bucket_bpa_configured"] is True
    assert rows["example-off"]["bucket_bpa"]["block_public_acls"] is False
    assert run.summary["buckets_without_full_bpa"] == 2
    assert run.metadata["partial_failure"] is False


def test_a_bucket_with_no_policy_is_not_public_rather_than_unknown(tmp_path):
    run = _run(tmp_path, {"example-logs": {"bpa": ALL_ON, "public": "no-policy"}})
    assert run.proc.returncode == 0, run.proc.stderr
    (row,) = run.evidence["results"]
    assert row["policy_is_public"] is False and row["status"] == "not-public"
    assert run.summary["buckets_unreadable"] == 0
    assert run.metadata["partial_failure"] is False


def test_an_unreadable_policy_status_is_unknown_and_counted_apart(tmp_path):
    run = _run(tmp_path, {"example-open": {"bpa": ALL_ON, "public": "denied"},
                          "example-fine": {"bpa": ALL_ON, "public": False}})
    assert run.proc.returncode == 1
    rows = {r["name"]: r for r in run.evidence["results"]}
    assert rows["example-open"]["policy_is_public"] is None
    assert rows["example-open"]["status"] == "unknown"
    assert run.summary["buckets_unreadable"] == 1
    assert run.summary["buckets_unreadable_names"] == ["example-open"]
    assert run.summary["public_not_allowlisted"] == 0, \
        "an unreadable bucket is not counted as public; buckets_unreadable is what catches it"
    assert run.status["code"] == "not_authorized"


def test_a_denied_account_level_call_fails_the_run(tmp_path):
    rules = [IDENTITY_RULE,
             {"match": ["s3control get-public-access-block"],
              "error": "An error occurred (AccessDenied) when calling the GetPublicAccessBlock "
                       "operation: Access Denied"},
             {"match": ["s3api list-buckets"], "body": {"Buckets": []}}]
    run = run_fetcher(FETCHER, tmp_path, rules)
    assert run.proc.returncode == 1
    assert run.evidence["account_bpa"] is None
    assert run.summary["account_bpa_configured"] is False
    assert run.metadata["api_failures"][0]["operation"] == "s3control:GetPublicAccessBlock"
    assert run.status["code"] == "not_authorized"


def test_a_denied_list_buckets_fails_rather_than_reporting_an_empty_account(tmp_path):
    rules = [IDENTITY_RULE,
             {"match": ["s3control get-public-access-block"],
              "body": {"PublicAccessBlockConfiguration": ALL_ON}},
             {"match": ["s3api list-buckets"],
              "error": "An error occurred (AccessDenied) when calling the ListBuckets operation: "
                       "Access Denied"}]
    run = run_fetcher(FETCHER, tmp_path, rules)
    assert run.proc.returncode == 1
    assert run.evidence["results"] == [] and run.summary["buckets"] == 0
    assert run.metadata["api_failures"][0]["operation"] == "s3:ListAllMyBuckets"


def test_an_account_with_no_buckets_is_empty_not_failed(tmp_path):
    run = _run(tmp_path, {})
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.evidence["results"] == [] and run.summary["buckets"] == 0
    assert run.summary["account_bpa_full"] is True
    assert not run.called("get-bucket-policy-status")


def test_partial_account_flags_are_not_full_blocking(tmp_path):
    partial = dict(ALL_ON) | {"RestrictPublicBuckets": False}
    run = _run(tmp_path, {"example-logs": {"bpa": ALL_ON, "public": False}}, account_bpa=partial)
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.summary["account_bpa_configured"] is True
    assert run.summary["account_bpa_full"] is False


def test_summary_fields_match_the_instructions(tmp_path, assert_summary_documented):
    run = _run(tmp_path,
               {"example-public-site": {"bpa": ALL_OFF, "public": True},
                "example-open": {"bpa": ALL_ON, "public": "denied"}},
               account_bpa=None, env={"S3_PUBLIC_BUCKET_ALLOWLIST": "example-public-site"})
    assert_summary_documented("aws/s3_public_access_block", run.summary)
