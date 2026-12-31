"""The shared code of the Python AWS fetchers, where the parity cases do not reach."""
from __future__ import annotations

import importlib
import json
import re
import sys
import tomllib
from datetime import datetime, timezone
from pathlib import Path

import botocore.client
import pytest
import yaml
from packaging.requirements import Requirement

from tests.aws_fake import FakeAws, on

SHARED = Path(__file__).resolve().parent.parent / "fetchers" / "aws" / "_shared"


@pytest.fixture
def aws(monkeypatch, tmp_path):
    for name in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_REGION", "AWS_DEFAULT_REGION"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "credentials"))
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path / "evidence"))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
    monkeypatch.syspath_prepend(str(SHARED))
    module = importlib.import_module("aws_common")
    monkeypatch.setattr(module, "dotenv_path", lambda: None)
    yield module
    sys.modules.pop("aws_common", None)


def fake(monkeypatch, *rules: dict) -> FakeAws:
    api = FakeAws(list(rules))
    monkeypatch.setattr(botocore.client.BaseClient, "_make_api_call", lambda c, n, p: api.answer(c, n, p))
    return api


def evidence(tmp_path: Path) -> tuple[str, dict]:
    (path,) = (tmp_path / "evidence").iterdir()
    return path.name, json.loads(path.read_text())


def status(tmp_path: Path) -> dict:
    return json.loads((tmp_path / "status.json").read_text())


def test_the_targets_region_wins_over_an_ambient_aws_region(aws, monkeypatch, tmp_path):
    api = fake(monkeypatch)
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-gov-west-1")
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    aws.run_fetcher("aws_x", lambda run: run.call("sqs", "list_queues"), results=[])
    assert [c[2] for c in api.calls if c[0] == "sqs"] == ["us-gov-west-1"]


def test_aws_region_alone_still_selects_the_region(aws, monkeypatch, tmp_path):
    api = fake(monkeypatch)
    monkeypatch.setenv("AWS_REGION", "us-east-2")
    aws.run_fetcher("aws_x", lambda run: run.call("sqs", "list_queues"), results=[])
    assert [c[2] for c in api.calls if c[0] == "sqs"] == ["us-east-2"]


def test_the_profile_names_the_file_and_signs_the_calls(aws, monkeypatch, tmp_path):
    (tmp_path / "config").write_text("[profile prod/east]\nregion = eu-west-1\n")
    api = fake(monkeypatch)
    monkeypatch.setenv("AWS_PROFILE", "prod/east")
    assert aws.run_fetcher("aws_x", lambda run: None, results=[]) == 0
    name, body = evidence(tmp_path)
    # The profile's own region is used but, as before, is not written down as the target's.
    assert name == "aws_x_prod_east.json"
    assert (body["metadata"]["profile"], body["metadata"]["region"]) == ("prod/east", "")
    assert api.calls[0][:2] == ["sts", "get_caller_identity"]


def test_an_unknown_profile_leaves_evidence_and_a_reason(aws, monkeypatch, tmp_path):
    monkeypatch.setenv("AWS_PROFILE", "gone")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    assert aws.run_fetcher("aws_x", lambda run: run.call("sqs", "list_queues"), results=[]) == 1
    assert evidence(tmp_path)[1]["metadata"]["account_id"] == "unknown"
    assert "gone" in status(tmp_path)["error"]


def test_a_missing_boto3_says_how_to_install_it(aws, monkeypatch, tmp_path):
    monkeypatch.setattr(aws.importlib.util, "find_spec", lambda name: None)
    assert aws.run_fetcher("aws_x", lambda run: None, results=[]) == 1
    assert status(tmp_path)["code"] == "bad_config"
    assert ".[aws]" in status(tmp_path)["error"]


def test_a_fault_in_the_fetcher_is_an_internal_error_with_evidence(aws, monkeypatch, tmp_path):
    fake(monkeypatch)

    def collect(run):
        run.results.append("read before the fault")
        raise KeyError("secret-looking text")

    assert aws.run_fetcher("aws_x", collect, results=[]) == 1
    assert evidence(tmp_path)[1]["results"] == ["read before the fault"]
    assert status(tmp_path) == {
        "code": "internal_error", "error": "the evidence could not be built from the AWS responses: KeyError"}


def test_a_failed_page_fails_the_whole_list(aws, monkeypatch, tmp_path):
    fake(monkeypatch, on("iam", "list_users", {"Users": []}, error="Throttling", on_page=1))
    seen = []
    assert aws.run_fetcher("aws_x", lambda run: seen.append(run.call("iam", "list_users")), results=[]) == 1
    assert seen == [None]
    assert status(tmp_path)["code"] == "rate_limited"


@pytest.mark.parametrize("error, message, unavailable", [
    ("SubscriptionRequiredException", "x", True), ("InvalidAccessException", "not subscribed", True),
    ("AWSOrganizationsNotInUseException", "x", True), ("AccessDeniedException", "not authorized", False),
    ("ThrottlingException", "Rate exceeded", False)])
def test_a_service_not_in_use_is_told_from_a_failure(aws, monkeypatch, tmp_path, error, message, unavailable):
    fake(monkeypatch, on("guardduty", "list_detectors", error=error, message=message))
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    seen = []

    def collect(run):
        run.call("guardduty", "list_detectors", label=False)
        seen.append(run.service_unavailable)
        run.call("sts", "get_caller_identity")
        seen.append(run.service_unavailable)

    assert aws.run_fetcher("aws_x", collect, results=[]) == 0
    assert seen == [unavailable, False]


def test_values_read_as_the_cli_prints_them(aws):
    when = datetime(2026, 1, 2, 3, 4, 5, 678000, tzinfo=timezone.utc)
    assert aws.plain({"a": [when, b"\x00\xff", 1, None, True]}) == {
        "a": ["2026-01-02T03:04:05.678000+00:00", "AP8=", 1, None, True]}


def test_failure_codes_match_aws_sh(aws):
    """Both classifiers exist until the last bash fetcher is ported. They hold the same
    patterns, under the same code and in the same order: one more here is a changed code."""
    text = (SHARED / "aws.sh").read_text()
    body = text[text.index("aws_classify_code() {"):text.index("aws_report_target_misconfigured() {")]
    bash = list(zip(re.findall(r"printf '(\w+)'\n", body), re.findall(r"grep -qiE '([^']+)'", body)))
    assert [code for code, _ in bash] == [code for code, _ in aws._CODES]
    for (code, theirs), (_, ours) in zip(bash, aws._CODES):
        bash_patterns, python_patterns = (
            {p.replace("[Tt]", "t") for p in re.split(r"\|(?![^(]*\))", patterns)} for patterns in (theirs, ours))
        assert python_patterns == bash_patterns, code


@pytest.mark.parametrize("text", ['Read timeout on endpoint URL: "https://x/"', 'Connect timeout on endpoint URL: "https://x/"'])
def test_a_timeout_is_an_unreachable_target(aws, text):
    assert aws.classify([text]) == "target_unreachable"


def test_failed_calls_are_evidence_for_fetchers_that_keep_them(aws, monkeypatch, tmp_path):
    fake(monkeypatch, on("rds", "describe_db_instances", error="AccessDenied"),
         on("config", "describe_config_rules", error="ThrottlingException", message="Rate exceeded"))
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")

    def collect(run):
        run.call("rds", "describe_db_instances")
        run.call("config", "describe_config_rules", label=False, named="config:Rules")
        run.fail("rules unread")
        run.call("sts", "get_caller_identity")
        run.fail("page repeated", operation="rds:Page")
        run.evidence = {"metadata": {**run.metadata, **run.failed_calls()}, "summary": {}, "results": []}

    assert aws.run_fetcher("aws_x", collect, results=[]) == 1
    body = evidence(tmp_path)[1]
    assert list(body) == ["metadata", "summary", "results"]
    assert body["metadata"]["partial_failure"] is True
    assert [(f["operation"], f["type"]) for f in body["metadata"]["api_failures"]] == [
        ("rds:DescribeDBInstances", "not_authorized"), ("config:Rules", "rate_limited"), ("rds:Page", "partial_failure")]
    assert "DescribeDBInstances" in body["metadata"]["api_failures"][0]["message"]
    assert body["metadata"]["api_failures"][2]["message"] == "page repeated"


@pytest.mark.parametrize("keep", [False, True])
def test_a_stopped_run_gives_its_reason(aws, monkeypatch, tmp_path, keep):
    fake(monkeypatch)

    def collect(run):
        raise aws.Stop("LOOKBACK must be a whole number, got 'x'", keep_evidence=keep)

    assert aws.run_fetcher("aws_x", collect, results=[]) == 1
    assert (tmp_path / "evidence").exists() is keep
    assert status(tmp_path) == {"code": "bad_config", "error": "LOOKBACK must be a whole number, got 'x'"}


def test_a_setting_is_checked_before_any_aws_call(aws, monkeypatch, tmp_path):
    api = fake(monkeypatch)

    def check():
        raise aws.Stop("IAM_ROLE is not set")

    assert aws.run_fetcher("aws_x", lambda run: None, results=[], check=check) == 1
    assert (api.calls, (tmp_path / "evidence").exists()) == ([], False)
    assert status(tmp_path) == {"code": "bad_config", "error": "IAM_ROLE is not set"}


def test_a_default_region_can_depend_on_the_env_file(aws, monkeypatch):
    seen, loaded = [], []
    fake(monkeypatch)
    monkeypatch.setattr(aws, "dotenv_path", lambda: ".env")
    monkeypatch.setattr(aws, "load_dotenv", loaded.append)
    aws.run_fetcher("aws_x", lambda run: seen.append(run.region), results=[],
                    default_region=lambda: "us-gov-west-1" if loaded else "too early")
    assert seen == ["us-gov-west-1"]


KEYS = ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN")


@pytest.mark.parametrize("ambient, in_file, signer", [
    ({"AWS_PROFILE": "audit", "AWS_DEFAULT_PROFILE": "other"}, "", "AUDIT"),
    ({"AWS_PROFILE": "audit"}, "AWS_DEFAULT_PROFILE=other\n", "AUDIT"),
    ({"AWS_DEFAULT_PROFILE": "other"}, "", "OTHER"),
])
def test_aws_profile_wins_over_aws_default_profile(aws, monkeypatch, tmp_path, ambient, in_file, signer):
    """botocore reads the two in the other order. A parity case cannot show this:
    the fake `aws` picks its profile through boto3 as well."""
    monkeypatch.delenv("PYTHON_DOTENV_DISABLED", raising=False)
    for name in KEYS:
        monkeypatch.delenv(name, raising=False)
    (tmp_path / "config").write_text("".join(
        f"[profile {name}]\naws_access_key_id = {name.upper()}\naws_secret_access_key = x\n" for name in ("audit", "other")))
    (tmp_path / ".env").write_text(in_file)
    signers = []

    def answer(client, name, params):
        signers.append(client._request_signer._credentials.access_key)
        return {}

    monkeypatch.setattr(botocore.client.BaseClient, "_make_api_call", answer)
    monkeypatch.setattr(aws, "dotenv_path", lambda: tmp_path / ".env")
    monkeypatch.setenv("AWS_DEFAULT_PROFILE", "")  # so that monkeypatch also removes what .env sets
    monkeypatch.delenv("AWS_DEFAULT_PROFILE")
    for name, value in ambient.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    aws.run_fetcher("aws_x", lambda run: run.call("sqs", "list_queues"), results=[])
    assert signers and set(signers) == {signer}


@pytest.mark.parametrize("ambient, in_file, kept", [
    ({"AWS_PROFILE": "audit"}, {}, False),
    ({}, {}, True),
    ({}, {"AWS_PROFILE": "audit"}, True),
    ({"AWS_PROFILE": ""}, {}, True),
])
def test_the_env_file_does_not_bring_back_keys_a_profile_replaced(aws, monkeypatch, tmp_path, ambient, in_file, kept):
    monkeypatch.delenv("PYTHON_DOTENV_DISABLED", raising=False)
    for name in KEYS:
        monkeypatch.delenv(name, raising=False)
    for name, value in ambient.items():
        monkeypatch.setenv(name, value)
    path = tmp_path / ".env"
    path.write_text("".join(f"{k}={v}\n" for k, v in {**dict.fromkeys(KEYS, "from-file"), "OTHER": "x", **in_file}.items()))
    with monkeypatch.context() as patch:
        patch.setattr(aws.os, "environ", dict(aws.os.environ))
        aws.load_env_file(path)
        found = {name: aws.os.environ.get(name) for name in (*KEYS, "OTHER")}
    assert found == {**dict.fromkeys(KEYS, "from-file" if kept else None), "OTHER": "x"}


def test_keys_already_in_the_environment_stay_beside_a_profile(aws, monkeypatch, tmp_path):
    monkeypatch.delenv("PYTHON_DOTENV_DISABLED", raising=False)
    monkeypatch.setenv("AWS_PROFILE", "audit")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "ambient")
    (tmp_path / ".env").write_text("AWS_ACCESS_KEY_ID=from-file\n")
    aws.load_env_file(tmp_path / ".env")
    assert aws.os.environ["AWS_ACCESS_KEY_ID"] == "ambient"


def test_the_static_keys_are_the_ones_the_runner_removes(aws):
    category = yaml.safe_load((SHARED.parents[1] / "_categories" / "aws.yaml").read_text())
    assert list(aws._STATIC_KEYS) == category["auth"]["credential_env"]


def test_ci_runs_the_aws_tests():
    """The `test` job installs only dev and tui. Without boto3 there, no parity case runs."""
    extras = tomllib.loads((SHARED.parents[2] / "pyproject.toml").read_text())["project"]["optional-dependencies"]
    assert set(extras["aws"]) <= set(extras["dev"])


def test_a_call_without_a_region_is_named_as_iam_names_it(aws, monkeypatch, tmp_path):
    seen = []

    def collect(run):
        run.call("kms", "list_keys")
        seen.extend(f["operation"] for f in run.failed_calls()["api_failures"])

    fake(monkeypatch)
    assert aws.run_fetcher("aws_x", collect, results=[]) == 1
    assert seen == ["kms:ListKeys"]


def test_an_unusable_answer_is_named_after_its_call(aws, monkeypatch, tmp_path):
    seen = []

    def collect(run):
        run.call("kms", "list_keys")
        run.fail("list-keys returned no list")
        seen.extend(f["operation"] for f in run.failed_calls()["api_failures"])

    fake(monkeypatch, on("kms", "list_keys", {}))
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    assert aws.run_fetcher("aws_x", collect, results=[]) == 1
    assert seen == ["kms:ListKeys"]


@pytest.mark.parametrize("text, seconds", [
    ("2026-01-02T03:04:05Z", 1767323045), ("2026-01-02T03:04:05.678000+00:00", 1767323045),
    ("2026-01-02T05:04:05+0200", 1767323045), ("2026-01-02T03:04:05", 1767323045),
    ("2026-13-02T03:04:05Z", None), ("never", None), ("", None), (None, None)])
def test_epoch(aws, text, seconds):
    assert aws.epoch(text) == seconds


def test_the_install_can_use_an_aws_login_session():
    """boto3 needs botocore's crt extra to read a profile signed in with `aws login`."""
    root = SHARED.parents[2]
    extras = tomllib.loads((root / "pyproject.toml").read_text())["project"]["optional-dependencies"]
    installs = {"aws": extras["aws"], "all": extras["all"],
                "requirements.txt": [line for line in (root / "requirements.txt").read_text().splitlines()
                                     if line.startswith("botocore")]}
    for name, lines in installs.items():
        found = [Requirement(line) for line in lines if line.startswith("botocore")]
        assert [r.extras for r in found] == [{"crt"}], name


@pytest.mark.parametrize("value, masked", [
    ("00000000-0000-4000-8000-00000000abcd", "#" * 32 + "abcd"),
    ("0123456789abcdef", "#" * 12 + "cdef"),
    # Four characters would be a large part of a shorter one.
    ("0123456789abcde", "#" * 15),
    ("example", "#" * 7),
    ("", ""),
    # A wildcard accepts more than one ID, so it must not look like a masked character.
    ("*", "*"),
    ("acme-*", "#####*"),
    ("acme-1", "######"),
    ("0123*5678?abcdef", "####*####?##cdef"),
    # IAM reads a number without quotation marks as text.
    (123456789012, "#" * 12),
    ([123456789012, "example"], ["#" * 12, "#" * 7]),
    (True, True),
    (["0123456789abcdef", "example"], ["#" * 12 + "cdef", "#" * 7]),
])
def test_an_external_id_shows_at_most_its_last_four_characters(aws, value, masked):
    assert aws.mask_external_id(value) == masked


def test_only_the_external_id_of_a_policy_is_masked(aws):
    policy = {"Statement": [
        {"Sid": "one", "Principal": {"AWS": "arn:aws:iam::111111111111:root"}, "Condition": {
            "StringLike": {"STS:externalid": "0123456789abcdef", "aws:PrincipalOrgID": "o-example"},
            "Null": {"sts:ExternalId": "false"}}},
        {"Sid": "two", "Action": "sts:AssumeRole"}]}
    before = json.dumps(policy)
    assert aws.mask_external_ids({"TrustPolicy": policy, "PermissionsBoundary": None}) == {
        "TrustPolicy": {"Statement": [
            {"Sid": "one", "Principal": {"AWS": "arn:aws:iam::111111111111:root"}, "Condition": {
                "StringLike": {"STS:externalid": "#" * 12 + "cdef", "aws:PrincipalOrgID": "o-example"},
                "Null": {"sts:ExternalId": "false"}}},
            {"Sid": "two", "Action": "sts:AssumeRole"}]},
        "PermissionsBoundary": None}
    assert json.dumps(policy) == before, "the policy that was passed in does not change"


def test_a_list_that_was_not_read_is_not_an_empty_one(aws):
    assert aws.listed({"Vpcs": [1]}, "Vpcs") == [1]
    assert aws.listed({}, "Vpcs") == []
    assert aws.listed(None, "Vpcs") is None


@pytest.mark.parametrize("lists, expected", [
    (([1], [2]), [1, 2]), (([], []), []), (([1], None), [1]), (([], None), None), ((None, None), None)])
def test_a_list_from_two_calls_is_null_when_nothing_was_read_and_one_failed(aws, lists, expected):
    assert aws.joined(*lists) == expected
