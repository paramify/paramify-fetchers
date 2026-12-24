"""The shared code of the Python AWS fetchers, where the parity cases do not reach."""
from __future__ import annotations

import importlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

pytest.importorskip("boto3")

import botocore.client  # noqa: E402

from tests.aws_fake import FakeAws, on  # noqa: E402

SHARED = Path(__file__).resolve().parent.parent / "fetchers" / "aws" / "_shared"


@pytest.fixture
def aws(monkeypatch, tmp_path):
    for name in ("AWS_PROFILE", "AWS_REGION", "AWS_DEFAULT_REGION"):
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
    """Both classifiers exist until the last bash fetcher is ported. Every pattern of
    aws.sh is in the Python one, under the same code and in the same order."""
    text = (SHARED / "aws.sh").read_text()
    body = text[text.index("aws_classify_code() {"):text.index("aws_report_target_misconfigured() {")]
    bash = list(zip(re.findall(r"printf '(\w+)'\n", body), re.findall(r"grep -qiE '([^']+)'", body)))
    assert [code for code, _ in bash] == [code for code, _ in aws._CODES]
    for (code, theirs), (_, ours) in zip(bash, aws._CODES):
        missing = {p.replace("[Tt]", "t") for p in re.split(r"\|(?![^(]*\))", theirs)} - set(re.split(r"\|(?![^(]*\))", ours))
        assert not missing, f"{code}: {missing}"
