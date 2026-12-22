"""aws_access_analyzer_findings reads each analyzer with the operation that supports its type.

`list-findings` supports external-access analyzers only. The fake `aws` below
refuses it for any other type, and `list-analyzers` leaves the configuration
out, as the AWS API does. Every test runs the real fetcher against it.
"""
from __future__ import annotations

import pytest
from tests.aws_cli_fake import IDENTITY_RULE, run_fetcher

pytestmark = pytest.mark.shell_only

FETCHER = "access_analyzer_findings"
PREFIX = "arn:aws-us-gov:access-analyzer:us-gov-west-1:111111111111:analyzer/"
DENIED = ("An error occurred (AccessDeniedException) when calling the {} operation: "
          "User is not authorized to perform: access-analyzer:{}")
EXTERNAL_FINDING = {
    "id": "ext-1", "status": "ACTIVE", "resource": "arn:aws-us-gov:s3:::example-bucket",
    "resourceType": "AWS::S3::Bucket", "principal": {"AWS": "222222222222"}, "isPublic": False,
}
NO_FINDINGS = {"UnusedIAMRole": 0, "UnusedIAMUserAccessKey": 0, "UnusedIAMUserPassword": 0, "UnusedPermission": 0}


def _analyzer(name: str, type_: str, status: str = "ACTIVE") -> dict:
    return {"arn": PREFIX + name, "name": name, "status": status, "type": type_}


def _unused(id_: str, type_: str, resource: str = "role/example-role") -> dict:
    return {
        "id": id_, "findingType": type_, "status": "ACTIVE",
        "resource": f"arn:aws-us-gov:iam::111111111111:{resource}",
        "resourceType": "AWS::IAM::User" if "User" in type_ else "AWS::IAM::Role",
        "resourceOwnerAccount": "111111111111", "createdAt": "2026-10-01T00:00:00+00:00",
        "updatedAt": "2026-10-02T00:00:00+00:00", "analyzedAt": "2026-12-01T00:00:00+00:00", "error": None,
    }


def _rules(analyzers, external=None, unused=None, config=None) -> list[dict]:
    """`external` and `unused` map an analyzer's name to its findings."""
    rules = [IDENTITY_RULE, {"match": ["accessanalyzer list-analyzers"], "body": analyzers}]
    for name, findings in (external or {}).items():
        rules.append({"match": ["accessanalyzer list-findings ", PREFIX + name + " "], "body": findings})
    rules.append({"match": ["accessanalyzer list-findings "], "exit": 254,
                  "error": "An error occurred (ValidationException) when calling the ListFindings operation"})
    for name, findings in (unused or {}).items():
        rules.append({"match": ["accessanalyzer list-findings-v2 ", PREFIX + name + " "], "body": findings})
    if config is not None:
        rules.append({"match": ["accessanalyzer get-analyzer "], "body": config})
    return rules


def test_unused_access_findings_and_age_are_read(tmp_path):
    findings = [
        _unused("f-role", "UnusedIAMRole"),
        _unused("f-key-1", "UnusedIAMUserAccessKey", "user/example-user"),
        _unused("f-key-2", "UnusedIAMUserAccessKey", "user/example-user"),
        _unused("f-password", "UnusedIAMUserPassword", "user/example-user"),
        _unused("f-permission", "UnusedPermission"),
    ]
    exclusions = [{"resourceTags": [{"example-tag": "example-value"}]}]
    run = run_fetcher(FETCHER, tmp_path, _rules(
        [_analyzer("ext", "ACCOUNT"), _analyzer("unused", "ACCOUNT_UNUSED_ACCESS")],
        external={"ext": [EXTERNAL_FINDING]}, unused={"unused": findings},
        config={"unusedAccessAge": 90, "analysisRule": {"exclusions": exclusions}}))
    assert run.proc.returncode == 0, run.proc.stderr

    external, unused = run.evidence["results"]
    assert external == {**_analyzer("ext", "ACCOUNT"), "findings": [EXTERNAL_FINDING],
                        "access_type": "external_access", "findings_status": "read"}
    assert unused == {
        **_analyzer("unused", "ACCOUNT_UNUSED_ACCESS"), "findings": [],
        "access_type": "unused_access", "findings_status": "read",
        "unused_access_age_days": 90, "unused_access_exclusions": exclusions,
        "unused_access_finding_counts": {"UnusedIAMRole": 1, "UnusedIAMUserAccessKey": 2,
                                         "UnusedIAMUserPassword": 1, "UnusedPermission": 1},
        "unused_access_findings": findings,
    }
    assert run.evidence["unused_access"] == {"analyzer_status": "configured", "analyzers": 1, "active_analyzers": 1}
    # One call for each analyzer: the v1 operation never runs on the unused-access analyzer.
    assert sum("list-findings " in c for c in run.calls) == 1


def test_no_unused_access_analyzer_differs_from_no_findings(tmp_path):
    none = run_fetcher(FETCHER, tmp_path / "none", _rules([_analyzer("ext", "ORGANIZATION")], external={"ext": []}))
    clean = run_fetcher(FETCHER, tmp_path / "clean", _rules(
        [_analyzer("unused", "ORGANIZATION_UNUSED_ACCESS")], unused={"unused": []}, config={"unusedAccessAge": 45}))
    assert none.proc.returncode == clean.proc.returncode == 0

    assert none.evidence["unused_access"] == {"analyzer_status": "not_configured", "analyzers": 0, "active_analyzers": 0}
    assert not none.called("get-analyzer") and not none.called("list-findings-v2")
    assert clean.evidence["unused_access"]["analyzer_status"] == "configured"
    (row,) = clean.evidence["results"]
    assert row["unused_access_findings"] == [] and row["unused_access_finding_counts"] == NO_FINDINGS
    assert row["unused_access_age_days"] == 45 and row["unused_access_exclusions"] == []


def test_no_analyzers_at_all_is_not_configured(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules([]))
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.evidence["results"] == []
    assert run.evidence["unused_access"]["analyzer_status"] == "not_configured"


def test_unlisted_analyzers_are_unknown(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, [
        IDENTITY_RULE, {"match": ["list-analyzers"], "error": DENIED.format("ListAnalyzers", "ListAnalyzers")}])
    assert run.proc.returncode == 1 and run.status["code"] == "not_authorized"
    assert run.evidence["results"] == []
    assert run.evidence["unused_access"] == {"analyzer_status": "unknown", "analyzers": None, "active_analyzers": None}


def test_denied_unused_findings_are_null_and_keep_the_external_findings(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules(
        [_analyzer("unused", "ACCOUNT_UNUSED_ACCESS"), _analyzer("ext", "ACCOUNT")],
        external={"ext": [EXTERNAL_FINDING]}))  # no rule for get-analyzer or v2: the fake denies both
    assert run.proc.returncode == 1 and run.status["code"] == "not_authorized"
    assert "get-analyzer" in run.status["error"] and "list-findings-v2" in run.status["error"]

    unused, external = run.evidence["results"]
    assert unused["findings_status"] == "read_failed"
    for field in ("age_days", "exclusions", "finding_counts", "findings"):
        assert unused[f"unused_access_{field}"] is None, field
    assert external["findings"] == [EXTERNAL_FINDING]
    assert run.evidence["unused_access"]["analyzer_status"] == "configured"


def test_denied_external_findings_say_read_failed(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules([_analyzer("ext", "ACCOUNT")]))
    assert run.proc.returncode == 1
    (row,) = run.evidence["results"]
    assert row["findings"] == [] and row["findings_status"] == "read_failed"


def test_inactive_unused_analyzer_keeps_its_age_but_reads_no_findings(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules(
        [_analyzer("unused", "ACCOUNT_UNUSED_ACCESS", status="DISABLED")], config={"unusedAccessAge": 90}))
    assert run.proc.returncode == 0, run.proc.stderr
    (row,) = run.evidence["results"]
    assert row["findings_status"] == "analyzer_not_active"
    assert row["unused_access_age_days"] == 90 and row["unused_access_findings"] is None
    assert run.evidence["unused_access"] == {"analyzer_status": "configured", "analyzers": 1, "active_analyzers": 0}


@pytest.mark.parametrize("type_, access_type", [
    ("ACCOUNT_INTERNAL_ACCESS", "internal_access"), ("ORGANIZATION_INTERNAL_ACCESS", "internal_access"),
    ("ACCOUNT_SOMETHING_NEW", "unknown")])
def test_other_analyzer_types_are_listed_not_dropped(tmp_path, type_, access_type):
    run = run_fetcher(FETCHER, tmp_path, _rules([_analyzer("other", type_)]))
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.evidence["results"] == [{**_analyzer("other", type_), "findings": [],
                                        "access_type": access_type, "findings_status": "not_collected"}]


def test_thousands_of_findings_and_an_unknown_finding_type_are_kept(tmp_path):
    """More than Linux's 128 KiB argv limit, which an org analyzer passes easily."""
    findings = [_unused(f"f-{i}", "UnusedPermission") for i in range(2500)] + [_unused("f-new", "UnusedSomethingNew")]
    run = run_fetcher(FETCHER, tmp_path, _rules(
        [_analyzer("unused", "ORGANIZATION_UNUSED_ACCESS")], unused={"unused": findings}, config={"unusedAccessAge": 90}))
    assert run.proc.returncode == 0, run.proc.stderr
    (row,) = run.evidence["results"]
    assert len(row["unused_access_findings"]) == 2501
    assert row["unused_access_finding_counts"] == {**NO_FINDINGS, "UnusedPermission": 2500, "UnusedSomethingNew": 1}


def test_every_page_of_findings_is_asked_for(tmp_path):
    """The CLI follows nextToken on its own unless a call turns that off."""
    run = run_fetcher(FETCHER, tmp_path, _rules(
        [_analyzer("unused", "ACCOUNT_UNUSED_ACCESS")], unused={"unused": []}, config={"unusedAccessAge": 90}))
    (call,) = [c for c in run.calls if "list-findings-v2" in c]
    assert "--no-paginate" not in call and "--max-items" not in call and "--max-results" not in call
