"""aws_codecommit_repositories lists every CodeCommit repository with its details.

The test runs the real fetcher against a fake AWS that answers each batch of 25
names from a table of repositories, so a test can make one repository unreadable
(its KMS key disabled), make one vanish between the list and the batch, or fail
a whole batch call.

What it holds the fetcher to: every listed repository keeps a row, an
unreadable one with null details and the error; the call count grows by one per
25 repositories, not one per repository; and "CodeCommit not in use", "no
repositories" and "the list call failed" stay apart in metadata.service_status.
"""
from __future__ import annotations

from pathlib import Path

import pytest

pytest.importorskip("boto3")

from tests import aws_parity  # noqa: E402
from tests.aws_fake import on  # noqa: E402

LIST, GET = ("codecommit", "list_repositories"), ("codecommit", "batch_get_repositories")


def _repo(name: str, kms: str = "arn:aws:kms:us-gov-west-1:111122223333:key/abc") -> dict:
    return {
        "repositoryName": name,
        "repositoryId": f"id-{name}",
        "Arn": f"arn:aws:codecommit:us-gov-west-1:111122223333:{name}",
        "accountId": "111122223333",
        "repositoryDescription": f"{name} service",
        "defaultBranch": "main",
        "cloneUrlHttp": f"https://git-codecommit.us-gov-west-1.amazonaws.com/v1/repos/{name}",
        "cloneUrlSsh": f"ssh://git-codecommit.us-gov-west-1.amazonaws.com/v1/repos/{name}",
        "kmsKeyId": kms,
        "creationDate": "2026-01-02T03:04:05+00:00",
        "lastModifiedDate": "2026-11-02T03:04:05+00:00",
    }


def _rules(names: list[str], table: dict | None = None) -> list[dict]:
    """The list, and an answer for each 25 of its names: a repository, its error, or not found."""
    table = {n: _repo(n) for n in names} if table is None else table
    rules = [on(*LIST, {"repositories": [{"repositoryName": n, "repositoryId": f"id-{n}"} for n in names]})]
    for start in range(0, len(names), 25):
        batch = names[start:start + 25]
        rules.append(on(*GET, {
            "repositories": [table[n] for n in batch if n in table and "errorCode" not in table[n]],
            "repositoriesNotFound": [n for n in batch if n not in table],
            "errors": [{"repositoryName": n, **table[n]} for n in batch if "errorCode" in table.get(n, {})],
        }, when={"repositoryNames": batch}))
    return rules


def _run(tmp_path: Path, rules: list[dict]) -> tuple[dict, dict, list[str]]:
    """The outcome, the evidence, and the operation of each request."""
    run = aws_parity.run_python("codecommit_repositories", aws_parity.case(*rules), tmp_path)
    ((name, evidence),) = run["files"].items()
    assert name == "aws_codecommit_repositories_ambient_us-gov-west-1.json"
    assert run["calls"] == len(run["requests"])  # no request is repeated
    return run, evidence, [request[1] for request in run["requests"]]


def test_every_repository_is_listed_with_its_details(tmp_path):
    r, doc, _ = _run(tmp_path, _rules(["repo-a", "repo-b"]))
    assert r["exit"] == 0, r["stderr"]
    meta = doc["metadata"]
    assert meta["account_id"] == "111122223333" and meta["region"] == "us-gov-west-1"
    assert meta["service_status"] == "enabled"
    assert meta["partial_failure"] is False and meta["api_failures"] == []
    assert [row["repository_name"] for row in doc["results"]] == ["repo-a", "repo-b"]
    a = doc["results"][0]
    assert a == {
        "repository_name": "repo-a",
        "repository_id": "id-repo-a",
        "arn": "arn:aws:codecommit:us-gov-west-1:111122223333:repo-a",
        "account_id": "111122223333",
        "description": "repo-a service",
        "default_branch": "main",
        "clone_url_http": "https://git-codecommit.us-gov-west-1.amazonaws.com/v1/repos/repo-a",
        "clone_url_ssh": "ssh://git-codecommit.us-gov-west-1.amazonaws.com/v1/repos/repo-a",
        "kms_key_id": "arn:aws:kms:us-gov-west-1:111122223333:key/abc",
        "creation_date": "2026-01-02T03:04:05+00:00",
        "last_modified_date": "2026-11-02T03:04:05+00:00",
        "error": None,
    }


def test_an_unreadable_repository_keeps_its_row_with_the_error(tmp_path):
    table = {
        "repo-a": _repo("repo-a"),
        "repo-b": {"errorCode": "EncryptionKeyDisabledException", "errorMessage": "The encryption key is disabled."},
    }
    r, doc, _ = _run(tmp_path, _rules(["repo-a", "repo-b"], table))
    assert r["exit"] == 1
    assert "could not read repo-b (EncryptionKeyDisabledException)" in r["failure"]["error"]
    rows = {row["repository_name"]: row for row in doc["results"]}
    assert rows["repo-a"]["error"] is None
    b = rows["repo-b"]
    assert b["error"] == {"type": "EncryptionKeyDisabledException", "message": "The encryption key is disabled."}
    assert b["kms_key_id"] is None and b["arn"] is None and b["default_branch"] is None
    assert doc["metadata"]["partial_failure"] is True
    (failure,) = doc["metadata"]["api_failures"]
    assert failure["operation"] == "codecommit:BatchGetRepositories"
    assert "EncryptionKeyDisabledException" in failure["message"]


def test_a_repository_deleted_after_the_list_is_marked_not_failed(tmp_path):
    r, doc, _ = _run(tmp_path, _rules(["repo-a", "gone"], {"repo-a": _repo("repo-a")}))
    assert r["exit"] == 0, r["stderr"]
    gone = doc["results"][1]
    assert gone["repository_name"] == "gone" and gone["error"]["type"] == "RepositoryDoesNotExist"
    assert doc["metadata"]["partial_failure"] is False


def test_a_failed_batch_call_keeps_a_row_for_each_of_its_repositories(tmp_path):
    denied = on(*GET, error="AccessDeniedException", message="not authorized to perform codecommit:BatchGetRepositories")
    r, doc, _ = _run(tmp_path, [denied, *_rules(["repo-a", "repo-b"])])
    assert r["exit"] == 1
    assert [row["repository_name"] for row in doc["results"]] == ["repo-a", "repo-b"]
    for row in doc["results"]:
        assert row["arn"] is None
        assert row["error"]["type"] == "not_authorized"
        assert "BatchGetRepositories" in row["error"]["message"]
    assert r["failure"]["code"] == "not_authorized"


def test_a_denied_list_is_unknown_not_an_empty_account(tmp_path):
    r, doc, calls = _run(tmp_path, [on(*LIST, error="AccessDeniedException",
                                       message="not authorized to perform codecommit:ListRepositories")])
    assert r["exit"] == 1
    assert doc["results"] == []
    assert doc["metadata"]["service_status"] == "unknown"
    assert doc["metadata"]["partial_failure"] is True
    assert doc["metadata"]["api_failures"][0]["operation"] == "codecommit:ListRepositories"
    assert doc["metadata"]["api_failures"][0]["type"] == "not_authorized"
    assert not any("batch_get_repositories" in c for c in calls)


def test_an_empty_account_and_codecommit_not_in_use_stay_apart(tmp_path):
    (tmp_path / "empty").mkdir()
    r, empty, calls = _run(tmp_path / "empty", _rules([]))
    assert r["exit"] == 0, r["stderr"]
    assert empty["results"] == [] and empty["metadata"]["service_status"] == "enabled"
    assert not any("batch_get_repositories" in c for c in calls)

    unused = [on(*LIST, error="OptInRequired", message="CreateRepository request is not allowed because there is no "
                                                       "existing repository in this AWS account or AWS Organization")]
    (tmp_path / "unused").mkdir()
    r, doc, _ = _run(tmp_path / "unused", unused)
    assert r["exit"] == 0, r["stderr"]
    assert doc["results"] == [] and doc["metadata"]["service_status"] == "not-enabled"
    assert doc["metadata"]["partial_failure"] is False


@pytest.mark.parametrize("count, batch_calls", [(1, 1), (25, 1), (26, 2), (100, 4)])
def test_details_are_read_25_repositories_per_call(tmp_path, count, batch_calls):
    names = [f"repo-{i:03d}" for i in range(count)]
    r, doc, calls = _run(tmp_path, _rules(names))
    assert r["exit"] == 0, r["stderr"]
    assert [row["repository_name"] for row in doc["results"]] == names
    assert sum("batch_get_repositories" in c for c in calls) == batch_calls
    # sts + list + the batches: constant per 25 repositories, never one per repository.
    assert len(calls) == 2 + batch_calls
