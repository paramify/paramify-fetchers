"""aws_codecommit_repositories lists every CodeCommit repository with its details.

The test runs the real fetcher against a fake `aws` on PATH. The fake answers
list-repositories with the names already shaped the way --query asks, and builds
each batch-get-repositories response from a table of repositories, so a test
can make one repository unreadable (its KMS key disabled), make one vanish
between the list and the batch, or fail a whole batch call.

What it holds the fetcher to: every listed repository keeps a row, an
unreadable one with null details and the error; the call count grows by one per
25 repositories, not one per repository; and "CodeCommit not in use", "no
repositories" and "the list call failed" stay apart in metadata.service_status.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
FETCHER = REPO_ROOT / "fetchers" / "aws" / "codecommit_repositories" / "fetcher.sh"

pytestmark = [pytest.mark.shell_only, pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("jq")), reason="requires bash and jq"
)]

# responses: "sts get-caller-identity" -> body; "codecommit list-repositories" ->
# body, or {"error": "<stderr>"}; "repositories" -> name -> metadata, or
# {"errorCode": ..., "errorMessage": ...}; a name missing from it is not found.
# "fail_batch_with" makes every batch-get-repositories call fail with that stderr.
FAKE_AWS = r"""#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
with open(os.environ["FAKE_AWS_LOG"], "a") as f:
    f.write(" ".join(args) + "\n")
key = " ".join(args[:2])
responses = json.load(open(os.environ["FAKE_AWS_RESPONSES"]))

def fail(msg):
    sys.stderr.write(msg + "\n")
    sys.exit(254)

if key == "codecommit batch-get-repositories":
    if "fail_batch_with" in responses:
        fail(responses["fail_batch_with"])
    names = args[args.index("--repository-names") + 1:]
    names = names[:next((i for i, a in enumerate(names) if a.startswith("--")), len(names))]
    assert len(names) <= 25, names
    table = responses["repositories"]
    out = {"repositories": [], "repositoriesNotFound": [], "errors": []}
    for n in names:
        if n not in table:
            out["repositoriesNotFound"].append(n)
        elif "errorCode" in table[n]:
            out["errors"].append({"repositoryName": n, **table[n]})
        else:
            out["repositories"].append(table[n])
    print(json.dumps(out))
    sys.exit(0)
body = responses.get(key)
if body is None:
    fail("An error occurred (AccessDeniedException): not authorized to perform " + key)
if isinstance(body, dict) and "error" in body:
    fail(body["error"])
print(json.dumps(body))
"""

IDENTITY = {"Account": "111122223333", "Arn": "arn:aws:iam::111122223333:role/test"}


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
        "creationDate": "2026-01-02T03:04:05Z",
        "lastModifiedDate": "2026-11-02T03:04:05Z",
    }


def _responses(names: list[str], table: dict | None = None) -> dict:
    return {
        "sts get-caller-identity": IDENTITY,
        "codecommit list-repositories": names,
        "repositories": table if table is not None else {n: _repo(n) for n in names},
    }


def _run(tmp_path: Path, responses: dict) -> tuple[subprocess.CompletedProcess, dict, list[str]]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    exe = bin_dir / "aws"
    exe.write_text(FAKE_AWS)
    exe.chmod(0o755)
    resp_file = tmp_path / "responses.json"
    resp_file.write_text(json.dumps(responses))
    log = tmp_path / "aws_calls.log"
    log.touch()
    evidence = tmp_path / "evidence"
    env = {k: v for k, v in os.environ.items() if not k.startswith("AWS_")} | {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "FAKE_AWS_RESPONSES": str(resp_file),
        "FAKE_AWS_LOG": str(log),
        "EVIDENCE_DIR": str(evidence),
        "FETCHER_STATUS_FILE": str(tmp_path / "status.json"),
        "AWS_DEFAULT_REGION": "us-gov-west-1",
    }
    # cwd is tmp_path so the fetcher's `[ -f .env ]` never sources the repo's.
    r = subprocess.run(["bash", str(FETCHER)], cwd=tmp_path, env=env, capture_output=True, text=True)
    (out,) = evidence.glob("*.json")
    assert out.name == "aws_codecommit_repositories_ambient_us-gov-west-1.json"
    return r, json.loads(out.read_text()), log.read_text().splitlines()


def test_every_repository_is_listed_with_its_details(tmp_path):
    r, doc, _ = _run(tmp_path, _responses(["repo-a", "repo-b"]))
    assert r.returncode == 0, r.stderr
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
        "creation_date": "2026-01-02T03:04:05Z",
        "last_modified_date": "2026-11-02T03:04:05Z",
        "error": None,
    }


def test_an_unreadable_repository_keeps_its_row_with_the_error(tmp_path):
    table = {
        "repo-a": _repo("repo-a"),
        "repo-b": {"errorCode": "EncryptionKeyDisabledException", "errorMessage": "The encryption key is disabled."},
    }
    r, doc, _ = _run(tmp_path, _responses(["repo-a", "repo-b"], table))
    assert r.returncode == 1
    assert "could not read repo-b (EncryptionKeyDisabledException)" in r.stderr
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
    r, doc, _ = _run(tmp_path, _responses(["repo-a", "gone"], {"repo-a": _repo("repo-a")}))
    assert r.returncode == 0, r.stderr
    gone = doc["results"][1]
    assert gone["repository_name"] == "gone" and gone["error"]["type"] == "RepositoryDoesNotExist"
    assert doc["metadata"]["partial_failure"] is False


def test_a_failed_batch_call_keeps_a_row_for_each_of_its_repositories(tmp_path):
    responses = _responses(["repo-a", "repo-b"]) | {
        "fail_batch_with": "An error occurred (AccessDeniedException) when calling the BatchGetRepositories "
                           "operation: not authorized to perform codecommit:BatchGetRepositories"
    }
    r, doc, _ = _run(tmp_path, responses)
    assert r.returncode == 1
    assert [row["repository_name"] for row in doc["results"]] == ["repo-a", "repo-b"]
    for row in doc["results"]:
        assert row["arn"] is None
        assert row["error"]["type"] == "not_authorized"
        assert "BatchGetRepositories" in row["error"]["message"]
    status = json.loads((tmp_path / "status.json").read_text())
    assert status["code"] == "not_authorized"


def test_a_denied_list_is_unknown_not_an_empty_account(tmp_path):
    responses = _responses([]) | {"codecommit list-repositories": {
        "error": "An error occurred (AccessDeniedException) when calling the ListRepositories operation: "
                 "not authorized to perform codecommit:ListRepositories"}}
    r, doc, calls = _run(tmp_path, responses)
    assert r.returncode == 1
    assert doc["results"] == []
    assert doc["metadata"]["service_status"] == "unknown"
    assert doc["metadata"]["partial_failure"] is True
    assert doc["metadata"]["api_failures"][0]["operation"] == "codecommit:ListRepositories"
    assert doc["metadata"]["api_failures"][0]["type"] == "not_authorized"
    assert not any("batch-get-repositories" in c for c in calls)


def test_an_empty_account_and_codecommit_not_in_use_stay_apart(tmp_path):
    (tmp_path / "empty").mkdir()
    r, empty, calls = _run(tmp_path / "empty", _responses([]))
    assert r.returncode == 0, r.stderr
    assert empty["results"] == [] and empty["metadata"]["service_status"] == "enabled"
    assert not any("batch-get-repositories" in c for c in calls)

    unused = _responses([]) | {"codecommit list-repositories": {
        "error": "An error occurred (OptInRequired) when calling the ListRepositories operation: "
                 "CreateRepository request is not allowed because there is no existing repository in this "
                 "AWS account or AWS Organization"}}
    (tmp_path / "unused").mkdir()
    r, doc, _ = _run(tmp_path / "unused", unused)
    assert r.returncode == 0, r.stderr
    assert doc["results"] == [] and doc["metadata"]["service_status"] == "not-enabled"
    assert doc["metadata"]["partial_failure"] is False


@pytest.mark.parametrize("count, batch_calls", [(1, 1), (25, 1), (26, 2), (100, 4)])
def test_details_are_read_25_repositories_per_call(tmp_path, count, batch_calls):
    names = [f"repo-{i:03d}" for i in range(count)]
    r, doc, calls = _run(tmp_path, _responses(names))
    assert r.returncode == 0, r.stderr
    assert [row["repository_name"] for row in doc["results"]] == names
    assert sum("batch-get-repositories" in c for c in calls) == batch_calls
    # sts + list + the batches: constant per 25 repositories, never one per repository.
    assert len(calls) == 2 + batch_calls
