#!/usr/bin/env python3
"""AWS CodeCommit repositories.

Every CodeCommit repository in the region with its description, default branch,
clone URLs, encryption key and dates. A repository whose details could not be
read keeps its row, with null details and the error.

Output: $EVIDENCE_DIR/aws_codecommit_repositories_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

# batch-get-repositories takes at most 25 names in one call.
BATCH = 25
GONE = {"type": "RepositoryDoesNotExist", "message": "the repository was listed but no longer exists"}
SILENT = {"type": "partial_failure", "message": "no details were returned for this repository"}


def repository_record(name: str, repo: Optional[Dict[str, Any]], error: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    known = repo or {}
    return {
        "repository_name": name,
        "repository_id": known.get("repositoryId"),
        "arn": known.get("Arn"),
        "account_id": known.get("accountId"),
        "description": known.get("repositoryDescription"),
        "default_branch": known.get("defaultBranch"),
        "clone_url_http": known.get("cloneUrlHttp"),
        "clone_url_ssh": known.get("cloneUrlSsh"),
        "kms_key_id": known.get("kmsKeyId"),
        "creation_date": known.get("creationDate"),
        "last_modified_date": known.get("lastModifiedDate"),
        "error": None if repo else error or SILENT,
    }


def read_details(run: aws.Run, names: List[str]) -> List[Dict[str, Any]]:
    """One row for each name, in order."""
    found: Dict[str, Dict[str, Any]] = {}
    errors: Dict[str, Dict[str, Any]] = {}
    for start in range(0, len(names), BATCH):
        batch = names[start:start + BATCH]
        answer = run.call("codecommit", "batch_get_repositories", repositoryNames=batch,
                          label=f"aws codecommit batch-get-repositories ({' '.join(batch)}) failed")
        if answer is None:
            errors.update(dict.fromkeys(batch, {"type": aws.classify([run.error]), "message": run.error}))
            continue
        found.update((repo["repositoryName"], repo) for repo in answer.get("repositories") or [])
        # Deleted between the list and this call: not a failure.
        errors.update(dict.fromkeys(answer.get("repositoriesNotFound") or [], GONE))
        # A repository the call could read no details for (for example, its KMS key
        # is disabled or not accessible) fails the run like a failed call.
        for error in answer.get("errors") or []:
            name, code = error.get("repositoryName") or error.get("repositoryId"), error.get("errorCode")
            errors[name] = {"type": code, "message": error.get("errorMessage")}
            # The space at the end is part of this evidence since its first version.
            text = (" ".join(f"{code}: {error.get('errorMessage') or ''}".split()) + " ")[:500]
            run.fail(f"aws codecommit batch-get-repositories could not read {name} ({code})",
                     kind=aws.classify([text]), message=text)
    return [repository_record(name, found.get(name), errors.get(name)) for name in names]


def collect(run: aws.Run) -> None:
    # The status keeps an account where CodeCommit is not in use apart from one with
    # no repositories (both have no results), and from a list call that failed.
    status = "enabled"
    listed = run.call("codecommit", "list_repositories", label=False, named="codecommit:ListRepositories")
    if listed is None and run.service_unavailable:
        status = "not-enabled"
    elif listed is None:
        status = "unknown"
        run.fail("aws codecommit list-repositories failed")
    names = [repo["repositoryName"] for repo in (listed or {}).get("repositories") or []]
    results = read_details(run, names)
    run.evidence = {"metadata": {**run.metadata, "service_status": status, **run.failed_calls()}, "results": results}


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_codecommit_repositories", collect, results=[]))
