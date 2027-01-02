from tests.aws_parity import case, on

SINCE_BASH = "an unreadable repository names the cause of the failed run; no space at the end of its message; what was not read is null, not empty"

LIST, GET = ("codecommit", "list_repositories"), ("codecommit", "batch_get_repositories")


def listed(*names: str) -> dict:
    return {"repositories": [{"repositoryName": n, "repositoryId": f"id-{n}"} for n in names]}


def repo(name: str, **extra) -> dict:
    return {"accountId": "111122223333", "repositoryId": f"id-{name}", "repositoryName": name,
            "Arn": f"arn:aws-us-gov:codecommit:us-gov-west-1:111122223333:{name}", **extra}


FULL = repo("full", repositoryDescription="The é app", defaultBranch="main", lastModifiedDate="2026-11-02T03:04:05.678000+00:00",
            creationDate="2026-01-02T03:04:05+00:00", cloneUrlHttp="https://example/full", cloneUrlSsh="ssh://example/full",
            kmsKeyId="arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/example")
MANY = [f"r-{n:02d}" for n in range(51)]
CASES = {
    "empty": case(on(*LIST, {"repositories": []})),
    "no_repositories_key": case(on(*LIST, {})),
    # Rows in list order; `bare` has only its identity, `blank` an empty description.
    "populated": case(on(*LIST, listed("full", "bare"), listed("blank")),
                      on(*GET, {"repositories": [repo("blank", repositoryDescription=""), repo("bare"), FULL]})),
    "not_in_use": case(on(*LIST, error="OptInRequired", message="The service is not in use")),
    "not_in_use_and_no_identity": case(on("sts", "get_caller_identity", error="AccessDenied"),
                                       on(*LIST, error="SubscriptionRequiredException")),
    "list_denied": case(on(*LIST, error="AccessDenied")),
    "second_page_fails": case(on(*LIST, listed("full"), error="ThrottlingException", on_page=1)),
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*LIST, {"repositories": []})),
    "no_region": case(region=""),
    # Every way a repository can have no details: its own error (with and without a
    # message, by name and by ID), deleted since the list, and not mentioned at all.
    "unreadable_repositories": case(
        on(*LIST, listed("full", "disabled", "key-denied", "gone", "by-id", "silent")),
        on(*GET, {"repositories": [FULL], "repositoriesNotFound": ["gone"], "errors": [
            {"repositoryName": "disabled", "repositoryId": "id-disabled", "errorCode": "EncryptionKeyDisabledException",
             "errorMessage": "The key  is disabled."},
            {"repositoryName": "key-denied", "errorCode": "EncryptionKeyAccessDeniedException"},
            {"repositoryId": "id-by-id", "errorCode": "EncryptionKeyNotFoundException", "errorMessage": "No key"}]})),
    # Not a failure: the repository was deleted between the two calls.
    "deleted_repository": case(on(*LIST, listed("gone", "full")),
                               on(*GET, {"repositories": [FULL], "repositoriesNotFound": ["gone"]})),
    "three_batches_one_fails": case(
        on(*LIST, listed(*MANY[:30]), listed(*MANY[30:])),
        on(*GET, when={"repositoryNames": MANY[25:50]}, error="ThrottlingException"),
        on(*GET, {"repositories": [repo(MANY[50])]}, when={"repositoryNames": MANY[50:]}),
        on(*GET, {"repositories": [repo(n) for n in MANY[:25]]})),
}
