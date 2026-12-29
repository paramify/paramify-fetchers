from tests.aws_parity import ambient_cases, case, on

LIST, ENCRYPTION = ("s3", "list_buckets"), ("s3", "get_bucket_encryption")
KEY = "arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/example"


def buckets(*names: str) -> dict:
    return {"Buckets": [{"Name": n, "CreationDate": "2026-01-01T00:00:00+00:00"} for n in names]}


def rule(name: str, *rules: dict) -> dict:
    return on(*ENCRYPTION, {"ServerSideEncryptionConfiguration": {"Rules": list(rules)}}, when={"Bucket": name})


def sse(algorithm: str, key: str = "", **extra) -> dict:
    return {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": algorithm} | ({"KMSMasterKeyID": key} if key else {}), **extra}


CASES = {
    "empty": case(on(*LIST, buckets())),
    "populated": case(
        on(*LIST, buckets("logs", "app"), buckets("backup", "plain")),
        rule("logs", sse("AES256", BucketKeyEnabled=False)),
        rule("app", sse("aws:kms", KEY, BucketKeyEnabled=True), sse("AES256")),
        rule("backup", sse("aws:kms:dsse", KEY)),
        on(*ENCRYPTION, error="ServerSideEncryptionConfigurationNotFoundError", when={"Bucket": "plain"})),
    # A configuration that answers counts as encrypted whatever it holds.
    "bare_rules": case(on(*LIST, buckets("no-rules", "no-default", "nothing")), rule("no-rules"),
                       rule("no-default", {"BucketKeyEnabled": True}), on(*ENCRYPTION, {}, when={"Bucket": "nothing"})),
    # A denied bucket reads as unencrypted and does not fail the run.
    "bucket_denied": case(on(*LIST, buckets("a", "b", "c")), rule("a", sse("AES256")), rule("c", sse("AES256")),
                          on(*ENCRYPTION, error="AccessDenied", when={"Bucket": "b"})),
    "no_region": case(on(*LIST, buckets("a")), rule("a", sse("AES256")), region=""),
    "list_denied": case(on(*LIST, error="AccessDenied")),
    "list_second_page_fails": case(on(*LIST, buckets("a"), error="SlowDown", on_page=1)),
    # The bucket's error is no failure, but its text takes part in the code.
    "no_identity": case(on("sts", "get_caller_identity", error="Throttling"), on(*LIST, buckets("b")),
                        on(*ENCRYPTION, error="AccessDenied")),
}
CASES |= ambient_cases(CASES["no_region"])
