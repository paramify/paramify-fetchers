from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty"

ACCOUNT, LIST = ("s3control", "get_public_access_block"), ("s3", "list_buckets")
BLOCK, STATUS = ("s3", "get_public_access_block"), ("s3", "get_bucket_policy_status")
FLAGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
ALL_ON, ALL_OFF = dict.fromkeys(FLAGS, True), dict.fromkeys(FLAGS, False)
UNSET = "NoSuchPublicAccessBlockConfiguration"


def account(flags: dict = ALL_ON) -> dict:
    return on(*ACCOUNT, {"PublicAccessBlockConfiguration": flags})


def buckets(*names: str) -> dict:
    return {"Buckets": [{"Name": n, "CreationDate": "2026-01-01T00:00:00+00:00"} for n in names]}


def bucket(name: str, flags: dict | str = ALL_ON, public: bool | str = False) -> list[dict]:
    """A str is the error code that call answers."""
    when = {"Bucket": name}
    return [on(*BLOCK, error=flags, when=when) if isinstance(flags, str)
            else on(*BLOCK, {"PublicAccessBlockConfiguration": flags}, when=when),
            on(*STATUS, error=public, when=when) if isinstance(public, str)
            else on(*STATUS, {"PolicyStatus": {"IsPublic": public}}, when=when)]


SITES = [on(*LIST, buckets("site", "app"), buckets("leak", "logs", "unset")), *bucket("site", ALL_OFF, True),
         *bucket("app", {**ALL_ON, "IgnorePublicAcls": False}), *bucket("leak", ALL_OFF, True),
         *bucket("logs", ALL_ON, "NoSuchBucketPolicy"), *bucket("unset", UNSET)]
CASES = {
    "empty": case(account(), on(*LIST, buckets())),
    "populated": case(account(), *SITES),
    "allowlist": case(on(*ACCOUNT, error=UNSET), *SITES, env={"S3_PUBLIC_BUCKET_ALLOWLIST": " site , ,logs,absent,"}),
    "allowlist_is_whole_names": case(account(), *SITES, env={"S3_PUBLIC_BUCKET_ALLOWLIST": "sit,LEAK,ap p"}),
    "no_region": case(account(), *SITES, region=""),
    "account_partly_on": case(account({**ALL_ON, "RestrictPublicBuckets": False}), on(*LIST, buckets())),
    # A flag AWS leaves out is false; a configuration without flags is still one.
    "missing_flags": case(account({"BlockPublicAcls": True}), on(*LIST, buckets("some", "none", "no-status", "no-flag")),
                          *bucket("some", {"BlockPublicPolicy": True}), *bucket("none", {}),
                          bucket("no-status")[0], on(*STATUS, {"PolicyStatus": {}}, when={"Bucket": "no-status"}),
                          on(*BLOCK, {"PublicAccessBlockConfiguration": ALL_ON}, when={"Bucket": "no-flag"}),
                          on(*STATUS, {"PolicyStatus": {}}, when={"Bucket": "no-flag"})),
    "account_denied": case(on(*ACCOUNT, error="AccessDenied"), on(*LIST, buckets("a")), *bucket("a")),
    # Unknown is not public: the unreadable bucket is counted apart, also when its policy says public.
    "buckets_unreadable": case(account(), on(*LIST, buckets("z", "a", "m", "b")), *bucket("z", ALL_ON, "AccessDenied"),
                               *bucket("a", "AccessDenied", True), *bucket("m", "SlowDown", "AccessDenied"), *bucket("b"),
                               env={"S3_PUBLIC_BUCKET_ALLOWLIST": "a"}),
    "list_denied": case(account(), on(*LIST, error="AccessDenied")),
    "list_second_page_fails": case(account(), on(*LIST, buckets("a"), error="SlowDown", on_page=1)),
    # Without the account's id its own settings cannot be asked for.
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*LIST, buckets("a")), *bucket("a")),
}
