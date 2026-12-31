import json

from tests.aws_parity import case, on

SINCE_BASH = "TLS is enforced only by a rule that covers every request, and what was not read is null"

LIST, POLICY = ("s3", "list_buckets"), ("s3", "get_bucket_policy")
INSTANCES, PARAMETERS = ("rds", "describe_db_instances"), ("rds", "describe_db_parameters")


def buckets(*names: str) -> dict:
    return {"Buckets": [{"Name": n, "CreationDate": "2026-01-01T00:00:00+00:00"} for n in names]}


def deny_http(value="false", effect: str = "Deny", **extra) -> dict:
    return {"Sid": "TLS", "Effect": effect, "Principal": "*", "Action": "s3:*", "Resource": "*",
            "Condition": {"Bool": {"aws:SecureTransport": value}}, **extra}


ALLOW = {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111122223333:root"}, "Action": "s3:GetObject", "Resource": "*"}


def policy(bucket: str, statement) -> dict:
    """The bucket's policy, "*" standing for the bucket and its objects: AWS refuses that text in a bucket policy."""
    text = json.dumps({"Version": "2012-10-17", "Statement": statement})
    both = json.dumps([f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"])
    return on(*POLICY, {"Policy": text.replace('"Resource": "*"', f'"Resource": {both}')}, when={"Bucket": bucket})


def instance(ident: str, *groups: str) -> dict:
    return {"DBInstanceIdentifier": ident} | (
        {"DBParameterGroups": [{"DBParameterGroupName": g, "ParameterApplyStatus": "in-sync"} for g in groups]} if groups else {})


def group(name: str, *pages: list, **extra) -> dict:
    return on(*PARAMETERS, *({"Parameters": page} for page in pages), when={"DBParameterGroupName": name}, **extra)


def parameter(name: str, value: str | None = None) -> dict:
    return {"ParameterName": name} | ({} if value is None else {"ParameterValue": value})


FORCE, SECURE = "rds.force_ssl", "require_secure_transport"
NO_BUCKETS, NO_INSTANCES = on(*LIST, buckets()), on(*INSTANCES, {"DBInstances": []})
VALUES = {"force-1": (FORCE, "1"), "force-0": (FORCE, "0"), "force-on": (FORCE, "on"), "force-unset": (FORCE, None),
          "secure-1": (SECURE, "1"), "secure-on": (SECURE, "ON"), "secure-true": (SECURE, "True"), "secure-off": (SECURE, "OFF"),
          "secure-unset": (SECURE, None), "other": ("ssl", "1")}
CASES = {
    "empty": case(NO_BUCKETS, NO_INSTANCES),
    "populated": case(
        on(*LIST, buckets("web", "logs"), buckets("app", "none")),
        policy("web", [ALLOW, deny_http()]), policy("logs", [ALLOW]), policy("app", [deny_http(Sid="é")]),
        on(*POLICY, error="NoSuchBucketPolicy", when={"Bucket": "none"}),
        on(*INSTANCES, {"DBInstances": [instance("db-2", "pg-on"), instance("db-1", "pg-off", "pg-on", "pg-never-read")]},
           {"DBInstances": [instance("db-3", "pg-off"), instance("db-0")]}),
        group("pg-on", [parameter("autovacuum", "1")], [parameter(FORCE, "1")]), group("pg-off", [parameter(FORCE, "0")])),
    # Which statements count, and the snippet only when exactly one does.
    "policy_shapes": case(
        on(*LIST, buckets("two", "true", "allow", "no-condition", "other-condition", "list-value", "bool-value", "one-object",
                          "empty", "no-statement", "no-policy")),
        policy("two", [deny_http(), deny_http(Sid="again")]), policy("true", [deny_http("true")]),
        policy("allow", [deny_http(effect="Allow")]), policy("no-condition", [{**ALLOW, "Effect": "Deny"}, deny_http()]),
        policy("other-condition", [deny_http(Condition={"NumericLessThan": {"s3:TlsVersion": "1.2"}})]),
        policy("list-value", [deny_http(["false"])]), policy("bool-value", [deny_http(False)]),
        policy("one-object", deny_http()), policy("empty", []),
        on(*POLICY, {"Policy": '{"Version": "2012-10-17"}'}, when={"Bucket": "no-statement"}),
        on(*POLICY, {}, when={"Bucket": "no-policy"}), NO_INSTANCES),
    "parameter_values": case(NO_BUCKETS, on(*INSTANCES, {"DBInstances": [instance(f"db-{g}", g) for g in VALUES]}),
                             *(group(g, [parameter(*p)]) for g, p in VALUES.items())),
    "parameters_empty": case(NO_BUCKETS, on(*INSTANCES, {"DBInstances": [instance("db", "none")]}),
                             on(*PARAMETERS, {}, when={"DBParameterGroupName": "none"})),
    "policy_denied": case(on(*LIST, buckets("a", "b")), on(*POLICY, error="AccessDenied", when={"Bucket": "a"}),
                          policy("b", [deny_http()]), NO_INSTANCES),
    # A group that could not be read is asked once, and the next group still decides.
    "parameters_denied": case(NO_BUCKETS, on(*INSTANCES, {"DBInstances": [instance("db-1", "bad", "good"), instance("db-2", "bad")]}),
                              group("bad", error="AccessDenied"), group("good", [parameter(FORCE, "1")])),
    "parameters_second_page_fails": case(NO_BUCKETS, on(*INSTANCES, {"DBInstances": [instance("db", "g")]}),
                                         group("g", [parameter("a", "1")], error="Throttling", on_page=1)),
    "lists_denied": case(on(*LIST, error="AccessDenied"), on(*INSTANCES, error="AccessDenied")),
    "buckets_denied": case(on(*LIST, error="AccessDenied"), on(*INSTANCES, {"DBInstances": [instance("db", "g")]}),
                           group("g", [parameter(SECURE, "on")])),
}
