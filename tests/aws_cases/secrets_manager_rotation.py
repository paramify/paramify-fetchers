import json

from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty"

LIST, POLICY = ("secretsmanager", "list_secrets"), ("secretsmanager", "get_resource_policy")
PREFIX = "arn:aws-us-gov:secretsmanager:us-gov-west-1:111122223333:secret:"
DOC = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "secretsmanager:GetSecretValue",
                                               "Resource": "*", "Condition": {"Bool": {"aws:SecureTransport": "é"}}}]}


def secret(name: str, **extra) -> dict:
    return {"ARN": PREFIX + name, "Name": name, "Description": "not collected", "Tags": [{"Key": "owner", "Value": "x"}], **extra}


def policy(name: str, document: str | None = None, **kwargs) -> dict:
    return on(*POLICY, {"ARN": PREFIX + name, "Name": name} | ({} if document is None else {"ResourcePolicy": document}),
              when={"SecretId": PREFIX + name}, **kwargs)


ROTATED = secret("rotated", RotationEnabled=True, RotationRules={"AutomaticallyAfterDays": 30}, KmsKeyId="alias/k", OwningService="rds",
                 LastRotatedDate="2026-11-01T05:00:00+00:00", PrimaryRegion="us-gov-west-1")
FALSY = secret("falsy", RotationEnabled=False, RotationRules={"AutomaticallyAfterDays": 0}, KmsKeyId="", OwningService="", PrimaryRegion="")
CASES = {
    "empty": case(on(*LIST, {"SecretList": []})),
    "populated": case(on(*LIST, {"SecretList": [ROTATED, FALSY]}, {"SecretList": [secret("plain", RotationRules={"Duration": "3h"}), secret("open")]}),
                      policy("open", json.dumps(DOC)), policy("rotated", "{}"), on(*POLICY, {"Name": "none"})),
    "missing_arn_or_name": case(on(*LIST, {"SecretList": [{"Name": "only-name"}, {"ARN": PREFIX + "only-arn"}]}),
                                on(*POLICY, {"Name": "x"}, when={"SecretId": "only-name"}), policy("only-arn", json.dumps(DOC))),
    "unreadable_policies": case(on(*LIST, {"SecretList": [secret(n) for n in ("broken", "text", "list", "null", "empty", "good", "blank")]}),
                                policy("broken", "{not json"), policy("text", '"a"'), policy("list", "[1]"), policy("null", "null"),
                                policy("empty", ""), policy("good", json.dumps(DOC)), on(*POLICY, {}, when={"SecretId": PREFIX + "blank"})),
    "list_denied": case(on(*LIST, error="AccessDeniedException")),
    "list_second_page_fails": case(on(*LIST, {"SecretList": [ROTATED]}, error="ThrottlingException", on_page=1)),
    "one_policy_denied": case(on(*LIST, {"SecretList": [secret("a"), secret("b"), secret("c")]}), policy("a"),
                              policy("b", error="AccessDeniedException"), policy("c", json.dumps(DOC))),
    "policy_not_found": case(on(*LIST, {"SecretList": [secret("a")]}), policy("a", error="ResourceNotFoundException")),
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*LIST, {"SecretList": []})),
    "unreachable": case(on(*LIST, error="EndpointConnectionError")),
    "no_region": case(region=""),
}
