from tests.aws_parity import ambient_cases, case, on

SINCE_BASH = "a failed identity call is in the list of failures; what was not read is null, not empty"

ROLE, POLICY, VERSION = ("iam", "get_role"), ("iam", "get_policy"), ("iam", "get_policy_version")
ATTACHED, INLINE, INLINE_ONE = ("iam", "list_attached_role_policies"), ("iam", "list_role_policies"), ("iam", "get_role_policy")
AWS_ARN, OWN_ARN = "arn:aws-us-gov:iam::aws:policy/SecurityAudit", "arn:aws-us-gov:iam::111122223333:policy/arn:aws:iam::aws:policy/own"
BOUNDARY_ARN = "arn:aws-us-gov:iam::111122223333:policy/edge"
APP = {"IAM_ROLE": "app"}


def doc(action: str) -> dict:
    return {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": action, "Resource": "*"}]}


def role(**extra) -> dict:
    return on(*ROLE, {"Role": {"Path": "/svc/", "RoleName": "app", "RoleId": "AROA1", "Arn": "arn:aws-us-gov:iam::111122223333:role/svc/app",
                               "CreateDate": "2026-01-01T00:00:00+00:00", "AssumeRolePolicyDocument": doc("sts:AssumeRole"), **extra}},
              when={"RoleName": "app"})


def policy(arn: str, **extra) -> dict:
    return on(*POLICY, {"Policy": {"PolicyName": arn[-3:], "Arn": arn, "PolicyId": "ANPA1", "DefaultVersionId": "v3", "AttachmentCount": 0,
                                   "CreateDate": "2026-01-01T00:00:00+00:00", "UpdateDate": "2026-02-01T00:00:00+00:00", **extra}},
              when={"PolicyArn": arn})


def version(arn: str, **kwargs) -> dict:
    return on(*VERSION, {"PolicyVersion": {"Document": doc("s3:" + arn[-3:]), "VersionId": "v3"}},
              when={"PolicyArn": arn, "VersionId": "v3"}, **kwargs)


def attached(*pages: list[str], **kwargs) -> dict:
    return on(*ATTACHED, *({"AttachedPolicies": [{"PolicyName": "p", "PolicyArn": a} for a in page]} for page in pages), **kwargs)


def inline(*pages: list[str], **kwargs) -> dict:
    return on(*INLINE, *({"PolicyNames": page} for page in pages), **kwargs)


def one(name: str, **kwargs) -> dict:
    return on(*INLINE_ONE, {"RoleName": "app", "PolicyName": name, "PolicyDocument": doc("s3:" + name)},
              when={"RoleName": "app", "PolicyName": name}, **kwargs)


def used(date: str) -> dict:
    return case(role(RoleLastUsed={"LastUsedDate": date, "Region": "us-gov-west-1"}), attached([]), inline([]), env=APP)


BOUNDARY = {"PermissionsBoundary": {"PermissionsBoundaryType": "Policy", "PermissionsBoundaryArn": BOUNDARY_ARN}}
FULL = role(Description="App é", MaxSessionDuration=3600, Tags=[{"Key": "env", "Value": "prod"}], **BOUNDARY,
            RoleLastUsed={"LastUsedDate": "2026-11-20T12:00:01+00:00", "Region": "us-gov-west-1"})
READS = [policy(AWS_ARN, Description="Audit"), version(AWS_ARN), policy(OWN_ARN), version(OWN_ARN), policy(BOUNDARY_ARN), version(BOUNDARY_ARN)]
LISTS = [attached([AWS_ARN], [OWN_ARN]), inline(["one"], ["two words"]), one("one"), one("two words")]
CASES = {
    "empty": case(role(), attached([]), inline([]), env=APP),
    "populated": case(FULL, *LISTS, *READS, env=APP),
    "role_as_arn": case(role(), attached([]), inline([]), env={"IAM_ROLE": "arn:aws-us-gov:iam::111122223333:role/svc/app"}),
    "odd_characters_in_the_file_name": case(on(*ROLE, {"Role": {"RoleName": "a+b=c,d@e", "Tags": []}}), attached([]), inline([]),
                                            env={"IAM_ROLE": "a+b=c,d@e"}),
    "used_in_the_future": used("2026-12-01T12:05:00+00:00"),
    "used_today": used("2026-12-01T00:00:00+00:00"),
    "used_exactly_ten_days_ago": used("2026-11-21T12:00:00+00:00"),
    "used_without_a_date": case(role(RoleLastUsed={}, PermissionsBoundary={}, MaxSessionDuration=0), attached([]), inline([]), env=APP),
    "policy_fields_missing": case(role(), attached([AWS_ARN, OWN_ARN, BOUNDARY_ARN]), inline(["one", "two"]),
                                  # No default version, a version with no document, and a policy with no fields.
                                  on(*POLICY, {"Policy": {"Arn": AWS_ARN}}, when={"PolicyArn": AWS_ARN}),
                                  policy(OWN_ARN), on(*VERSION, {"PolicyVersion": {"VersionId": "v3"}}), on(*POLICY, {"Policy": {}}),
                                  on(*INLINE_ONE, {"RoleName": "app", "PolicyName": "one"}, when={"PolicyName": "one"}),
                                  on(*INLINE_ONE, {"PolicyDocument": {}}), env=APP),
    "policy_document_blank": case(role(), attached([OWN_ARN]), inline([]), policy(OWN_ARN),
                                  on(*VERSION, {"PolicyVersion": {"Document": {}}}), env=APP),
    "not_set": case(),
    "names_no_role": case(env={"IAM_ROLE": "arn:aws:iam::1:role/"}),
    "role_missing": case(on(*ROLE, error="NoSuchEntity"), env=APP),
    "role_denied": case(on(*ROLE, error="AccessDenied"), env=APP),
    "role_denied_without_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*ROLE, error="AccessDenied"), env=APP),
    "identity_denied": case(on("sts", "get_caller_identity", error="AccessDenied"), role(), attached([]), inline([]), env=APP),
    "lists_denied": case(role(), attached(error="AccessDenied"), inline(error="AccessDenied"), env=APP),
    "second_pages_fail": case(role(), attached([AWS_ARN], error="Throttling", on_page=1),
                              inline(["one"], error="Throttling", on_page=1), env=APP),
    "policies_denied": case(FULL, *LISTS[:2], one("one", error="AccessDenied"), one("two words"),
                            on(*POLICY, error="AccessDenied", when={"PolicyArn": AWS_ARN}), policy(OWN_ARN), version(OWN_ARN, error="Throttling"),
                            on(*POLICY, error="AccessDenied", when={"PolicyArn": BOUNDARY_ARN}), env=APP),
    "boundary_version_denied": case(role(**BOUNDARY), attached([]), inline([]), policy(BOUNDARY_ARN),
                                    version(BOUNDARY_ARN, error="AccessDenied"), env=APP),
    "no_region": case(role(), attached([]), inline([]), env=APP, region=""),
}
CASES |= ambient_cases(CASES["no_region"])
