from tests.aws_parity import ambient_cases, case, on

SINCE_BASH = "what was not read is null, not empty"

LIST, DETAILS = ("iam", "list_policies"), ("iam", "get_account_authorization_details")
PREFIX = "arn:aws-us-gov:iam::111122223333:policy/"
A, B, C = PREFIX + "a", PREFIX + "team/b", PREFIX + "c"


def doc(action: str) -> dict:
    return {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": action, "Resource": "*"}]}


def listed(*arns: str) -> dict:
    return {"Policies": [{"Arn": a, "PolicyName": a.rsplit("/", 1)[1]} for a in arns]}


def policy(arn: str, versions: list | None = None, **extra) -> dict:
    return {"PolicyName": arn.rsplit("/", 1)[1], "PolicyId": "ANPA" + arn[-1], "Arn": arn, "DefaultVersionId": "v1",
            "CreateDate": "2026-01-01T00:00:00+00:00", "UpdateDate": "2026-02-01T00:00:00+00:00",
            **({} if versions is None else {"PolicyVersionList": versions}), **extra}


def version(default: bool | None, action: str = "s3:GetObject") -> dict:
    return {"VersionId": "v1", "Document": doc(action)} | ({} if default is None else {"IsDefaultVersion": default})


def entity(key: str, name: str, *arns: str, boundary: str = "", attached: bool = True) -> dict:
    return {key: name, **({"AttachedManagedPolicies": [{"PolicyName": "p", "PolicyArn": a} for a in arns]} if attached else {}),
            **({"PermissionsBoundary": {"PermissionsBoundaryType": "Policy", "PermissionsBoundaryArn": boundary}} if boundary else {})}


DETAIL_PAGES = [
    {"Policies": [policy(C, [version(True)]), policy(A, [version(False, "s3:Old"), version(True, "s3:New")], Description="A é")],
     "UserDetailList": [entity("UserName", "attaches", A, B), entity("UserName", "bounded", B, boundary=A)],
     "GroupDetailList": [entity("GroupName", "ops", A), entity("GroupName", "bare", attached=False)],
     "RoleDetailList": [entity("RoleName", "app", boundary=A), entity("RoleName", "admin", C, A)]},
    {"Policies": [policy(B, [version(True, "s3:B")])],
     "UserDetailList": [entity("UserName", "both", A, boundary=A), entity("UserName", "bare", boundary=C, attached=False)],
     "GroupDetailList": [entity("GroupName", "all", A, B, C)],
     "RoleDetailList": [entity("RoleName", "twice", B, B, boundary=B)]}]
CASES = {
    "empty": case(on(*LIST, {"Policies": []})),
    "populated": case(on(*LIST, listed(A, B), listed(C)), on(*DETAILS, *DETAIL_PAGES)),
    "documents": case(on(*LIST, listed(A, B, C, PREFIX + "d", PREFIX + "e")), on(*DETAILS, {"Policies": [
        policy(A), policy(B, []), policy(C, [version(False), version(None)]),
        policy(PREFIX + "d", [{"VersionId": "v2", "IsDefaultVersion": True}, version(True)]),
        policy(PREFIX + "e", [version(True, "s3:First"), version(True, "s3:Second")])]})),
    # Deleted or created between the two calls: only a policy in both is reported.
    "policy_in_one_answer_only": case(on(*LIST, listed(A, B)), on(*DETAILS, {"Policies": [policy(B, [version(True)]), policy(C, [])]})),
    "list_denied": case(on(*LIST, error="AccessDenied")),
    "list_second_page_fails": case(on(*LIST, listed(A), error="Throttling", on_page=1)),
    "details_denied": case(on(*LIST, listed(A)), on(*DETAILS, error="AccessDenied")),
    "details_second_page_fails": case(on(*LIST, listed(A)), on(*DETAILS, DETAIL_PAGES[0], error="Throttling", on_page=1)),
    "no_region": case(on(*LIST, listed(A)), on(*DETAILS, *DETAIL_PAGES), region=""),
}
CASES |= ambient_cases(CASES["no_region"])
