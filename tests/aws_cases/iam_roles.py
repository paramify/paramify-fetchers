from tests.aws_parity import ambient_cases, case, on

LIST, DETAILS = ("iam", "list_roles"), ("iam", "get_account_authorization_details")
POLICY = on("iam", "get_account_password_policy", {"PasswordPolicy": {"MinimumPasswordLength": 14, "ExpirePasswords": False}})
NO_POLICY = on("iam", "get_account_password_policy", error="NoSuchEntity")
TRUST = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
BOUNDARY = {"PermissionsBoundaryType": "PermissionsBoundaryPolicy",
            "PermissionsBoundaryArn": "arn:aws:iam::111122223333:policy/boundary"}


def role(name: str, account: str = "111122223333", **extra) -> dict:
    return {"Path": "/", "RoleName": name, "RoleId": "AROA" + name, "Arn": f"arn:aws:iam::{account}:role/{name}",
            "CreateDate": "2026-01-01T00:00:00+00:00", "AssumeRolePolicyDocument": TRUST, **extra}


def detail(name: str, **extra) -> dict:
    return {"RoleName": name, **extra}


FULL = detail("app", AttachedManagedPolicies=[{"PolicyName": "ReadOnlyAccess", "PolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}],
              RolePolicyList=[{"PolicyName": "inline", "PolicyDocument": TRUST}], PermissionsBoundary=BOUNDARY,
              InstanceProfileList=[{"Path": "/", "InstanceProfileName": "app", "InstanceProfileId": "AIPA", "Arn": "a",
                                    "CreateDate": "2026-01-01T00:00:00+00:00", "Roles": []}],
              Tags=[{"Key": "env", "Value": "prod"}])
ROLES = [role("app", Description="App", MaxSessionDuration=3600), role("AWSReserved", account="aws"), role("plain")]
CASES = {
    "empty": case(on(*LIST, {"Roles": []}), on(*DETAILS, {"RoleDetailList": []}), NO_POLICY),
    "populated": case(on(*LIST, {"Roles": ROLES[:2]}, {"Roles": ROLES[2:] + [role("new")]}),
                      on(*DETAILS, {"RoleDetailList": [FULL]}, {"RoleDetailList": [detail("plain"), detail("AWSReserved")]}),
                      POLICY),
    "managed_roles_skipped": case(on(*LIST, {"Roles": ROLES}), on(*DETAILS, {"RoleDetailList": [FULL]}), POLICY,
                                  env={"EXCLUDE_AWS_MANAGED_ROLES": "true"}),
    "no_region": case(on(*LIST, {"Roles": ROLES}), on(*DETAILS, {"RoleDetailList": [FULL]}), POLICY, region=""),
    "list_denied": case(on(*LIST, error="AccessDenied"), NO_POLICY),
    "details_denied": case(on(*LIST, {"Roles": ROLES}), on(*DETAILS, error="AccessDenied"), NO_POLICY),
    # Not a failure of the run, but its text still takes part in the failure code.
    "policy_denied": case(on(*LIST, {"Roles": []}), on(*DETAILS, error="Throttling"),
                          on("iam", "get_account_password_policy", error="AccessDenied")),
}
CASES |= ambient_cases(CASES["no_region"])
