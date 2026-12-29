from tests.aws_parity import ambient_cases, case, on

USERS, GROUPS, DETAILS = ("iam", "list_users"), ("iam", "list_groups"), ("iam", "get_account_authorization_details")
KEYS, DEVICES, LOGIN = ("iam", "list_access_keys"), ("iam", "list_mfa_devices"), ("iam", "get_login_profile")
DATE = "2026-01-01T00:00:00+00:00"
DOC = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}
ADMIN = {"PolicyName": "AdministratorAccess", "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}
READ = {"PolicyName": "ReadOnlyAccess", "PolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}
INLINE = [{"PolicyName": "one", "PolicyDocument": DOC}, {"PolicyName": "two"}]
BOUNDARY = {"PermissionsBoundaryType": "Policy", "PermissionsBoundaryArn": "arn:aws:iam::111122223333:policy/edge"}


def user(name: str, **extra) -> dict:
    return {"Path": "/", "UserName": name, "UserId": "AIDA" + name, "Arn": "arn:aws:iam::111122223333:user/" + name,
            "CreateDate": DATE, **extra}


def group(name: str) -> dict:
    return {"Path": "/", "GroupName": name, "GroupId": "AGPA" + name, "Arn": "arn:aws:iam::111122223333:group/" + name,
            "CreateDate": DATE}


def keys(name: str, *pages: list, **kwargs) -> dict:
    return on(*KEYS, *({"AccessKeyMetadata": page} for page in pages), when={"UserName": name}, **kwargs)


def devices(name: str, *pages: list, **kwargs) -> dict:
    return on(*DEVICES, *({"MFADevices": page} for page in pages), when={"UserName": name}, **kwargs)


KEY = {"UserName": "ann", "AccessKeyId": "AKIA1", "Status": "Active", "CreateDate": DATE}
DEVICE = {"UserName": "ann", "SerialNumber": "arn:aws:iam::111122223333:mfa/ann", "EnableDate": DATE}
HAS_LOGIN = on(*LOGIN, {"LoginProfile": {"UserName": "ann", "CreateDate": DATE}}, when={"UserName": "ann"})
NO_LOGIN = on(*LOGIN, error="NoSuchEntity")
NONE = [on(*KEYS, {"AccessKeyMetadata": []}), on(*DEVICES, {"MFADevices": []}), NO_LOGIN]
NO_USERS, NO_GROUPS = on(*USERS, {"Users": []}), on(*GROUPS, {"Groups": []})
DETAIL_PAGES = [
    {"UserDetailList": [{"UserName": "bob", "GroupList": ["ops", "dev"], "AttachedManagedPolicies": [], "UserPolicyList": []}],
     "GroupDetailList": [{"GroupName": "ops", "AttachedManagedPolicies": [ADMIN, READ], "GroupPolicyList": INLINE}]},
    {"UserDetailList": [{"UserName": "ann", "GroupList": [], "AttachedManagedPolicies": [READ, ADMIN], "UserPolicyList": INLINE,
                         "PermissionsBoundary": BOUNDARY}, {"UserName": "cat"}],
     "GroupDetailList": [{"GroupName": "dev"}]}]
CASES = {
    "empty": case(NO_USERS, NO_GROUPS),
    "populated": case(on(*USERS, {"Users": [user("ann", PasswordLastUsed="2026-11-01T00:00:00+00:00"), user("bob")]},
                         {"Users": [user("cat"), user("new")]}),
                      on(*GROUPS, {"Groups": [group("ops")]}, {"Groups": [group("dev"), group("new")]}),
                      on(*DETAILS, *DETAIL_PAGES), HAS_LOGIN,
                      keys("ann", [KEY], [{**KEY, "AccessKeyId": "AKIA2", "Status": "Inactive"}, {"AccessKeyId": "AKIA3"}]),
                      devices("ann", [DEVICE], [{"SerialNumber": "GAHT1"}]), *NONE),
    "boundary_without_arn": case(on(*USERS, {"Users": [user("ann")]}), NO_GROUPS, on(*DETAILS, {"UserDetailList": [
        {"UserName": "ann", "PermissionsBoundary": {}}], "GroupDetailList": []}), *NONE),
    "groups_only": case(NO_USERS, on(*GROUPS, {"Groups": [group("ops")]}), on(*DETAILS, *DETAIL_PAGES)),
    "users_denied": case(on(*USERS, error="AccessDenied"), on(*GROUPS, {"Groups": [group("ops")]}), on(*DETAILS, *DETAIL_PAGES)),
    "groups_denied": case(on(*USERS, {"Users": [user("ann")]}), on(*GROUPS, error="AccessDenied"), on(*DETAILS, *DETAIL_PAGES), *NONE),
    "lists_denied": case(on(*USERS, error="AccessDenied"), on(*GROUPS, error="AccessDenied")),
    "details_denied": case(on(*USERS, {"Users": [user("ann")]}), on(*GROUPS, {"Groups": [group("ops")]}),
                           on(*DETAILS, error="AccessDenied"), HAS_LOGIN, *NONE),
    "details_second_page_fails": case(on(*USERS, {"Users": [user("bob")]}), NO_GROUPS,
                                      on(*DETAILS, DETAIL_PAGES[0], error="Throttling", on_page=1), *NONE),
    "one_user_denied": case(on(*USERS, {"Users": [user("ann"), user("bob"), user("cat")]}), NO_GROUPS, on(*DETAILS, *DETAIL_PAGES),
                            keys("bob", error="AccessDenied"), devices("bob", error="AccessDenied"), HAS_LOGIN,
                            keys("cat", [{**KEY, "UserName": "cat"}]), devices("cat", error="Throttling"), *NONE),
    # The run passes and the login profile reads false: the bash did not tell a denied read from none.
    "login_profile_denied": case(on(*USERS, {"Users": [user("ann")]}), NO_GROUPS, on(*DETAILS, *DETAIL_PAGES),
                                 on(*LOGIN, error="AccessDenied"), *NONE),
    "no_region": case(NO_USERS, NO_GROUPS, region=""),
}
CASES |= ambient_cases(CASES["no_region"])
