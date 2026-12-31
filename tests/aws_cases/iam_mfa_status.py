from tests.aws_parity import ambient_cases, case, on

SINCE_BASH = "what was not read is null or UNKNOWN"

SUMMARY, VIRTUAL = ("iam", "get_account_summary"), ("iam", "list_virtual_mfa_devices")
USERS, DEVICES = ("iam", "list_users"), ("iam", "list_mfa_devices")
ACCOUNT = "arn:aws-us-gov:iam::111122223333"
ROOT_VIRTUAL = f"{ACCOUNT}:mfa/root-account-mfa-device"
ON, OFF = on(*SUMMARY, {"SummaryMap": {"Users": 3, "AccountMFAEnabled": 1}}), on(*SUMMARY, {"SummaryMap": {"AccountMFAEnabled": 0}})
NO_USERS = on(*USERS, {"Users": []})


def users(*names: str) -> dict:
    return {"Users": [{"Path": "/", "UserName": n, "UserId": "AIDA" + n, "Arn": f"{ACCOUNT}:user/{n}",
                       "CreateDate": "2026-01-01T00:00:00+00:00"} for n in names]}


def virtual(*serials: str) -> dict:
    return {"VirtualMFADevices": [{"SerialNumber": s} for s in serials]}


def devices(user: str, *pages: list[str], **kwargs) -> dict:
    return on(*DEVICES, *({"MFADevices": [{"UserName": user, "SerialNumber": s, "EnableDate": "2026-01-02T00:00:00+00:00"}
                                          for s in page]} for page in pages), when={"UserName": user}, **kwargs)


ALICE = [f"{ACCOUNT}:u2f/user/alice/key-1", f"{ACCOUNT}:mfa/alice", "GAHT12345678", f"{ACCOUNT}:sms-mfa/alice", ""]
CASES = {
    "empty": case(OFF, on(*VIRTUAL, virtual()), NO_USERS),
    "populated": case(ON, on(*VIRTUAL, virtual(f"{ACCOUNT}:mfa/alice"), virtual(f"{ACCOUNT}:mfa/bob")),
                      on(*USERS, users("alice", "bob"), users("carol")),
                      devices("alice", ALICE[:3], ALICE[3:]), devices("bob", []),
                      # A u2f path that also holds ":mfa/", and serials that only look like an ARN.
                      devices("carol", [f"{ACCOUNT}:u2f/user/:mfa/key", "x-arn:aws:iam::1:mfa/x"])),
    "missing_device_fields": case(ON, on(*VIRTUAL, virtual()), on(*USERS, users("alice")),
                                  on(*DEVICES, {"MFADevices": [{"UserName": "alice"}]})),
    "root_virtual_device": case(ON, on(*VIRTUAL, virtual(f"{ACCOUNT}:mfa/alice"), virtual(ROOT_VIRTUAL)), NO_USERS),
    "root_virtual_device_not_enabled": case(OFF, on(*VIRTUAL, virtual(ROOT_VIRTUAL)), NO_USERS),
    "root_device_name_is_a_suffix": case(ON, on(*VIRTUAL, virtual(ROOT_VIRTUAL + "-2")), NO_USERS),
    "summary_without_mfa": case(on(*SUMMARY, {"SummaryMap": {"Users": 0}}), on(*VIRTUAL, virtual()), NO_USERS),
    "summary_denied": case(on(*SUMMARY, error="AccessDenied"), on(*VIRTUAL, virtual()), NO_USERS),
    "virtual_denied": case(ON, on(*VIRTUAL, error="AccessDenied"), NO_USERS),
    "users_denied": case(ON, on(*VIRTUAL, virtual()), on(*USERS, error="AccessDenied")),
    "one_user_denied": case(ON, on(*VIRTUAL, virtual()), on(*USERS, users("alice", "bob", "carol")),
                            devices("alice", ["GAHT1"]), devices("bob", error="Throttling"), devices("carol", [])),
    "all_denied": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*SUMMARY, error="ExpiredToken"),
                       on(*VIRTUAL, error="ExpiredToken"), on(*USERS, error="ExpiredToken")),
    "no_region": case(OFF, on(*VIRTUAL, virtual()), NO_USERS, region=""),
}
CASES |= ambient_cases(CASES["no_region"])
