from tests.aws_parity import ambient_cases, case, on

OP = ("iam", "get_account_password_policy")
FULL = {"MinimumPasswordLength": 14, "RequireSymbols": True, "RequireNumbers": True, "RequireUppercaseCharacters": True,
        "RequireLowercaseCharacters": True, "AllowUsersToChangePassword": True, "ExpirePasswords": True,
        "MaxPasswordAge": 90, "PasswordReusePrevention": 24, "HardExpiry": True}
CASES = {
    # No custom policy is an answer, not a failure.
    "empty": case(on(*OP, error="NoSuchEntity")),
    "populated": case(on(*OP, {"PasswordPolicy": FULL})),
    "optional_fields_missing": case(on(*OP, {"PasswordPolicy": {"MinimumPasswordLength": 6, "ExpirePasswords": False}})),
    "false_and_zero": case(on(*OP, {"PasswordPolicy": {k: 0 if isinstance(v, int) and v > 1 else False
                                                       for k, v in FULL.items()}})),
    "denied": case(on(*OP, error="AccessDenied")),
    "throttled": case(on(*OP, error="Throttling")),
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*OP, error="NoSuchEntity")),
    "no_region": case(on(*OP, {"PasswordPolicy": FULL}), region=""),
}
CASES |= ambient_cases(CASES["no_region"])
