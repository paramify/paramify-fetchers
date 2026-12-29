#!/usr/bin/env python3
"""AWS IAM account password policy.

Minimum length, complexity requirements, reuse prevention, maximum age and the
change and expiry settings.

Output: $EVIDENCE_DIR/aws_iam_password_policy_<target>.json
Optional env (else the ambient identity; the region defaults to us-east-1): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

FIELDS = ("MinimumPasswordLength", "RequireSymbols", "RequireNumbers", "RequireUppercaseCharacters",
          "RequireLowercaseCharacters", "AllowUsersToChangePassword", "ExpirePasswords", "MaxPasswordAge",
          "PasswordReusePrevention", "HardExpiry")


def collect(run: aws.Run) -> None:
    answer = run.call("iam", "get_account_password_policy", label=False)
    if answer is not None:
        policy = answer.get("PasswordPolicy") or {}
        run.results = {"PasswordPolicyExists": True, **{field: policy.get(field) for field in FIELDS}}
    elif "NoSuchEntity" in run.error:
        # No custom policy: the account uses the IAM default. That is evidence, not a failure.
        run.results = {"PasswordPolicyExists": False}
    else:
        run.fail("aws iam get-account-password-policy failed")


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_iam_password_policy", collect, results={}, regional=False, default_region="us-east-1"))
