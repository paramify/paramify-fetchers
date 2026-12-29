"""A setting that AWS refused to show is null and fails the run. One that does not exist reads as none."""
from __future__ import annotations

import pytest

from tests import aws_parity
from tests.aws_fake import on

DATE = "2026-01-01T00:00:00+00:00"
BUCKET = [on("s3", "list_buckets", {"Buckets": [{"Name": "a", "CreationDate": DATE}]})]
VAULT = [on("glacier", "list_vaults", {"VaultList": [{"VaultName": "a", "VaultARN": "arn:a"}]})]
USER = [on("iam", "list_users", {"Users": [{"UserName": "a", "CreateDate": DATE}]}), on("iam", "list_groups", {"Groups": []}),
        on("iam", "get_account_authorization_details", {"UserDetailList": [{"UserName": "a"}], "GroupDetailList": []}),
        on("iam", "list_access_keys", {"AccessKeyMetadata": []}), on("iam", "list_mfa_devices", {"MFADevices": []})]


@pytest.mark.parametrize("fetcher, given, call, absent, read, none", [
    ("s3_encryption_status", BUCKET, ("s3", "get_bucket_encryption"), "ServerSideEncryptionConfigurationNotFoundError",
     lambda r: [r["storage_inventory"]["object"][0]["encrypted"], r["summary"]["encrypted_storage"], r["summary"]["encryption_percentage"]],
     [False, 0, 0]),
    ("iam_users_groups", USER, ("iam", "get_login_profile"), "NoSuchEntity", lambda r: [r["users"][0]["HasLoginProfile"]], [False]),
    ("glacier_encryption_status", [*VAULT, on("glacier", "get_vault_lock", error="ResourceNotFoundException")],
     ("glacier", "get_vault_access_policy"), "ResourceNotFoundException", lambda r: [r[0]["access_policy"]], [{}]),
    ("glacier_encryption_status", [*VAULT, on("glacier", "get_vault_access_policy", error="ResourceNotFoundException")],
     ("glacier", "get_vault_lock"), "ResourceNotFoundException", lambda r: [r[0]["vault_lock"]], [{"state": "None", "policy": {}}]),
])
def test_denied_is_not_none(tmp_path, fetcher, given, call, absent, read, none):
    for error, code, expected in ((absent, 0, none), ("AccessDenied", 1, [None] * len(none))):
        (tmp_path / error).mkdir()
        run = aws_parity.run_python(fetcher, aws_parity.case(*given, on(*call, error=error)), tmp_path / error)
        (evidence,) = run["files"].values()
        assert (run["exit"], read(evidence["results"])) == (code, expected), error
        assert code == 0 or run["failure"]["code"] == "not_authorized"


@pytest.mark.parametrize("operation, field", [("list_access_keys", "AccessKeys"), ("list_mfa_devices", "MFADevices")])
def test_a_denied_list_of_a_user_is_null(tmp_path, operation, field):
    rules = [rule for rule in USER if rule["operation"] != operation]
    run = aws_parity.run_python("iam_users_groups", aws_parity.case(
        *rules, on("iam", operation, error="AccessDenied"), on("iam", "get_login_profile", error="NoSuchEntity")), tmp_path)
    (evidence,) = run["files"].values()
    assert (run["exit"], evidence["results"]["users"][0][field]) == (1, None)
