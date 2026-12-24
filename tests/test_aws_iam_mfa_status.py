"""aws_iam_mfa_status tells a FIDO security key from the other MFA devices."""
from __future__ import annotations

import pytest

pytest.importorskip("boto3")

from tests import aws_parity  # noqa: E402
from tests.aws_fake import on  # noqa: E402


def test_iam_mfa_status_tells_security_keys_from_virtual_devices(tmp_path):
    # Before 0.2.0 every ARN serial was "virtual", so a FIDO security key
    # (arn:...:u2f/...), the phishing-resistant factor, read as an app.
    acct = "arn:aws:iam::111122223333"
    devices = [
        (f"{acct}:u2f/user/alice/yubikey-ABCDEFGHIJKLMNOPQRSTUVWXYZ", "2026-01-01T00:00:00Z"),
        (f"{acct}:mfa/alice-phone", "2026-01-02T00:00:00Z"),
        ("GAHT12345678", "2026-01-03T00:00:00Z"),
        ("arn:aws-us-gov:iam::111122223333:u2f/user/alice/key2", "2026-01-04T00:00:00Z"),
        (f"{acct}:sms-mfa/alice", "2026-01-05T00:00:00Z"),
    ]
    run = aws_parity.run_python("iam_mfa_status", aws_parity.case(
        on("iam", "get_account_summary", {"SummaryMap": {"AccountMFAEnabled": 1}}),
        on("iam", "list_virtual_mfa_devices", {"VirtualMFADevices": []}),
        on("iam", "list_users", {"Users": [{"UserName": "alice"}]}),
        on("iam", "list_mfa_devices", {"MFADevices": [{"SerialNumber": s, "EnableDate": d} for s, d in devices]})), tmp_path)
    assert run["exit"] == 0, run["stderr"]
    (payload,) = run["files"].values()
    (user,) = payload["results"]["users"]
    assert user["MFAEnabled"] is True
    assert [d["Type"] for d in user["MFADevices"]] == ["fido", "virtual", "hardware", "fido", "unknown"]
    assert all(list(d) == ["SerialNumber", "EnableDate", "Type"] for d in user["MFADevices"])
    assert payload["results"]["root_account"] == {"RootMFAEnabled": True, "RootHardwareMFA": True}
