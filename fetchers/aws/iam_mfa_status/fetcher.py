#!/usr/bin/env python3
"""AWS IAM MFA status.

Whether the root account and each IAM user have MFA, and whether each MFA device
is a FIDO security key, a hardware TOTP token or a virtual device.

Output: $EVIDENCE_DIR/aws_iam_mfa_status_<target>.json
Optional env (else the ambient identity; the region defaults to us-east-1): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def device_type(serial: Optional[str]) -> str:
    """The shape of the serial number decides the type, as in Prowler:

      arn:<partition>:iam::<acct>:u2f/<name>  -> fido (FIDO/U2F security key)
      arn:<partition>:iam::<acct>:mfa/<name>  -> virtual (authenticator app)
      a bare serial such as GAHT12345678     -> hardware (hardware TOTP token)

    Any other ARN shape is "unknown" rather than guessed.
    """
    if not serial:
        return "unknown"
    if not serial.startswith("arn:"):
        return "hardware"
    if ":u2f/" in serial:
        return "fido"
    return "virtual" if ":mfa/" in serial else "unknown"


def root_account(run: aws.Run) -> Dict[str, Any]:
    # The account summary says whether root has any MFA device. A virtual one has a
    # serial number ending in ":mfa/root-account-mfa-device"; else it is hardware.
    # What was not read is null.
    summary = run.call("iam", "get_account_summary")
    listed = run.call("iam", "list_virtual_mfa_devices")
    enabled = None if summary is None else (summary.get("SummaryMap") or {}).get("AccountMFAEnabled") == 1
    hardware: Optional[bool] = None
    if enabled is False:
        hardware = False
    elif enabled and listed is not None:
        hardware = not any(d["SerialNumber"].endswith(":mfa/root-account-mfa-device")
                           for d in listed.get("VirtualMFADevices") or [])
    return {"RootMFAEnabled": enabled, "RootHardwareMFA": hardware}


def collect(run: aws.Run) -> None:
    run.results["root_account"] = root_account(run)
    listed = run.call("iam", "list_users")
    if listed is None:
        run.results["users"] = None
    for user in (listed or {}).get("Users") or []:
        name = user["UserName"]
        answer = run.call("iam", "list_mfa_devices", UserName=name, label=f"aws iam list-mfa-devices ({name}) failed")
        # A user whose devices could not be read is left out: [] means the user has none.
        if answer is None:
            continue
        devices = answer.get("MFADevices") or []
        run.results["users"].append({
            "UserName": name,
            "MFAEnabled": bool(devices),
            "MFADevices": [{"SerialNumber": d.get("SerialNumber"), "EnableDate": d.get("EnableDate"),
                            "Type": device_type(d.get("SerialNumber"))} for d in devices],
        })


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_iam_mfa_status", collect, results={"root_account": {}, "users": []},
                             regional=False, default_region="us-east-1"))
