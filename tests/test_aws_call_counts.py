"""AWS fetchers whose call count must not grow with the account.

A customer's Landing Zone Accelerator accounts, with thousands of EBS snapshots
under AWS Backup and DLM, ran ebs_snapshot_status past the runner's 600s
timeout: it made one CLI call per snapshot. The fix made the count constant, and
these tests hold it there. Each runs the real fetcher against a fake `aws` on
PATH at two account sizes and asserts the number of calls is the same.

The fake answers with responses already shaped the way the fetcher's --query
asks for them, so it needs no JMESPath. It is keyed on "service operation", plus
a marker for the one call that differs only by a flag.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
AWS_FETCHERS = REPO_ROOT / "fetchers" / "aws"

pytestmark = [pytest.mark.shell_only, pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("jq")), reason="requires bash and jq"
)]

FAKE_AWS = r"""#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
with open(os.environ["FAKE_AWS_LOG"], "a") as f:
    f.write(" ".join(args) + "\n")
key = " ".join(args[:2])
if "--restorable-by-user-ids" in args:
    key += " public"
responses = json.load(open(os.environ["FAKE_AWS_RESPONSES"]))
if key not in responses:
    sys.stderr.write("fake aws: no response for " + key + "\n")
    sys.exit(254)
print(json.dumps(responses[key]))
"""

IDENTITY = {"Account": "111122223333", "Arn": "arn:aws:iam::111122223333:role/test"}


def _run(tmp_path: Path, fetcher: str, responses: dict) -> tuple[int, dict]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    exe = bin_dir / "aws"
    exe.write_text(FAKE_AWS)
    exe.chmod(0o755)
    resp_file = tmp_path / "responses.json"
    resp_file.write_text(json.dumps({"sts get-caller-identity": IDENTITY, **responses}))
    log = tmp_path / "calls.log"
    log.write_text("")
    evidence = tmp_path / "evidence"
    env = {
        k: v for k, v in os.environ.items() if not k.startswith("AWS_")
    } | {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "FAKE_AWS_LOG": str(log),
        "FAKE_AWS_RESPONSES": str(resp_file),
        "EVIDENCE_DIR": str(evidence),
        "AWS_DEFAULT_REGION": "us-east-1",
    }
    # cwd is tmp_path so the fetcher's `[ -f .env ]` never sources the repo's.
    r = subprocess.run(
        ["bash", str(AWS_FETCHERS / fetcher / "fetcher.sh")],
        cwd=tmp_path, env=env, capture_output=True, text=True,
    )
    assert r.returncode == 0, r.stderr
    (out,) = evidence.glob("*.json")
    return len(log.read_text().splitlines()), json.loads(out.read_text())


def _ebs(n_snapshots: int) -> dict:
    snaps = [
        {"SnapshotId": f"snap-{i}", "VolumeId": f"vol-{i % 7}", "Encrypted": i % 2 == 0,
         "StartTime": "2026-01-01T00:00:00.000Z"}
        for i in range(n_snapshots)
    ]
    return {
        "ec2 describe-snapshots": snaps,
        "ec2 describe-snapshots public": [s["SnapshotId"] for s in snaps if s["SnapshotId"].endswith("3")],
        "ec2 describe-volumes": [{"VolumeId": f"vol-{j}", "Encrypted": True} for j in range(9)],
    }


def test_ebs_snapshot_status_makes_the_same_calls_at_any_snapshot_count(tmp_path):
    (tmp_path / "small").mkdir()
    (tmp_path / "large").mkdir()
    small, _ = _run(tmp_path / "small", "ebs_snapshot_status", _ebs(20))
    large, payload = _run(tmp_path / "large", "ebs_snapshot_status", _ebs(400))
    assert small == large == 4

    by_volume = {r["VolumeId"]: r for r in payload["results"]}
    assert by_volume["vol-3"]["HasSnapshot"] is True
    assert by_volume["vol-8"] == {"VolumeId": "vol-8", "Encrypted": True, "HasSnapshot": False, "Snapshots": []}
    snaps = [s for r in payload["results"] for s in r["Snapshots"]]
    assert len(snaps) == 400
    assert {s["SnapshotId"] for s in snaps if s["Public"]} == {f"snap-{i}" for i in range(400) if str(i).endswith("3")}
    assert list(snaps[0]) == ["SnapshotId", "VolumeId", "Encrypted", "StartTime", "Public"]


# ---- security groups

# ---- IAM

def test_iam_mfa_status_tells_security_keys_from_virtual_devices(tmp_path):
    # Before 0.2.0 every ARN serial was "virtual", so a FIDO security key
    # (arn:...:u2f/...), the phishing-resistant factor, read as an app.
    acct = "arn:aws:iam::111122223333"
    devices = [
        [f"{acct}:u2f/user/alice/yubikey-ABCDEFGHIJKLMNOPQRSTUVWXYZ", "2026-01-01T00:00:00Z"],
        [f"{acct}:mfa/alice-phone", "2026-01-02T00:00:00Z"],
        ["GAHT12345678", "2026-01-03T00:00:00Z"],
        ["arn:aws-us-gov:iam::111122223333:u2f/user/alice/key2", "2026-01-04T00:00:00Z"],
        [f"{acct}:sms-mfa/alice", "2026-01-05T00:00:00Z"],
    ]
    _, payload = _run(tmp_path, "iam_mfa_status", {
        "iam get-account-summary": {"AccountMFAEnabled": 1},
        "iam list-virtual-mfa-devices": [],
        "iam list-users": ["alice"],
        "iam list-mfa-devices": devices,
    })
    (user,) = payload["results"]["users"]
    assert user["MFAEnabled"] is True
    assert [d["Type"] for d in user["MFADevices"]] == ["fido", "virtual", "hardware", "fido", "unknown"]
    assert all(list(d) == ["SerialNumber", "EnableDate", "Type"] for d in user["MFADevices"])
    assert payload["results"]["root_account"] == {"RootMFAEnabled": True, "RootHardwareMFA": True}


def test_iam_policies_lists_boundary_use_apart_from_attachments(tmp_path):
    # Before 0.3.0 an entity that only used the policy as its permissions
    # boundary was listed under AttachedUsers / AttachedRoles.
    arn = "arn:aws:iam::111122223333:policy/guardrail"
    other = "arn:aws:iam::111122223333:policy/other"
    policy = {
        "PolicyName": "guardrail", "PolicyId": "ANPA0", "Arn": arn,
        "CreateDate": "2024-01-01T00:00:00Z", "UpdateDate": "2024-01-01T00:00:00Z",
        "PolicyVersionList": [{"IsDefaultVersion": True, "Document": {"Version": "2012-10-17", "Statement": []}}],
    }
    _, payload = _run(tmp_path, "iam_policies", {
        "iam list-policies": [arn],
        "iam get-account-authorization-details": {
            "Policies": [policy],
            "Users": [
                {"Name": "attaches", "Attached": [arn], "Boundary": None},
                {"Name": "bounded", "Attached": [other], "Boundary": arn},
                {"Name": "both", "Attached": [arn], "Boundary": arn},
                {"Name": "neither", "Attached": None, "Boundary": other},
            ],
            "Groups": [{"Name": "ops", "Attached": [arn]}],
            "Roles": [
                {"Name": "app", "Attached": [], "Boundary": arn},
                {"Name": "admin", "Attached": [arn], "Boundary": None},
            ],
        },
    })
    (result,) = payload["results"]
    assert result["AttachedGroups"] == ["ops"]
    assert result["AttachedUsers"] == ["attaches", "both"]
    assert result["AttachedRoles"] == ["admin"]
    assert result["BoundaryUsers"] == ["bounded", "both"]
    assert result["BoundaryRoles"] == ["app"]
    # The new keys are appended, so patterns that read the existing order still match.
    assert list(result)[-5:] == ["AttachedGroups", "AttachedUsers", "AttachedRoles", "BoundaryUsers", "BoundaryRoles"]
