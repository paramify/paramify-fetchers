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


# ---- security groups

# ---- IAM
