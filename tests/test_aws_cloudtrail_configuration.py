"""aws_cloudtrail_configuration reads every trail, whatever its home region.

`list-trails` returns the trails of every region. Before 0.1.1 the fetcher
looked each one up by name, and CloudTrail finds a trail by name only in its
home region, so a trail homed elsewhere failed with TrailNotFoundException and
was left out. By ARN the lookup works from any region. The fake `aws` below
answers the way CloudTrail does, and the test runs the real fetcher against it.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
FETCHER = REPO_ROOT / "fetchers" / "aws" / "cloudtrail_configuration" / "fetcher.sh"

pytestmark = pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("jq")), reason="requires bash and jq"
)

# A trail is found by its ARN from any region, and by its name only in its home region.
FAKE_AWS = r"""#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
op = " ".join(args[:2])
state = json.load(open(os.environ["FAKE_AWS_STATE"]))
region = os.environ["AWS_DEFAULT_REGION"]
if op == "sts get-caller-identity":
    print(json.dumps({"Account": "111122223333", "Arn": "arn:aws:iam::111122223333:role/test"}))
    sys.exit(0)
if op == "cloudtrail list-trails":
    print(json.dumps([[t["Name"], t["TrailARN"]] for t in state["trails"]]))
    sys.exit(0)
if op in ("cloudtrail get-trail", "cloudtrail get-trail-status"):
    name = args[args.index("--name") + 1]
    for t in state["trails"]:
        if name == t["TrailARN"] or (name == t["Name"] and t["HomeRegion"] == region):
            print(json.dumps({"Trail": t} if op.endswith("get-trail") else {"IsLogging": True}))
            sys.exit(0)
    sys.stderr.write("An error occurred (TrailNotFoundException) when calling the GetTrail operation: "
                     "Unknown trail: " + name + "\n")
    sys.exit(254)
sys.stderr.write("fake aws: no response for " + op + "\n")
sys.exit(254)
"""


def _trail(name: str, region: str) -> dict:
    return {
        "Name": name,
        "TrailARN": f"arn:aws:cloudtrail:{region}:111122223333:trail/{name}",
        "HomeRegion": region,
        "S3BucketName": f"{name}-logs",
        "IsMultiRegionTrail": False,
        "LogFileValidationEnabled": True,
    }


def test_trail_homed_in_another_region_is_read(tmp_path):
    state = {"trails": [_trail("local", "us-east-1"), _trail("remote", "us-east-2")]}

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    exe = bin_dir / "aws"
    exe.write_text(FAKE_AWS)
    exe.chmod(0o755)
    state_file = tmp_path / "state.json"
    state_file.write_text(json.dumps(state))
    evidence = tmp_path / "evidence"
    env = {k: v for k, v in os.environ.items() if not k.startswith("AWS_")} | {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "FAKE_AWS_STATE": str(state_file),
        "EVIDENCE_DIR": str(evidence),
        "AWS_DEFAULT_REGION": "us-east-1",
    }
    # cwd is tmp_path so the fetcher's `[ -f .env ]` never sources the repo's.
    r = subprocess.run(["bash", str(FETCHER)], cwd=tmp_path, env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr

    (out,) = evidence.glob("*.json")
    results = json.loads(out.read_text())["results"]
    assert set(results["trail_details"]) == {"local", "remote"}
    assert results["trail_details"]["remote"]["HomeRegion"] == "us-east-2"
    assert set(results["trail_status"]) == {"local", "remote"}
    assert results["summary"]["trail_count"] == 2
    assert results["summary"]["enabled_trails"] == 2
    assert set(results["summary"]["trails"]) == {"local", "remote"}
