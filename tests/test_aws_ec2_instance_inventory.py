"""aws_ec2_instance_inventory names the AMI behind each instance.

An AMI can disappear while an instance still runs from it. The fake `aws` below
answers describe-images as EC2 does: an unknown ID fails the whole call when it
is passed with --image-ids, and is only left out when it is passed in a filter.
A deprecated or disabled AMI is left out too unless the call asks for it. Every
test runs the real fetcher against the fake.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
FETCHER = REPO_ROOT / "fetchers" / "aws" / "ec2_instance_inventory" / "fetcher.sh"

pytestmark = [pytest.mark.shell_only, pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("jq")), reason="requires bash and jq"
)]

FAKE_AWS = r"""#!/usr/bin/env python3
import json, os, re, sys
args = sys.argv[1:]
op = " ".join(args[:2])
state = json.load(open(os.environ["FAKE_AWS_STATE"]))
with open(os.environ["FAKE_AWS_LOG"], "a") as f:
    f.write(" ".join(args) + "\n")

def fail(code, operation):
    sys.stderr.write(f"An error occurred ({code}) when calling the {operation} operation: fake\n")
    sys.exit(254)

def project(record):  # the {Key:Path} projection at the end of --query
    query = args[args.index("--query") + 1]
    out = {}
    for pair in query[query.rindex("{") + 1:query.rindex("}")].split(","):
        key, path = pair.split(":")
        value = record
        for part in path.split("."):
            value = (value or {}).get(part)
        out[key] = value
    return out

if op == "sts get-caller-identity":
    print(json.dumps({"Account": "111111111111", "Arn": "arn:aws-us-gov:iam::111111111111:role/example-role"}))
elif op == "ec2 describe-instances":
    if state.get("deny_instances"):
        fail("UnauthorizedOperation", "DescribeInstances")
    print(json.dumps([[project(i)] for i in state["instances"]]))
elif op == "ec2 describe-images":
    known = {i["ImageId"]: i for i in state["images"]}
    if "--image-ids" in args:
        ids = [a for a in args if a.startswith("ami-")]
        if any(i not in known for i in ids):
            fail("InvalidAMIID.NotFound", "DescribeImages")
    else:
        ids = re.search(r"Name=image-id,Values=(\S+)", " ".join(args)).group(1).split(",")
    if len(ids) > 200:
        fail("FilterLimitExceeded", "DescribeImages")
    if state.get("deny_images_with") in ids or state.get("deny_images_with") == "any":
        fail("UnauthorizedOperation", "DescribeImages")
    found = [known[i] for i in ids if i in known]
    if "--include-deprecated" not in args:
        found = [i for i in found if not i.get("DeprecationTime")]
    if "--include-disabled" not in args:
        found = [i for i in found if i["State"] != "disabled"]
    print(json.dumps([project(i) for i in found]))
else:
    fail("AccessDenied", op)
"""

AMI_FIELDS = ("Name", "OwnerId", "ImageOwnerAlias", "CreationDate", "DeprecationTime", "Public", "State")


def _instance(id_: str, image_id: str, **extra) -> dict:
    return {
        "InstanceId": id_, "InstanceType": "m6i.large", "State": {"Name": "running"}, "PlatformDetails": "Linux/UNIX",
        "LaunchTime": "2026-11-01T00:00:00+00:00", "SubnetId": "subnet-example", "VpcId": "vpc-example",
        "PrivateIpAddress": "10.0.0.4", "Tags": [{"Key": "Name", "Value": id_}], "ImageId": image_id,
    } | extra


def _image(id_: str, **extra) -> dict:
    return {"ImageId": id_, "Name": f"name-{id_}", "OwnerId": "222222222222", "CreationDate": "2026-01-01T00:00:00.000Z",
            "Public": False, "State": "available"} | extra


def _run(tmp_path: Path, state: dict):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    exe = bin_dir / "aws"
    exe.write_text(FAKE_AWS)
    exe.chmod(0o755)
    state_file, log, status = tmp_path / "state.json", tmp_path / "calls.log", tmp_path / "status.json"
    state_file.write_text(json.dumps(state))
    env = {k: v for k, v in os.environ.items() if not k.startswith("AWS_")} | {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "FAKE_AWS_STATE": str(state_file),
        "FAKE_AWS_LOG": str(log),
        "EVIDENCE_DIR": str(tmp_path / "evidence"),
        "FETCHER_STATUS_FILE": str(status),
        "AWS_DEFAULT_REGION": "us-gov-west-1",
    }
    # cwd is tmp_path so the fetcher's `[ -f .env ]` never sources the repo's.
    proc = subprocess.run(["bash", str(FETCHER)], cwd=tmp_path, env=env, capture_output=True, text=True)
    (out,) = (tmp_path / "evidence").glob("*.json")
    return proc, json.loads(out.read_text())["results"], log.read_text().splitlines(), status


def _image_calls(calls: list[str]) -> list[str]:
    return [c for c in calls if c.startswith("ec2 describe-images")]


def test_each_instance_names_its_ami_and_boot_configuration(tmp_path):
    options = {"State": "applied", "HttpTokens": "required", "HttpPutResponseHopLimit": 2, "HttpEndpoint": "enabled"}
    proc, results, calls, _ = _run(tmp_path, {
        "instances": [
            _instance("i-1", "ami-1", BootMode="uefi-preferred", CurrentInstanceBootMode="uefi", TpmSupport="v2.0",
                      MetadataOptions=options),
            _instance("i-2", "ami-1", CurrentInstanceBootMode="legacy-bios"),
        ],
        "images": [_image("ami-1", OwnerId="333333333333", ImageOwnerAlias="amazon", Public=True,
                          DeprecationTime="2026-06-01T00:00:00.000Z")],
    })
    assert proc.returncode == 0, proc.stderr
    first, second = results["instances"]
    assert (first["ImageId"], first["ImageStatus"], first["ImageName"]) == ("ami-1", "found", "name-ami-1")
    assert (first["ImageOwnerId"], first["ImageOwnerAlias"]) == ("333333333333", "amazon")
    assert (first["BootMode"], first["CurrentInstanceBootMode"], first["TpmSupport"]) == ("uefi-preferred", "uefi", "v2.0")
    assert first["MetadataOptions"] == options
    assert second["BootMode"] is None and second["TpmSupport"] is None and second["ImageStatus"] == "found"
    # One record and one lookup for the AMI that both instances use.
    assert results["images"] == [{
        "ImageId": "ami-1", "ImageStatus": "found", "Name": "name-ami-1", "OwnerId": "333333333333",
        "ImageOwnerAlias": "amazon", "CreationDate": "2026-01-01T00:00:00.000Z",
        "DeprecationTime": "2026-06-01T00:00:00.000Z", "Public": True, "State": "available"}]
    assert len(_image_calls(calls)) == 1
    assert results["summary"] == {"total_instances": 2, "running_instances": 2, "stopped_instances": 0}


def test_a_missing_ami_is_not_found_and_does_not_hide_the_others(tmp_path):
    proc, results, _, _ = _run(tmp_path, {
        "instances": [_instance("i-1", "ami-gone"), _instance("i-2", "ami-here"), _instance("i-3", "ami-disabled")],
        "images": [_image("ami-here"), _image("ami-disabled", State="disabled")],
    })
    assert proc.returncode == 0, proc.stderr
    assert [i["ImageStatus"] for i in results["instances"]] == ["not_found", "found", "found"]
    assert results["instances"][0]["ImageId"] == "ami-gone" and results["instances"][0]["ImageName"] is None
    images = {i["ImageId"]: i for i in results["images"]}
    assert images["ami-gone"] == {"ImageId": "ami-gone", "ImageStatus": "not_found", **dict.fromkeys(AMI_FIELDS)}
    assert images["ami-disabled"]["State"] == "disabled"
    assert images["ami-here"]["Public"] is False  # false is kept, not turned into null


def test_denied_images_are_read_failed_and_the_instances_are_kept(tmp_path):
    proc, results, _, status = _run(tmp_path, {
        "instances": [_instance("i-1", "ami-1")], "images": [_image("ami-1")], "deny_images_with": "any"})
    assert proc.returncode == 1
    reason = json.loads(status.read_text())
    assert reason["code"] == "not_authorized" and "describe-images" in reason["error"]
    (instance,) = results["instances"]
    assert instance["InstanceId"] == "i-1" and instance["ImageId"] == "ami-1"
    assert instance["ImageStatus"] == "read_failed" and instance["ImageOwnerId"] is None
    assert results["images"] == [{"ImageId": "ami-1", "ImageStatus": "read_failed", **dict.fromkeys(AMI_FIELDS)}]


def test_many_amis_are_read_in_batches_and_one_failed_batch_is_marked(tmp_path):
    ids = [f"ami-{n:04d}" for n in range(250)]
    proc, results, calls, _ = _run(tmp_path, {
        "instances": [_instance(f"i-{n}", id_) for n, id_ in enumerate(ids)],
        "images": [_image(id_) for id_ in ids], "deny_images_with": "ami-0120"})
    assert proc.returncode == 1
    assert len(_image_calls(calls)) == 3
    statuses = [i["ImageStatus"] for i in results["images"]]
    assert statuses == ["found"] * 100 + ["read_failed"] * 100 + ["found"] * 50
    assert len(results["instances"]) == 250


def test_no_instances_is_empty_and_unlisted_instances_are_null(tmp_path):
    (tmp_path / "none").mkdir()
    (tmp_path / "denied").mkdir()
    proc, results, calls, _ = _run(tmp_path / "none", {"instances": [], "images": []})
    assert proc.returncode == 0, proc.stderr
    assert results["instances"] == [] and results["images"] == [] and not _image_calls(calls)

    proc, results, _, _ = _run(tmp_path / "denied", {"deny_instances": True, "images": []})
    assert proc.returncode == 1
    assert results["images"] is None
