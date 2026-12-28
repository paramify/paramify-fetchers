"""aws_ec2_instance_inventory names the AMI behind each instance.

An AMI can disappear while an instance still runs from it. The fake AWS below
answers describe-images as EC2 does for a filter: an unknown ID is only left out
of the answer. It answers only a call that filters on the image IDs and asks for
deprecated and disabled AMIs, because EC2 leaves those out otherwise. Every test
runs the real fetcher against the fake.
"""
from __future__ import annotations

from pathlib import Path

import pytest

pytest.importorskip("boto3")

from tests import aws_parity  # noqa: E402
from tests.aws_fake import on  # noqa: E402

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


def _rules(state: dict) -> list[dict]:
    if state.get("deny_instances"):
        return [on("ec2", "describe_instances", error="UnauthorizedOperation")]
    rules = [on("ec2", "describe_instances", {"Reservations": [{"Instances": [i]} for i in state["instances"]]})]
    known = {i["ImageId"]: i for i in state["images"]}
    ids = sorted({i["ImageId"] for i in state["instances"]})
    for start in range(0, len(ids), 100):
        batch = ids[start:start + 100]
        asked = {"Filters": [{"Name": "image-id", "Values": batch}], "IncludeDeprecated": True, "IncludeDisabled": True}
        denied = state.get("deny_images_with") in ("any", *batch)
        rules.append(on("ec2", "describe_images", {"Images": [known[i] for i in batch if i in known]}, when=asked,
                        error="UnauthorizedOperation" if denied else ""))
    return rules


def _run(tmp_path: Path, state: dict) -> tuple[dict, dict, list]:
    run = aws_parity.run_python("ec2_instance_inventory", aws_parity.case(*_rules(state)), tmp_path)
    (evidence,) = run["files"].values()
    assert run["calls"] == len(run["requests"])  # no request is repeated
    return run, evidence["results"], run["requests"]


def _image_calls(calls: list) -> list:
    return [c for c in calls if c[1] == "describe_images"]


def test_each_instance_names_its_ami_and_boot_configuration(tmp_path):
    options = {"State": "applied", "HttpTokens": "required", "HttpPutResponseHopLimit": 2, "HttpEndpoint": "enabled"}
    run, results, calls = _run(tmp_path, {
        "instances": [
            _instance("i-1", "ami-1", BootMode="uefi-preferred", CurrentInstanceBootMode="uefi", TpmSupport="v2.0",
                      MetadataOptions=options),
            _instance("i-2", "ami-1", CurrentInstanceBootMode="legacy-bios"),
        ],
        "images": [_image("ami-1", OwnerId="333333333333", ImageOwnerAlias="amazon", Public=True,
                          DeprecationTime="2026-06-01T00:00:00.000Z")],
    })
    assert run["exit"] == 0, run["stderr"]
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
    run, results, _ = _run(tmp_path, {
        "instances": [_instance("i-1", "ami-gone"), _instance("i-2", "ami-here"), _instance("i-3", "ami-disabled")],
        "images": [_image("ami-here"), _image("ami-disabled", State="disabled")],
    })
    assert run["exit"] == 0, run["stderr"]
    assert [i["ImageStatus"] for i in results["instances"]] == ["not_found", "found", "found"]
    assert results["instances"][0]["ImageId"] == "ami-gone" and results["instances"][0]["ImageName"] is None
    images = {i["ImageId"]: i for i in results["images"]}
    assert images["ami-gone"] == {"ImageId": "ami-gone", "ImageStatus": "not_found", **dict.fromkeys(AMI_FIELDS)}
    assert images["ami-disabled"]["State"] == "disabled"
    assert images["ami-here"]["Public"] is False  # false is kept, not turned into null


def test_denied_images_are_read_failed_and_the_instances_are_kept(tmp_path):
    run, results, _ = _run(tmp_path, {
        "instances": [_instance("i-1", "ami-1")], "images": [_image("ami-1")], "deny_images_with": "any"})
    assert run["exit"] == 1
    reason = run["failure"]
    assert reason["code"] == "not_authorized" and "describe-images" in reason["error"]
    (instance,) = results["instances"]
    assert instance["InstanceId"] == "i-1" and instance["ImageId"] == "ami-1"
    assert instance["ImageStatus"] == "read_failed" and instance["ImageOwnerId"] is None
    assert results["images"] == [{"ImageId": "ami-1", "ImageStatus": "read_failed", **dict.fromkeys(AMI_FIELDS)}]


def test_many_amis_are_read_in_batches_and_one_failed_batch_is_marked(tmp_path):
    ids = [f"ami-{n:04d}" for n in range(250)]
    run, results, calls = _run(tmp_path, {
        "instances": [_instance(f"i-{n}", id_) for n, id_ in enumerate(ids)],
        "images": [_image(id_) for id_ in ids], "deny_images_with": "ami-0120"})
    assert run["exit"] == 1
    assert len(_image_calls(calls)) == 3
    statuses = [i["ImageStatus"] for i in results["images"]]
    assert statuses == ["found"] * 100 + ["read_failed"] * 100 + ["found"] * 50
    assert len(results["instances"]) == 250


def test_no_instances_is_empty_and_unlisted_instances_are_null(tmp_path):
    (tmp_path / "none").mkdir()
    (tmp_path / "denied").mkdir()
    run, results, calls = _run(tmp_path / "none", {"instances": [], "images": []})
    assert run["exit"] == 0, run["stderr"]
    assert results["instances"] == [] and results["images"] == [] and not _image_calls(calls)

    run, results, _ = _run(tmp_path / "denied", {"deny_instances": True, "images": []})
    assert run["exit"] == 1
    assert results["images"] is None


def test_an_answer_without_reservations_is_no_instances(tmp_path):
    # The bash version could not render this answer and failed the run.
    run = aws_parity.run_python("ec2_instance_inventory", aws_parity.case(on("ec2", "describe_instances", {})), tmp_path)
    (evidence,) = run["files"].values()
    assert run["exit"] == 0
    assert evidence["results"]["instances"] == [] and evidence["results"]["images"] == []
