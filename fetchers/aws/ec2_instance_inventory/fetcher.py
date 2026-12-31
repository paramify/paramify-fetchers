#!/usr/bin/env python3
"""AWS EC2 instance inventory.

Each EC2 instance in the region with its state, type, platform, network, boot
and metadata service configuration, and the AMI it was launched from. `images`
has one record for each AMI in use.

Output: $EVIDENCE_DIR/aws_ec2_instance_inventory_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

# AMI IDs in one describe-images call.
BATCH = 100
IMAGE_FIELDS = ("Name", "OwnerId", "ImageOwnerAlias", "CreationDate", "DeprecationTime", "Public", "State")


def instance_record(instance: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "InstanceId": instance.get("InstanceId"),
        "InstanceType": instance.get("InstanceType"),
        "State": (instance.get("State") or {}).get("Name"),
        **{key: instance.get(key) for key in (
            "Platform", "PlatformDetails", "LaunchTime", "SubnetId", "VpcId", "PrivateIpAddress", "PublicIpAddress",
            "Tags", "ImageId", "BootMode", "CurrentInstanceBootMode", "TpmSupport", "MetadataOptions")},
    }


class Images:
    """The AMIs in use. `status` tells one that AWS did not return (not_found) from
    one whose read failed (read_failed). Both have null details."""

    def __init__(self) -> None:
        self.found: Dict[str, Dict[str, Any]] = {}
        self.unread: Set[str] = set()

    def read(self, run: aws.Run, ids: List[str]) -> None:
        for start in range(0, len(ids), BATCH):
            batch = ids[start:start + BATCH]
            # The IDs go in a filter, not ImageIds: one ID that no longer exists fails an
            # ImageIds call with InvalidAMIID.NotFound, but is only absent from the answer
            # to a filter. Without the two Include flags, a deprecated or disabled AMI is
            # absent too.
            answer = run.call("ec2", "describe_images", IncludeDeprecated=True, IncludeDisabled=True,
                              Filters=[{"Name": "image-id", "Values": batch}])
            if answer is None:
                self.unread.update(batch)
            else:
                self.found.update((image["ImageId"], image) for image in answer.get("Images") or [])

    def record(self, ident: Optional[str]) -> Dict[str, Any]:
        if ident is None:
            status = None
        elif ident in self.found:
            status = "found"
        else:
            status = "read_failed" if ident in self.unread else "not_found"
        image = self.found.get(ident or "", {})
        return {"ImageId": ident, "ImageStatus": status, **{key: image.get(key) for key in IMAGE_FIELDS}}


def collect(run: aws.Run) -> None:
    listed = run.call("ec2", "describe_instances")
    # Each reservation holds one or more instances.
    instances = [instance_record(instance) for reservation in (listed or {}).get("Reservations") or []
                 for instance in reservation.get("Instances") or []]
    ids = sorted({i["ImageId"] for i in instances if i["ImageId"] is not None})
    images = Images()
    images.read(run, ids)
    for instance in instances:
        image = images.record(instance["ImageId"])
        instance.update(ImageStatus=image["ImageStatus"], ImageName=image["Name"],
                        ImageOwnerId=image["OwnerId"], ImageOwnerAlias=image["ImageOwnerAlias"])
    run.results = {
        "instances": instances,
        "images": [images.record(ident) for ident in ids],
        "summary": {
            "total_instances": len(instances),
            "running_instances": sum(i["State"] == "running" for i in instances),
            "stopped_instances": sum(i["State"] == "stopped" for i in instances),
        },
    }
    if listed is None:
        # null, not empty: the instances could not be listed.
        run.results = {"instances": None, "images": None, "summary": dict.fromkeys(run.results["summary"])}


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_ec2_instance_inventory", collect,
                             results={"instances": [], "images": None, "summary": {}}))
