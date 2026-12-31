from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty"

INSTANCES, IMAGES = ("ec2", "describe_instances"), ("ec2", "describe_images")


def instance(ident: str, image: str = "", state: str = "running", **extra) -> dict:
    return {"InstanceId": ident, "InstanceType": "m6i.large", "State": {"Code": 16, "Name": state},
            **({"ImageId": image} if image else {}), **extra}


def image(ident: str, **extra) -> dict:
    return {"ImageId": ident, "Name": f"name-{ident}", "OwnerId": "444455556666", "State": "available",
            "CreationDate": "2026-01-01T00:00:00.000Z", "Public": False, "Architecture": "x86_64", **extra}


def reserved(*groups: list) -> dict:
    return {"Reservations": [{"ReservationId": f"r-{n}", "Instances": group} for n, group in enumerate(groups)]}


def asked(*ids: str) -> dict:
    return {"Filters": [{"Name": "image-id", "Values": list(ids)}]}


FULL = instance(
    "i-full", "ami-b", Platform="windows", PlatformDetails="Windows", LaunchTime="2026-11-01T00:00:00+00:00",
    SubnetId="subnet-1", VpcId="vpc-1", PrivateIpAddress="10.0.0.4", PublicIpAddress="203.0.113.4",
    Tags=[{"Key": "Name", "Value": "é"}], BootMode="uefi-preferred", CurrentInstanceBootMode="uefi", TpmSupport="v2.0",
    MetadataOptions={"State": "applied", "HttpTokens": "required", "HttpPutResponseHopLimit": 2, "HttpEndpoint": "enabled"})
MANY = [f"ami-{n:03d}" for n in range(201)]
CASES = {
    "empty": case(on(*INSTANCES, {"Reservations": []})),
    # Two instances share an AMI, one AMI is gone, one has every field, one instance has no AMI.
    "populated": case(
        on(*INSTANCES, reserved([FULL, instance("i-2", "ami-gone", "stopped")], [instance("i-3", "ami-b", "stopped", Tags=[])]),
           reserved([], [instance("i-4", "ami-a"), instance("i-5", state="terminated"), instance("i-6", "ami-a", "stopped")])),
        on(*IMAGES, {"Images": [image("ami-b", ImageOwnerAlias="amazon", Public=True, DeprecationTime="2026-06-01T00:00:00.000Z")]},
           {"Images": [image("ami-a", State="disabled")]},
           when={**asked("ami-a", "ami-b", "ami-gone"), "IncludeDeprecated": True, "IncludeDisabled": True})),
    "no_ami_ids": case(on(*INSTANCES, reserved([instance("i-1")]))),
    "image_without_details": case(on(*INSTANCES, reserved([instance("i-1", "ami-a")])), on(*IMAGES, {"Images": [{"ImageId": "ami-a"}]})),
    "instances_denied": case(on(*INSTANCES, error="UnauthorizedOperation")),
    "instances_second_page_fails": case(on(*INSTANCES, reserved([FULL]), error="RequestLimitExceeded", on_page=1)),
    "images_denied": case(on(*INSTANCES, reserved([FULL, instance("i-2", "ami-a")])), on(*IMAGES, error="UnauthorizedOperation")),
    # 100 AMIs to a call, in ID order; the AMIs of a failed call are read_failed.
    "three_batches_one_fails": case(
        on(*INSTANCES, reserved(*([instance(f"i-{n}", n)] for n in reversed(MANY)))),
        on(*IMAGES, when=asked(*MANY[100:200]), error="RequestLimitExceeded"),
        on(*IMAGES, {"Images": []}, when=asked(MANY[200])),
        on(*IMAGES, {"Images": [image(n) for n in MANY[:100]]})),
}
