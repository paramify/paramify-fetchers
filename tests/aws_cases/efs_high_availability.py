from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty"

LIST, TARGETS = ("efs", "describe_file_systems"), ("efs", "describe_mount_targets")


def fs(ident: str, **extra) -> dict:
    return {"OwnerId": "111122223333", "CreationToken": ident, "FileSystemId": ident,
            "CreationTime": "2026-01-01T00:00:00+00:00", "LifeCycleState": "available", "NumberOfMountTargets": 0,
            "SizeInBytes": {"Value": 6144}, "PerformanceMode": "generalPurpose", "Tags": [], **extra}


def targets(ident: str, *pages: dict, **kwargs) -> dict:
    return on(*TARGETS, *pages, when={"FileSystemId": ident}, **kwargs)


def target(ident: str, zone: str) -> dict:
    return {"MountTargetId": ident, "FileSystemId": "fs-1", "SubnetId": "subnet-1", "LifeCycleState": "available",
            "AvailabilityZoneName": zone}


CASES = {
    "empty": case(on(*LIST, {"FileSystems": []})),
    "populated": case(
        on(*LIST, {"FileSystems": [fs("fs-2", Encrypted=False), fs("fs-1", Name="é", Encrypted=True)]},
           {"FileSystems": [fs("fs-3")]}),
        targets("fs-1", {"MountTargets": [target("b", "us-gov-west-1b")]}, {"MountTargets": [target("a", "us-gov-west-1a")]}),
        targets("fs-2", {"MountTargets": []}), targets("fs-3", {"MountTargets": [target("c", "us-gov-west-1a")]})),
    "list_left_out": case(on(*LIST, {})),
    # Null, not [].
    "mount_targets_left_out": case(on(*LIST, {"FileSystems": [fs("fs-1"), fs("fs-2")]}), targets("fs-1", {}),
                                   targets("fs-2", {"MountTargets": []})),
    "list_denied": case(on(*LIST, error="AccessDenied")),
    "mount_targets_denied": case(on(*LIST, {"FileSystems": [fs("fs-1"), fs("fs-2"), fs("fs-3")]}),
                                 targets("fs-1", {"MountTargets": [target("a", "us-gov-west-1a")]}),
                                 targets("fs-2", error="AccessDenied"), targets("fs-3", {"MountTargets": []})),
    "second_page_fails": case(on(*LIST, {"FileSystems": [fs("fs-1")]}, error="ThrottlingException", on_page=1)),
    "second_page_of_targets_fails": case(
        on(*LIST, {"FileSystems": [fs("fs-1")]}),
        targets("fs-1", {"MountTargets": [target("a", "us-gov-west-1a")]}, error="ThrottlingException", on_page=1)),
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*LIST, error="ExpiredToken")),
    "no_region": case(region=""),
}
