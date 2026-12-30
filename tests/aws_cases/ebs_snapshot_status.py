from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null or UNKNOWN; the snapshots of no listed volume are in OtherSnapshots"

SNAPSHOTS, VOLUMES = ("ec2", "describe_snapshots"), ("ec2", "describe_volumes")
PUBLIC = {"RestorableByUserIds": ["all"]}


def snapshot(ident: str, volume: str = "", **extra) -> dict:
    return {"SnapshotId": ident, "OwnerId": "111122223333", "State": "completed", **({"VolumeId": volume} if volume else {}), **extra}


def snapshots(*pages: list, **extra) -> dict:
    return on(*SNAPSHOTS, *({"Snapshots": page} for page in pages), **extra)


def volumes(*pages: list, **extra) -> dict:
    return on(*VOLUMES, *({"Volumes": page} for page in pages), **extra)


DAY = {"StartTime": "2026-01-02T03:04:05.678000+00:00"}
VOLUME = {"VolumeId": "vol-1", "Encrypted": True, "Size": 8}
CASES = {
    "empty": case(snapshots([]), volumes([])),
    "populated": case(
        snapshots([snapshot("snap-2", "vol-2")], [snapshot("snap-9", "vol-gone")], when=PUBLIC),
        snapshots([snapshot("snap-3", "vol-1", Encrypted=True, **DAY), snapshot("snap-2", "vol-2", Encrypted=False, **DAY)],
                  [snapshot("snap-1", "vol-1", Encrypted=False, **DAY), snapshot("snap-9", "vol-gone", Encrypted=True, **DAY)]),
        volumes([{"VolumeId": "vol-2", "Encrypted": False}, VOLUME], [{"VolumeId": "vol-0", "Encrypted": True}])),
    "missing_fields": case(snapshots([], when=PUBLIC), snapshots([snapshot("snap-1", "vol-1"), snapshot("snap-2")]),
                           volumes([{"VolumeId": "vol-1"}])),
    "snapshots_denied": case(snapshots(error="UnauthorizedOperation"), volumes([VOLUME])),
    "public_denied": case(snapshots(error="UnauthorizedOperation", when=PUBLIC),
                          snapshots([snapshot("snap-1", "vol-1", Encrypted=True, **DAY)]), volumes([VOLUME])),
    "volumes_denied": case(snapshots([], when=PUBLIC), snapshots([snapshot("snap-1", "vol-1", **DAY)]),
                           volumes(error="UnauthorizedOperation")),
    "second_pages_fail": case(snapshots([snapshot("snap-1", "vol-1")], error="RequestLimitExceeded", on_page=1),
                              volumes([VOLUME], error="RequestLimitExceeded", on_page=1)),
}
