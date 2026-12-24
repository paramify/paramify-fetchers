"""aws_ebs_snapshot_status makes the same calls at any snapshot count.

A customer's Landing Zone Accelerator accounts, with thousands of EBS snapshots
under AWS Backup and DLM, ran it past the runner's 600s timeout: it made one
call per snapshot. The fix made the count constant, and this test holds it there.
"""
from __future__ import annotations

import pytest

pytest.importorskip("boto3")

from tests import aws_parity  # noqa: E402
from tests.aws_fake import on  # noqa: E402


def _run(folder, n_snapshots: int) -> tuple[int, list]:
    folder.mkdir()
    snaps = [
        {"SnapshotId": f"snap-{i}", "VolumeId": f"vol-{i % 7}", "Encrypted": i % 2 == 0,
         "StartTime": "2026-01-01T00:00:00.000Z"}
        for i in range(n_snapshots)
    ]
    run = aws_parity.run_python("ebs_snapshot_status", aws_parity.case(
        on("ec2", "describe_snapshots", {"Snapshots": [s for s in snaps if s["SnapshotId"].endswith("3")]},
           when={"RestorableByUserIds": ["all"]}),
        on("ec2", "describe_snapshots", {"Snapshots": snaps}),
        on("ec2", "describe_volumes", {"Volumes": [{"VolumeId": f"vol-{j}", "Encrypted": True} for j in range(9)]}),
    ), folder)
    assert run["exit"] == 0, run["stderr"]
    (evidence,) = run["files"].values()
    return run["calls"], evidence["results"]


def test_the_same_calls_at_any_snapshot_count(tmp_path):
    small, _ = _run(tmp_path / "small", 20)
    large, results = _run(tmp_path / "large", 400)
    assert small == large == 4

    by_volume = {r["VolumeId"]: r for r in results}
    assert by_volume["vol-3"]["HasSnapshot"] is True
    assert by_volume["vol-8"] == {"VolumeId": "vol-8", "Encrypted": True, "HasSnapshot": False, "Snapshots": []}
    snaps = [s for r in results for s in r["Snapshots"]]
    assert len(snaps) == 400
    assert {s["SnapshotId"] for s in snaps if s["Public"]} == {f"snap-{i}" for i in range(400) if str(i).endswith("3")}
    assert list(snaps[0]) == ["SnapshotId", "VolumeId", "Encrypted", "StartTime", "Public"]


@pytest.mark.parametrize("empty", ["public", "volumes", "snapshots"])
def test_an_answer_without_its_list_is_an_empty_list(tmp_path, empty):
    """The bash version could not join a missing list and wrote no volumes at all."""
    volume = {"VolumeId": "vol-1", "Encrypted": True}
    run = aws_parity.run_python("ebs_snapshot_status", aws_parity.case(
        on("ec2", "describe_snapshots", {} if empty == "public" else {"Snapshots": []}, when={"RestorableByUserIds": ["all"]}),
        on("ec2", "describe_snapshots", {} if empty == "snapshots" else {"Snapshots": [{"SnapshotId": "snap-1", "VolumeId": "vol-1"}]}),
        on("ec2", "describe_volumes", {} if empty == "volumes" else {"Volumes": [volume]}),
    ), tmp_path)
    (evidence,) = run["files"].values()
    assert run["exit"] == 0, run["stderr"]
    assert [(r["VolumeId"], len(r["Snapshots"])) for r in evidence["results"]] == {
        "public": [("vol-1", 1)], "volumes": [], "snapshots": [("vol-1", 0)]}[empty]
