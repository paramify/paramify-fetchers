#!/usr/bin/env python3
"""AWS EBS snapshot status.

For each EBS volume in the account and region: whether it is encrypted and has at
least one snapshot, and for each of its snapshots the encryption, the start time
and whether it is public. OtherSnapshots has the snapshots of no listed volume.
Maps to KSI-RPL-ABO.

Output: $EVIDENCE_DIR/aws_ebs_snapshot_status_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def collect(run: aws.Run) -> None:
    listed = run.call("ec2", "describe_snapshots", OwnerIds=["self"])
    owned = (listed or {}).get("Snapshots") or []
    # Which snapshots anyone may restore, in one call. Asking for each snapshot's
    # createVolumePermission ran past the runner's timeout in accounts with thousands.
    public: Optional[Dict[str, Any]] = {}
    if owned:
        public = run.call("ec2", "describe_snapshots", OwnerIds=["self"], RestorableByUserIds=["all"],
                          label="aws ec2 describe-snapshots (public) failed")
    public_ids = None if public is None else {s["SnapshotId"] for s in public.get("Snapshots") or []}

    by_volume: Dict[Any, List[Dict[str, Any]]] = {}
    for snapshot in owned:
        by_volume.setdefault(snapshot.get("VolumeId"), []).append({
            "SnapshotId": snapshot["SnapshotId"],
            "VolumeId": snapshot.get("VolumeId"),
            "Encrypted": snapshot.get("Encrypted"),
            "StartTime": snapshot.get("StartTime"),
            "Public": None if public_ids is None else snapshot["SnapshotId"] in public_ids,
        })

    volumes = run.call("ec2", "describe_volumes")
    if volumes is None:
        run.results = None
    for volume in (volumes or {}).get("Volumes") or []:
        snapshots = None if listed is None else by_volume.get(volume["VolumeId"], [])
        run.results.append({
            "VolumeId": volume["VolumeId"],
            "Encrypted": volume.get("Encrypted"),
            "HasSnapshot": None if snapshots is None else bool(snapshots),
            "Snapshots": snapshots,
        })

    # The volume of a snapshot can be deleted, and AWS gives a copied one an arbitrary volume ID.
    in_results = {record["VolumeId"] for record in run.results or []}
    others = [s for volume, snapshots in by_volume.items() if volume not in in_results for s in snapshots]
    run.evidence = {"metadata": run.metadata, "results": run.results, "OtherSnapshots": None if listed is None else others}


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_ebs_snapshot_status", collect, results=[]))
