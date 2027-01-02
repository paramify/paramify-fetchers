from tests.aws_parity import case, on

SINCE_BASH = "an instance and a cluster with one identifier have a history each; what was not read is null, not empty"

INSTANCES, CLUSTERS = ("rds", "describe_db_snapshots"), ("rds", "describe_db_cluster_snapshots")


def snap(source: str, version: str, created: str, **extra) -> dict:
    return {"DBInstanceIdentifier": source, "DBSnapshotIdentifier": f"named-{source}", "EngineVersion": version,
            "SnapshotCreateTime": created, **extra}


def cluster_snap(source: str, version: str, created: str) -> dict:
    return {"DBClusterIdentifier": source, "DBClusterSnapshotIdentifier": f"named-{source}", "EngineVersion": version,
            "SnapshotCreateTime": created}


def rules(automated=((),), manual=((),), awsbackup=((),), clusters=((),), denied=(), error="AccessDenied") -> list[dict]:
    """Each argument is a list of pages. `denied` holds (operation, snapshot type)."""
    out = [on("rds", operation, when={"SnapshotType": kind}, error=error) for operation, kind in denied]
    for kind, pages in (("automated", automated), ("manual", manual), ("awsbackup", awsbackup)):
        out.append(on(*INSTANCES, *({"DBSnapshots": list(p)} for p in pages), when={"SnapshotType": kind}))
    out.append(on(*CLUSTERS, *({"DBClusterSnapshots": list(p)} for p in clusters), when={"SnapshotType": "automated"}))
    return out + [on(*CLUSTERS, {"DBClusterSnapshots": []})]


NO_VERSION = {"DBInstanceIdentifier": "unversioned", "SnapshotCreateTime": "2026-11-01T00:00:00+00:00"}
FULL = {
    # Out of order, with a version that comes back after another, and fractions of a second.
    "automated": [[snap("db-b", "16.4", "2026-11-20T01:02:03.456000+00:00"), snap("db-b", "16.1", "2026-10-01T00:00:00+00:00"),
                   snap("db-b", "16.2", "2026-11-01T00:00:00+00:00")],
                  [snap("db-b", "16.1", "2026-11-10T00:00:00+00:00"), snap("db-b", "16.4", "2026-11-21T00:00:00+00:00"),
                   snap("db-a", "15.1", "2026-11-05T00:00:00+00:00")]],
    # Incomplete snapshots: no time while one is being made, no source, no version.
    "manual": [[{"DBInstanceIdentifier": "db-c", "EngineVersion": "1"},
                {"EngineVersion": "1", "SnapshotCreateTime": "2026-11-01T00:00:00+00:00"},
                NO_VERSION, snap("unversioned", "8.0", "2026-11-02T00:00:00+00:00"),
                # Exactly 400 days before the run, and a second more.
                snap("db-edge", "14.1", "2025-10-27T12:00:00+00:00"), snap("db-old", "13.1", "2025-10-27T11:59:59+00:00")]],
    # Snapshots in the same second, fractions dropped: the listing order decides.
    "awsbackup": [[snap("db-a", "15.2", "2026-11-05T00:00:00.900000+00:00"), snap("db-tie", "2", "2026-11-05T00:00:00.900000+00:00"),
                   snap("db-tie", "1", "2026-11-05T00:00:00+00:00")]],
    # A cluster with an instance's name shares its timeline.
    "clusters": [[cluster_snap("c-1", "15.4", "2026-11-01T00:00:00+00:00")],
                 [cluster_snap("c-1", "15.5", "2026-11-02T00:00:00+00:00"), cluster_snap("db-a", "15.0", "2026-10-05T00:00:00+00:00")]],
}
CASES = {
    "empty": case(*rules()),
    "populated": case(*rules(**FULL)),
    "short_window": case(*rules(**FULL), env={"RDS_HISTORY_LOOKBACK_DAYS": "26"}),
    "window_of_zero_days": case(*rules(**FULL), env={"RDS_HISTORY_LOOKBACK_DAYS": "0"}),
    "leading_zeros": case(*rules(**FULL), env={"RDS_HISTORY_LOOKBACK_DAYS": "0030"}),
    "empty_setting_is_the_default": case(*rules(**FULL), env={"RDS_HISTORY_LOOKBACK_DAYS": ""}),
    "bad_setting": case(env={"RDS_HISTORY_LOOKBACK_DAYS": "a year"}),
    "negative_setting": case(env={"RDS_HISTORY_LOOKBACK_DAYS": "-1"}),
    "some_denied": case(*rules(**FULL, denied=[("describe_db_snapshots", "manual"), ("describe_db_cluster_snapshots", "awsbackup")])),
    "all_denied": case(on("rds", "describe_db_snapshots", error="Throttling"),
                       on("rds", "describe_db_cluster_snapshots", error="AccessDenied")),
    "no_region": case(region=""),
}
