from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty"

INSTANCES, CLUSTERS = ("rds", "describe_db_instances"), ("rds", "describe_db_clusters")
VERSIONS, PENDING = ("rds", "describe_db_engine_versions"), ("rds", "describe_pending_maintenance_actions")


def arn(kind: str, name: str) -> str:
    return f"arn:aws-us-gov:rds:us-gov-west-1:111122223333:{kind}:{name}"


def instance(name: str, version: str = "16.1", engine: str = "postgres", **extra) -> dict:
    return {"DBInstanceIdentifier": name, "DBInstanceArn": arn("db", name), "Engine": engine, "EngineVersion": version, **extra}


def cluster(name: str, version: str, engine: str = "aurora-mysql") -> dict:
    return {"DBClusterIdentifier": name, "DBClusterArn": arn("cluster", name), "Engine": engine, "EngineVersion": version}


def target(version: str, **extra) -> dict:
    return {"Engine": "x", "EngineVersion": version, **extra}


def offers(engine: str, version: str, *pages: list[dict]) -> dict:
    """The upgrade targets of one version: each page is a list of DBEngineVersions entries' targets."""
    return on(*VERSIONS, *({"DBEngineVersions": [{"Engine": engine, "EngineVersion": version, "ValidUpgradeTarget": t} for t in page]}
                           for page in pages), when={"Engine": engine, "EngineVersion": version})


MYSQL = "8.0.mysql_aurora.3.05.2"
OFFERS = [
    # Three minors by number, not text; a major target and an auto target that is major.
    offers("postgres", "16.1", [[target("16.10", AutoUpgrade=False, IsMajorVersionUpgrade=False), target("16.9", AutoUpgrade=False),
                                 target("16.2")], [target("17.2", AutoUpgrade=True, IsMajorVersionUpgrade=True)]]),
    offers("postgres", "16.3", [[target("16.4", AutoUpgrade=True, IsMajorVersionUpgrade=False)]]),
    # Two pages, one target listed twice.
    offers("postgres", "16.2", [[target("16.3")]], [[target("16.3", AutoUpgrade=True)]]),
    on(*VERSIONS, {"DBEngineVersions": [{"Engine": "postgres", "EngineVersion": "16.4"}]},
       when={"Engine": "postgres", "EngineVersion": "16.4"}),
    offers("postgres", "15.9", [[target("16.1", IsMajorVersionUpgrade=True)]]),
    offers("aurora-mysql", MYSQL, [[target("8.0.mysql_aurora.3.05.10"), target("8.0.mysql_aurora.3.05.9"),
                                    target("8.0.mysql_aurora.3.05.rc")]]),
    # AWS does not know this version.
    on(*VERSIONS, {"DBEngineVersions": []}, when={"Engine": "custom-oracle-ee", "EngineVersion": "19.x"}),
]
DBS = (on(*INSTANCES,
          {"DBInstances": [instance("z-stale"), instance("near", "16.3"), instance("two", "16.2"), instance("newest", "16.4")]},
          {"DBInstances": [instance("last-minor", "15.9"), instance("odd", "19.x", "custom-oracle-ee"),
                           instance("also-stale"), {"DBInstanceIdentifier": "bare"},
                           {"DBInstanceIdentifier": "no-version", "Engine": "postgres"},
                           instance("member", MYSQL, "aurora-mysql", DBClusterIdentifier="c-1")]}),
       on(*CLUSTERS, {"DBClusters": [cluster("c-1", MYSQL)]}, {"DBClusters": [{"DBClusterIdentifier": "c-bare"}]}))
ACTIONS = on(*PENDING, {"PendingMaintenanceActions": [
    {"ResourceIdentifier": arn("db", "z-stale"), "PendingMaintenanceActionDetails": [
        {"Action": "system-update", "Description": "OS", "OptInStatus": "", "AutoAppliedAfterDate": "2026-11-01T00:00:00+00:00",
         "ForcedApplyDate": "2026-11-15T00:00:00+00:00", "CurrentApplyDate": "2026-11-02T00:00:00+00:00"},
        {"Action": "db-upgrade", "ForcedApplyDate": "2026-12-01T12:00:00+00:00", "OptInStatus": "next-maintenance"},
        {"Action": "ca-certificate-rotation", "ForcedApplyDate": "2026-12-01T11:59:59.500000+00:00"}]},
    {"ResourceIdentifier": arn("db", "newest"), "PendingMaintenanceActionDetails": [{}]},
    {"ResourceIdentifier": arn("db", "near")}]}, {"PendingMaintenanceActions": [
        {"ResourceIdentifier": arn("cluster", "c-1"), "PendingMaintenanceActionDetails": [
            {"Action": "os-upgrade", "ForcedApplyDate": "2027-01-01T00:00:00+00:00"}]},
        {"ResourceIdentifier": arn("db", "not-listed"), "PendingMaintenanceActionDetails": [{"Action": "system-update"}]}]})
NO_ACTIONS = on(*PENDING, {"PendingMaintenanceActions": []})
EVERYTHING = [*DBS, *OFFERS, ACTIONS]
CASES = {
    "empty": case(on(*INSTANCES, {"DBInstances": []}), on(*CLUSTERS, {"DBClusters": []}), NO_ACTIONS),
    "populated": case(*EVERYTHING),
    "allowance_of_three": case(*EVERYTHING, env={"RDS_MAX_MINOR_VERSIONS_BEHIND": "03"}),
    "allowance_of_zero": case(*EVERYTHING, env={"RDS_MAX_MINOR_VERSIONS_BEHIND": "0"}),
    "empty_allowance_is_the_default": case(*EVERYTHING, env={"RDS_MAX_MINOR_VERSIONS_BEHIND": ""}),
    "bad_allowance": case(env={"RDS_MAX_MINOR_VERSIONS_BEHIND": "1.5"}),
    "excluded": case(*EVERYTHING, env={"RDS_EXCLUDE_IDENTIFIERS": "z-stale, c-1 ,nothing"}),
    "one_resource_listed_twice_in_pending": case(
        on(*INSTANCES, {"DBInstances": [instance("near", "16.3")]}), on(*CLUSTERS, {"DBClusters": []}), OFFERS[1],
        on(*PENDING, {"PendingMaintenanceActions": [
            {"ResourceIdentifier": arn("db", "near"), "PendingMaintenanceActionDetails": [{"Action": a}]} for a in ("first", "second")]})),
    "instances_denied": case(on(*INSTANCES, error="AccessDenied"), DBS[1], OFFERS[5], ACTIONS),
    "clusters_denied": case(on(*INSTANCES, {"DBInstances": [instance("near", "16.3")]}), on(*CLUSTERS, error="AccessDenied"),
                            OFFERS[1], ACTIONS),
    "versions_and_pending_denied": case(*DBS, *OFFERS[1:5], on(*VERSIONS, error="Throttling"), on(*PENDING, error="AccessDenied")),
    "no_region": case(region=""),
}
