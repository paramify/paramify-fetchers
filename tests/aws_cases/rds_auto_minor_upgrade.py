from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty"

INSTANCES, CLUSTERS = ("rds", "describe_db_instances"), ("rds", "describe_db_clusters")
WINDOW = "sun:05:00-sun:06:00"


def instance(name: str, **extra) -> dict:
    return {"DBInstanceIdentifier": name, "Engine": "postgres", "EngineVersion": "16.4", **extra}


def cluster(name: str, **extra) -> dict:
    return {"DBClusterIdentifier": name, "Engine": "aurora-postgresql", "EngineVersion": "15.5", **extra}


# On, off and absent, each with a maintenance window that is set, empty and absent.
ROWS = (on(*INSTANCES,
           {"DBInstances": [instance("z-on", AutoMinorVersionUpgrade=True, PreferredMaintenanceWindow=WINDOW),
                            instance("b-off", AutoMinorVersionUpgrade=False, PreferredMaintenanceWindow="")]},
           {"DBInstances": [instance("m-silent", DBClusterIdentifier="c-off"), {"DBInstanceIdentifier": "bare"},
                            instance("a-on", AutoMinorVersionUpgrade=True)]}),
        on(*CLUSTERS,
           {"DBClusters": [cluster("c-off", AutoMinorVersionUpgrade=False, PreferredMaintenanceWindow=WINDOW)]},
           {"DBClusters": [cluster("c-on", AutoMinorVersionUpgrade=True), cluster("c-silent", PreferredMaintenanceWindow=""),
                           {"DBClusterIdentifier": "c-bare"}]}))
CASES = {
    "empty": case(on(*INSTANCES, {"DBInstances": []}), on(*CLUSTERS, {"DBClusters": []})),
    "populated": case(*ROWS),
    "excluded": case(*ROWS, env={"RDS_EXCLUDE_IDENTIFIERS": " b-off ,, c-silent, not-there,z on,c-on"}),
    "only_separators_excluded": case(*ROWS, env={"RDS_EXCLUDE_IDENTIFIERS": " , "}),
    "instances_denied": case(on(*INSTANCES, error="AccessDenied"), ROWS[1]),
    "clusters_denied": case(ROWS[0], on(*CLUSTERS, error="AccessDenied")),
    "second_page_throttled": case(on(*INSTANCES, {"DBInstances": [instance("lost")]}, error="Throttling", on_page=1), ROWS[1]),
    "nothing_works": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*INSTANCES, error="ExpiredToken"),
                          on(*CLUSTERS, error="EndpointConnectionError")),
    "no_region": case(region=""),
}
