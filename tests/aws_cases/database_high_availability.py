from tests.aws_parity import case, on

SINCE_BASH = "only an Aurora cluster is called Aurora; results is null when nothing was read"

INSTANCES, CLUSTERS = ("rds", "describe_db_instances"), ("rds", "describe_db_clusters")


def instance(name: str, **extra) -> dict:
    return {"DBInstanceIdentifier": name, "Engine": "postgres", "DBInstanceStatus": "available",
            "AvailabilityZone": "us-gov-west-1a", "InstanceCreateTime": "2026-01-01T00:00:00.123000+00:00", **extra}


def cluster(name: str, **extra) -> dict:
    return {"DBClusterIdentifier": name, "Engine": "aurora-postgresql", "AvailabilityZones": ["us-gov-west-1a"], **extra}


CASES = {
    "empty": case(on(*INSTANCES, {"DBInstances": []}), on(*CLUSTERS, {"DBClusters": []})),
    "populated": case(
        on(*INSTANCES, {"DBInstances": [instance("z", MultiAZ=True, SecondaryAvailabilityZone="us-gov-west-1b"),
                                        instance("a", MultiAZ=False, BackupRetentionPeriod=0)]},
           {"DBInstances": [instance("m-é", VpcSecurityGroups=[])]}),
        on(*CLUSTERS, {"DBClusters": [cluster("z", MultiAZ=True)]}, {"DBClusters": [cluster("a", MultiAZ=False)]})),
    "other_engines": case(on(*INSTANCES, {}), on(*CLUSTERS, {"DBClusters": [cluster(e, Engine=e) for e in ("docdb", "neptune", "postgres")]})),
    "lists_left_out": case(on(*INSTANCES, {}), on(*CLUSTERS, {})),
    "instances_denied": case(on(*INSTANCES, error="AccessDenied"), on(*CLUSTERS, {"DBClusters": [cluster("a")]})),
    "clusters_denied": case(on(*INSTANCES, {"DBInstances": [instance("a")]}), on(*CLUSTERS, error="AccessDenied")),
    "second_page_fails": case(on(*INSTANCES, {"DBInstances": [instance("a")]}, error="Throttling", on_page=1),
                              on(*CLUSTERS, {"DBClusters": [cluster("a")]}, error="Throttling", on_page=1)),
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*INSTANCES, error="ExpiredToken"),
                        on(*CLUSTERS, error="ExpiredToken")),
    "no_region": case(region=""),
}
