from tests.aws_parity import case, on

SINCE_BASH = "only an Aurora cluster is called Aurora; what was not read is null, not empty"

INSTANCES, CLUSTERS = ("rds", "describe_db_instances"), ("rds", "describe_db_clusters")
KEY = "arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/example"


def instance(ident: str, **extra) -> dict:
    return {"DBInstanceIdentifier": ident, "DBInstanceClass": "db.t3.micro", **extra}


def cluster(ident: str, **extra) -> dict:
    return {"DBClusterIdentifier": ident, "Status": "available", **extra}


NO_INSTANCES, NO_CLUSTERS = on(*INSTANCES, {"DBInstances": []}), on(*CLUSTERS, {"DBClusters": []})
CASES = {
    "empty": case(NO_INSTANCES, NO_CLUSTERS),
    "populated": case(
        on(*INSTANCES, {"DBInstances": [instance("db-1", StorageEncrypted=True, KmsKeyId=KEY, Engine="postgres"),
                                        instance("db-2", StorageEncrypted=False, Engine="mysql")]},
           {"DBInstances": [instance("db-0", StorageEncrypted=True, KmsKeyId="", Engine="")]}),
        on(*CLUSTERS, {"DBClusters": [cluster("cluster-2", StorageEncrypted=True, KmsKeyId=KEY, Engine="aurora-mysql")]},
           {"DBClusters": [cluster("cluster-1", StorageEncrypted=False, Engine="aurora-postgresql"),
                           cluster("cluster-3", StorageEncrypted=True, Engine="docdb")]})),
    # No engine is the text "null"; no flag is null.
    "missing_fields": case(on(*INSTANCES, {"DBInstances": [instance("bare")]}),
                           on(*CLUSTERS, {"DBClusters": [cluster("bare")]})),
    "two_of_three": case(on(*INSTANCES, {"DBInstances": [instance(i, StorageEncrypted=i != "c", Engine="mysql")
                                                         for i in "abc"]}), NO_CLUSTERS),
    "no_lists": case(on(*INSTANCES, {}), on(*CLUSTERS, {})),
    "instances_denied": case(on(*INSTANCES, error="AccessDenied"),
                             on(*CLUSTERS, {"DBClusters": [cluster("c", StorageEncrypted=True, Engine="aurora")]})),
    "clusters_second_page_fails": case(
        on(*INSTANCES, {"DBInstances": [instance("db", StorageEncrypted=True, Engine="mysql")]}),
        on(*CLUSTERS, {"DBClusters": [cluster("c", StorageEncrypted=True)]}, error="Throttling", on_page=1)),
    "all_denied": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*INSTANCES, error="ExpiredToken"),
                       on(*CLUSTERS, error="AccessDenied")),
}
