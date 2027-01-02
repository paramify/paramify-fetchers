from tests.aws_parity import case, on

SINCE_BASH = "the tls value is one value, whatever page it is on; a list that was not read is null"

CLUSTERS, PARAMETERS = ("docdb", "describe_db_clusters"), ("docdb", "describe_db_cluster_parameters")
KEY = "arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/example"


def cluster(ident: str, group: str = "", **extra) -> dict:
    if group:
        extra["DBClusterParameterGroup"] = group
    return {"DBClusterIdentifier": ident, "DBClusterArn": f"arn:aws-us-gov:rds:us-gov-west-1:111122223333:cluster:{ident}",
            "Engine": "docdb", **extra}


def parameters(group: str, *pages: list, **extra) -> dict:
    return on(*PARAMETERS, *({"Parameters": page} for page in pages), when={"DBClusterParameterGroupName": group}, **extra)


AUDIT = {"ParameterName": "audit_logs", "ParameterValue": "disabled"}


def tls(value: str) -> dict:
    return {"ParameterName": "tls", "ParameterValue": value}


CASES = {
    "empty": case(on(*CLUSTERS, {"DBClusters": []})),
    "populated": case(
        on(*CLUSTERS, {"DBClusters": [cluster("a", "custom", StorageEncrypted=True, KmsKeyId=KEY),
                                      cluster("b", "off", StorageEncrypted=False)]},
                      {"DBClusters": [cluster("c", "custom"), cluster("no-group", StorageEncrypted=True)]}),
        parameters("custom", [AUDIT, tls("enabled"), tls("disabled")]), parameters("off", [tls("disabled")])),
    "missing_fields": case(on(*CLUSTERS, {"DBClusters": [{}, cluster("literal", "None")]})),
    "tls_unknown": case(
        on(*CLUSTERS, {"DBClusters": [cluster(g, g) for g in ("no-tls", "no-value", "blank", "no-parameters", "later")]}),
        parameters("no-tls", [AUDIT]), parameters("no-value", [{"ParameterName": "tls"}]), parameters("blank", [tls("")]),
        on(*PARAMETERS, {}, when={"DBClusterParameterGroupName": "no-parameters"}),
        parameters("later", [{"ParameterName": "tls"}, tls("enabled")])),
    "parameters_on_two_pages": case(
        on(*CLUSTERS, {"DBClusters": [cluster(g, g) for g in ("second", "first", "neither", "blank-end")]}),
        parameters("second", [AUDIT], [tls("enabled")]), parameters("first", [tls("disabled")], [AUDIT]),
        parameters("neither", [AUDIT], [AUDIT]), parameters("blank-end", [tls("enabled")], [tls("")])),
    "list_denied": case(on(*CLUSTERS, error="AccessDenied")),
    "list_second_page_fails": case(on(*CLUSTERS, {"DBClusters": [cluster("a")]}, error="Throttling", on_page=1)),
    "parameters_denied": case(
        on(*CLUSTERS, {"DBClusters": [cluster("a", "x"), cluster("b", "y"), cluster("c", "x")]}),
        on(*PARAMETERS, error="AccessDenied", when={"DBClusterParameterGroupName": "x"}), parameters("y", [tls("enabled")])),
    "parameters_second_page_fails": case(on(*CLUSTERS, {"DBClusters": [cluster("a", "x")]}),
                                         parameters("x", [tls("enabled")], error="Throttling", on_page=1)),
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*CLUSTERS, error="ExpiredToken")),
}
