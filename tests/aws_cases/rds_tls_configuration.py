from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, a cluster's group decides for its instances, and MySQL has a lowest TLS version"

INSTANCES, CLUSTERS = ("rds", "describe_db_instances"), ("rds", "describe_db_clusters")
PARAMETERS, CERTIFICATES = ("rds", "describe_db_parameters"), ("rds", "describe_certificates")
CLUSTER_PARAMETERS = ("rds", "describe_db_cluster_parameters")


def instance(name: str, group: str = "", sync: str = "in-sync", **extra) -> dict:
    groups = {"DBParameterGroups": [{"DBParameterGroupName": group, "ParameterApplyStatus": sync},
                                    {"DBParameterGroupName": "second-group", "ParameterApplyStatus": "x"}]} if group else {}
    return {"DBInstanceIdentifier": name, "Engine": "postgres", "EngineVersion": "16.3", "CACertificateIdentifier": "rds-ca-1",
            "DBInstanceStatus": "available", **groups, **extra}


def parameter(name: str, value: str | None = None, **extra) -> dict:
    return {"ParameterName": name, "Source": "user", "ApplyMethod": "immediate", "AllowedValues": "0,1",
            "Description": "not kept", **({} if value is None else {"ParameterValue": value}), **extra}


def group(name: str, *pages: list[dict]) -> dict:
    return on(*PARAMETERS, *({"Parameters": page} for page in pages), when={"DBParameterGroupName": name})


GROUPS = [
    group("pg", [parameter("other", "1"), parameter("rds.force_ssl", "1")],
          [parameter("ssl_min_protocol_version", "TLSv1.2"), parameter("ssl_max_protocol_version", "TLSv1.3", Source="system")]),
    group("mysql", [parameter("require_secure_transport", "ON")]),
    group("mysql-1", [parameter("require_secure_transport", "1"), parameter("rds.force_ssl", "0")]),
    group("mysql-true", [parameter("require_secure_transport", "True")]),
    group("mysql-off", [parameter("require_secure_transport", "OFF"), parameter("ssl_min_protocol_version", "TLSv1")]),
    # Present with no value and no source.
    group("unset", [{"ParameterName": n} for n in ("rds.force_ssl", "require_secure_transport", "ssl_min_protocol_version",
                                                   "ssl_max_protocol_version")]),
    group("blank", [parameter("ssl_min_protocol_version", ""), parameter("ssl_max_protocol_version", "", Source="")]),
    group("none", [parameter("other", "1")]),
]
AURORA = [
    on(*INSTANCES, {"DBInstances": [
        instance("writer", "default", Engine="aurora-mysql", EngineVersion="8.0.mysql_aurora.3.04.0", DBClusterIdentifier="aurora"),
        instance("alone", "default", Engine="mysql", EngineVersion="8.0.40")]}),
    on(*CLUSTERS, {"DBClusters": [
        {"DBClusterIdentifier": "aurora", "Engine": "aurora-mysql", "DBClusterParameterGroup": "default", "DBClusterMembers": [
            {"DBInstanceIdentifier": "writer", "DBClusterParameterGroupStatus": "in-sync", "IsClusterWriter": True}]},
        {"DBClusterIdentifier": "no-instances", "Engine": "aurora-postgresql", "DBClusterParameterGroup": "pg-cluster"}]}),
    group("default", [parameter("require_secure_transport", "0"), {"ParameterName": "tls_version", "Source": "engine-default"}]),
    on(*CLUSTER_PARAMETERS, {"Parameters": [parameter("rds.force_ssl", "0")]}, when={"DBClusterParameterGroupName": "pg-cluster"}),
]
CERTS = on(*CERTIFICATES, {"Certificates": [
    {"CertificateIdentifier": "rds-ca-1", "CertificateType": "CA", "Thumbprint": "x", "ValidFrom": "2021-01-01T00:00:00+00:00",
     "ValidTill": "2061-01-01T00:00:00+00:00"}]}, {"Certificates": [{"CertificateIdentifier": "bare"}]})
CLUSTER_ROWS = on(*CLUSTERS, {"DBClusters": [
    {"DBClusterIdentifier": "c-on", "Engine": "aurora-postgresql", "EngineVersion": "16.3", "Status": "available", "DBClusterParameterGroup": "c-group",
     "IAMDatabaseAuthenticationEnabled": True, "DBClusterMembers": [
         {"DBInstanceIdentifier": "db-mysql-1", "DBClusterParameterGroupStatus": "pending-reboot"}]}]}, {"DBClusters": [
         {"DBClusterIdentifier": "c-off", "IAMDatabaseAuthenticationEnabled": False}, {"DBClusterIdentifier": "c-silent"}]})
INSTANCE_ROWS = on(*INSTANCES, {"DBInstances": [
    instance("z-pg", "pg", IAMDatabaseAuthenticationEnabled=True), instance("db-mysql", "mysql", "pending-reboot"),
    instance("db-mysql-1", "mysql-1", IAMDatabaseAuthenticationEnabled=False, DBClusterIdentifier="c-on"),
    instance("db-true", "mysql-true"), instance("db-off", "mysql-off")]}, {"DBInstances": [
        instance("a-pg", "pg"), instance("db-unset", "unset"), instance("db-blank", "blank"), instance("db-none", "none"),
        instance("no-engine", "pg", Engine="")]})
CLUSTER_GROUP = on(*CLUSTER_PARAMETERS, {"Parameters": [parameter("rds.force_ssl", "0")]}, when={"DBClusterParameterGroupName": "c-group"})
EVERYTHING = [INSTANCE_ROWS, CLUSTER_ROWS, CLUSTER_GROUP, *GROUPS, CERTS]
NONE = [on(*INSTANCES, {"DBInstances": []}), on(*CLUSTERS, {"DBClusters": []})]
CASES = {
    "empty": case(*NONE, on(*CERTIFICATES, {"Certificates": []})),
    "populated": case(*EVERYTHING),
    # An instance with no parameter group asks for a group named "null".
    "no_parameter_group": case(on(*INSTANCES, {"DBInstances": [{"DBInstanceIdentifier": "bare"}, instance("db", "pg")]}),
                               CLUSTER_ROWS, CLUSTER_GROUP, GROUPS[0], CERTS,
                               on(*PARAMETERS, error="DBParameterGroupNotFound", when={"DBParameterGroupName": "null"})),
    "instances_denied": case(on(*INSTANCES, error="AccessDenied"), CLUSTER_ROWS, CLUSTER_GROUP, CERTS),
    "clusters_denied": case(INSTANCE_ROWS, on(*CLUSTERS, error="AccessDenied"), *GROUPS, CERTS),
    "parameters_and_certificates_denied": case(INSTANCE_ROWS, CLUSTER_ROWS, CLUSTER_GROUP, *GROUPS[1:7], on(*PARAMETERS, error="AccessDenied"),
                                               on(*CERTIFICATES, error="Throttling")),
    "clusters_second_page_fails": case(NONE[0], on(*CLUSTERS, {"DBClusters": [{"DBClusterIdentifier": "lost"}]},
                                                   error="Throttling", on_page=1), CERTS),
    "nothing_works": case(on("sts", "get_caller_identity", error="ExpiredToken"),
                          *(on(*op, error="ExpiredToken") for op in (INSTANCES, CLUSTERS, CERTIFICATES))),
    # The cluster's group and the instance's group have the same name.
    "aurora": case(*AURORA, CERTS, on(*CLUSTER_PARAMETERS, {"Parameters": [parameter("other", "1"), parameter("require_secure_transport", "ON")]},
                                      {"Parameters": [parameter("tls_version", "TLSv1.3,TLSv1.2")]}, when={"DBClusterParameterGroupName": "default"})),
    "cluster_parameters_denied": case(*AURORA, CERTS, on(*CLUSTER_PARAMETERS, error="AccessDenied", when={"DBClusterParameterGroupName": "default"})),
    "no_region": case(region=""),
}
