import json

from tests.aws_parity import case, on

SINCE_BASH = "a security configuration that could not be read is one failure, however many clusters name it; what was not read is null, not empty"

LIST, CLUSTER, SECURITY = ("emr", "list_clusters"), ("emr", "describe_cluster"), ("emr", "describe_security_configuration")


def listed(*idents: str) -> dict:
    return {"Clusters": [{"Id": i, "Name": i} for i in idents]}


def cluster(ident: str, **fields) -> dict:
    return on(*CLUSTER, {"Cluster": {"Id": ident, **fields}}, when={"ClusterId": ident})


def full(ident: str, config: str = "") -> dict:
    extra = {"SecurityConfiguration": config} if config else {}
    return cluster(ident, Name=f"name é {ident}", Status={"State": "RUNNING"},
                   ClusterArn=f"arn:aws-us-gov:elasticmapreduce:us-gov-west-1:111122223333:cluster/{ident}", **extra)


def security(name: str, text: str) -> dict:
    return on(*SECURITY, {"Name": name, "SecurityConfiguration": text}, when={"Name": name})


def flags(**values) -> str:
    return json.dumps({"EncryptionConfiguration": values})


CASES = {
    "empty": case(on(*LIST, {"Clusters": []})),
    "no_list": case(on(*LIST)),
    "populated": case(
        on(*LIST, listed("j-2", "j-1"), listed("j-3", "j-4")),
        full("j-2", "both"), full("j-1", "neither"), full("j-3"), full("j-4", "both"),
        security("both", flags(EnableAtRestEncryption=True, EnableInTransitEncryption=True)),
        security("neither", flags(EnableAtRestEncryption=False, EnableInTransitEncryption=False))),
    "configuration_forms": case(
        on(*LIST, listed(*(f"j-{i}" for i in range(9)))), *(full(f"j-{i}", f"c{i}") for i in range(9)),
        security("c0", flags(EnableAtRestEncryption=True)), security("c1", "{}"), security("c2", "not json"),
        security("c3", "[]"), security("c4", '{"EncryptionConfiguration": "text"}'), security("c5", "null"),
        security("c6", flags(EnableAtRestEncryption=None, EnableInTransitEncryption="yes")),
        on(*SECURITY, {"Name": "c7"}, when={"Name": "c7"}),
        security("c8", '{"EncryptionConfiguration": null}')),
    # A real answer can carry nothing at all.
    "empty_answers": case(on(*LIST, listed("j-1", "j-2")), on(*CLUSTER, when={"ClusterId": "j-1"}),
                          full("j-2", "blank"), on(*SECURITY)),
    "missing_fields": case(on(*LIST, listed("j-1", "j-2")), cluster("j-1"),
                           cluster("j-2", Name="", ClusterArn="", SecurityConfiguration="", Status={})),
    "cluster_denied": case(on(*LIST, listed("j-1", "j-2")), on(*CLUSTER, when={"ClusterId": "j-1"}, error="AccessDenied"),
                           full("j-2")),
    # One call, and one failure, for the shared name.
    "configuration_denied": case(on(*LIST, listed("j-1", "j-2", "j-3", "j-4", "j-5")), *(full(f"j-{i}", "locked") for i in (1, 2, 4, 5)),
                                 full("j-3", "open"), on(*SECURITY, when={"Name": "locked"}, error="AccessDenied"),
                                 security("open", flags(EnableInTransitEncryption=True))),
    "list_denied": case(on(*LIST, error="AccessDenied")),
    "second_page_fails": case(on(*LIST, listed("j-1"), error="ThrottlingException", on_page=1)),
    "not_in_use": case(on(*LIST, error="SubscriptionRequiredException")),
    # Only the first call decides that the service is not in use.
    "cluster_not_found": case(on(*LIST, listed("j-1")), on(*CLUSTER, error="ResourceNotFoundException")),
    "not_in_use_no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"),
                                   on(*LIST, error="SubscriptionRequiredException")),
}
