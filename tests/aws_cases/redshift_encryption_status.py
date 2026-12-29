from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null or UNKNOWN"

LIST, PARAMETERS = ("redshift", "describe_clusters"), ("redshift", "describe_cluster_parameters")
KEY = "arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/example"


def cluster(ident: str, *groups: str, **extra) -> dict:
    listed = {"ClusterParameterGroups": [{"ParameterGroupName": g, "ParameterApplyStatus": "in-sync"} for g in groups]}
    return {"ClusterIdentifier": ident, "NodeType": "ra3.large", **(listed if groups else {}), **extra}


def parameter(name: str, value: str | None = None) -> dict:
    return {"ParameterName": name} | ({} if value is None else {"ParameterValue": value})


def group(name: str, *pages: list, **extra) -> dict:
    return on(*PARAMETERS, *({"Parameters": page} for page in pages), when={"ParameterGroupName": name}, **extra)


CASES = {
    "empty": case(on(*LIST, {"Clusters": []})),
    "populated": case(
        on(*LIST, {"Clusters": [cluster("dw-1", "shared", Encrypted=True, KmsKeyId=KEY),
                                cluster("dw-2", "plain", "shared", Encrypted=False)]},
           {"Clusters": [cluster("dw-3", "shared", Encrypted=True), cluster("dw-0", Encrypted=True, KmsKeyId="")]}),
        group("shared", [parameter("datestyle", "ISO, MDY")], [parameter("require_ssl", "true")]),
        group("plain", [parameter("require_ssl", "false")])),
    "parameter_shapes": case(
        on(*LIST, {"Clusters": [cluster(f"dw-{g}", g) for g in ("upper", "unset", "absent", "twice", "none", "one")]}),
        group("upper", [parameter("Require_SSL", "TRUE")]), group("unset", [parameter("require_ssl")]),
        group("absent", [parameter("use_fips_ssl", "true")]),
        group("twice", [parameter("require_ssl", "false"), parameter("require_ssl", "true")]),
        on(*PARAMETERS, {}, when={"ParameterGroupName": "none"}), group("one", [parameter("require_ssl", "1")])),
    # Neither group name is one to ask about.
    "no_group_name": case(on(*LIST, {"Clusters": [
        cluster("dw-1", ClusterParameterGroups=[{"ParameterApplyStatus": "in-sync"}]), cluster("dw-2", "")]})),
    "missing_fields": case(on(*LIST, {"Clusters": [cluster("dw-1")]})),
    "two_of_three": case(on(*LIST, {"Clusters": [cluster(i, Encrypted=i != "c") for i in "abc"]})),
    # Groups are read in name order, so their failures are too.
    "parameters_denied": case(
        on(*LIST, {"Clusters": [cluster("a", "z-group", Encrypted=True), cluster("b", "a-group", Encrypted=True),
                                cluster("c", "m-group", Encrypted=True)]}),
        group("z-group", error="AccessDenied"), group("a-group", error="AccessDenied"),
        group("m-group", [parameter("require_ssl", "true")])),
    "parameters_second_page_fails": case(
        on(*LIST, {"Clusters": [cluster("a", "g", Encrypted=True)]}),
        group("g", [parameter("require_ssl", "true")], error="Throttling", on_page=1)),
    "not_in_use": case(on(*LIST, error="OptInRequired", message="The AWS Access Key Id needs a subscription for the service")),
    "denied": case(on(*LIST, error="AccessDenied")),
}
