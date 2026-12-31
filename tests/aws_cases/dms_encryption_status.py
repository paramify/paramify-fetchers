from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty"

INSTANCES, ENDPOINTS = ("dms", "describe_replication_instances"), ("dms", "describe_endpoints")
ARN = "arn:aws-us-gov:dms:us-gov-west-1:111122223333:"
KEY = "arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/example"
NO_INSTANCES, NO_ENDPOINTS = on(*INSTANCES, {"ReplicationInstances": []}), on(*ENDPOINTS, {"Endpoints": []})


def instance(ident: str, **extra) -> dict:
    return {"ReplicationInstanceIdentifier": ident, "ReplicationInstanceArn": f"{ARN}rep:{ident}",
            "ReplicationInstanceStatus": "available", **extra}


def endpoint(ident: str, **extra) -> dict:
    return {"EndpointIdentifier": ident, "EndpointArn": f"{ARN}endpoint:{ident}", "EngineName": "postgres", **extra}


CASES = {
    "empty": case(NO_INSTANCES, NO_ENDPOINTS),
    "lists_absent": case(on(*INSTANCES, {}), on(*ENDPOINTS, {})),
    "populated": case(
        on(*INSTANCES, {"ReplicationInstances": [instance("a", KmsKeyId=KEY, PubliclyAccessible=False, MultiAZ=True),
                                                 instance("b", KmsKeyId="", PubliclyAccessible=True, MultiAZ=False)]},
                       {"ReplicationInstances": [instance("c"), {}]}),
        on(*ENDPOINTS, {"Endpoints": [endpoint("src", SslMode="verify-full", KmsKeyId=KEY)]},
                       {"Endpoints": [endpoint("dst", SslMode="none"), endpoint("s3", EngineName="s3", SslMode=""), {}]})),
    "instances_denied": case(on(*INSTANCES, error="AccessDeniedException"), on(*ENDPOINTS, {"Endpoints": [endpoint("a")]})),
    "endpoints_second_page_fails": case(on(*INSTANCES, {"ReplicationInstances": [instance("a")]}),
                                        on(*ENDPOINTS, {"Endpoints": [endpoint("a")]}, error="ThrottlingException", on_page=1)),
    "everything_fails": case(on("sts", "get_caller_identity", error="ExpiredToken"),
                             on(*INSTANCES, error="ExpiredToken"), on(*ENDPOINTS, error="ExpiredToken")),
}
