from tests.aws_parity import case, on

SINCE_BASH = "a failed identity call fails the run, also when the service is not in use; what was not read is null, not empty"

OP = ("memorydb", "describe_clusters")
KEY = "arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/example"


def cluster(name: str, **extra) -> dict:
    return {"Name": name, "ARN": f"arn:aws-us-gov:memorydb:us-gov-west-1:111122223333:cluster/{name}", "Engine": "valkey",
            "Status": "available", **extra}


CASES = {
    "empty": case(on(*OP, {"Clusters": []})),
    "no_list": case(on(*OP)),
    "populated": case(on(*OP, {"Clusters": [cluster("both", TLSEnabled=True, KmsKeyId=KEY), cluster("tls-only", TLSEnabled=True)]},
                         {"Clusters": [cluster("key-only é", TLSEnabled=False, KmsKeyId=KEY), cluster("a", TLSEnabled=False)]})),
    "two_of_three": case(on(*OP, {"Clusters": [cluster("a", TLSEnabled=True, KmsKeyId=KEY), cluster("b", TLSEnabled=True, KmsKeyId=KEY),
                                               cluster("c")]})),
    "missing_fields": case(on(*OP, {"Clusters": [{}, {"Name": "", "ARN": "", "Engine": "", "KmsKeyId": "", "TLSEnabled": True},
                                                 cluster("literal", KmsKeyId="None", TLSEnabled=True)]})),
    "denied": case(on(*OP, error="AccessDenied")),
    "second_page_fails": case(on(*OP, {"Clusters": [cluster("a")]}, error="ThrottlingException", on_page=1)),
    "not_in_use": case(on(*OP, error="SubscriptionRequiredException")),
    "not_in_use_no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"),
                                   on(*OP, error="SubscriptionRequiredException")),
    "denied_no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*OP, error="AccessDenied")),
}
