from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty"

OP = ("neptune", "describe_db_clusters")
KEY = "arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/example"


def cluster(ident: str, **extra) -> dict:
    return {"DBClusterIdentifier": ident, "DBClusterArn": f"arn:aws-us-gov:rds:us-gov-west-1:111122223333:cluster:{ident}",
            "Engine": "neptune", "Status": "available", **extra}


CASES = {
    "empty": case(on(*OP, {"DBClusters": []})),
    "no_list": case(on(*OP)),
    "populated": case(on(*OP, {"DBClusters": [cluster("zeta", StorageEncrypted=True, KmsKeyId=KEY), cluster("alpha", StorageEncrypted=False)]},
                         {"DBClusters": [cluster("graph-é")]})),
    "missing_fields": case(on(*OP, {"DBClusters": [{}, {"DBClusterIdentifier": "", "DBClusterArn": "", "Engine": "", "KmsKeyId": ""}]})),
    "denied": case(on(*OP, error="AccessDenied")),
    # No not-in-use answer here: such an error is a failure.
    "not_subscribed": case(on(*OP, error="SubscriptionRequiredException")),
    "second_page_fails": case(on(*OP, {"DBClusters": [cluster("a")]}, error="Throttling", on_page=1)),
}
