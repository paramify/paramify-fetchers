from tests.aws_parity import case, on

SINCE_BASH = "a failed identity call fails the run, also when the service is not in use; what was not read is null, not empty"

OP = ("kafka", "list_clusters_v2")
KEY = "arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/example"


def encryption(broker: str = "TLS", in_cluster: bool = True, key: str = KEY) -> dict:
    return {"EncryptionInTransit": {"ClientBroker": broker, "InCluster": in_cluster}, "EncryptionAtRest": {"DataVolumeKMSKeyId": key}}


def cluster(name: str, info: dict | None = None, **extra) -> dict:
    return {"ClusterName": name, "ClusterArn": f"arn:aws-us-gov:kafka:us-gov-west-1:111122223333:cluster/{name}",
            "ClusterType": "PROVISIONED", "State": "ACTIVE",
            "Provisioned": {"BrokerNodeGroupInfo": {}, "NumberOfBrokerNodes": 3, "CurrentBrokerSoftwareInfo": {"KafkaVersion": "3.6.0"},
                            "EncryptionInfo": info or {}}, **extra}


SERVERLESS = {"ClusterName": "serverless", "ClusterArn": "arn:s", "ClusterType": "SERVERLESS", "State": "ACTIVE", "Serverless": {"VpcConfigs": []}}
CASES = {
    "empty": case(on(*OP, {"ClusterInfoList": []})),
    "no_list": case(on(*OP)),
    "populated": case(on(*OP, {"ClusterInfoList": [cluster("tls", encryption()), SERVERLESS]},
                         {"ClusterInfoList": [cluster("mixed", encryption("TLS_PLAINTEXT", False)), cluster("plain é", encryption("PLAINTEXT"))]})),
    "two_of_three": case(on(*OP, {"ClusterInfoList": [cluster("a", encryption()), SERVERLESS, cluster("bare")]})),
    "missing_fields": case(on(*OP, {"ClusterInfoList": [
        {}, {"ClusterType": "SERVERLESS"}, {"ClusterType": "PROVISIONED"}, {"ClusterType": "", "Provisioned": {}},
        cluster("no-type", encryption(), ClusterType="OTHER"),
        cluster("no-key", {"EncryptionInTransit": {"ClientBroker": "TLS"}}),
        cluster("blank-key", encryption(key="")), cluster("literal-key", encryption(key="None")),
        cluster("at-rest-only", {"EncryptionAtRest": {"DataVolumeKMSKeyId": KEY}}),
        cluster("blank-broker", encryption(""))]})),
    "denied": case(on(*OP, error="AccessDenied")),
    "second_page_fails": case(on(*OP, {"ClusterInfoList": [SERVERLESS]}, error="TooManyRequestsException", on_page=1)),
    "not_in_use": case(on(*OP, error="SubscriptionRequiredException")),
    "not_in_use_no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"),
                                   on(*OP, error="SubscriptionRequiredException")),
    "denied_no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*OP, error="AccessDenied")),
}
