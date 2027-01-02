from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty"

OP = ("ec2", "describe_instances")


def instance(ident: str, **extra) -> dict:
    return {"InstanceId": ident, "State": {"Code": 16, "Name": "running"}, "PrivateIpAddress": "10.0.0.5",
            "SubnetId": "subnet-1", "PublicDnsName": "", "MetadataOptions": {"HttpTokens": "required", "HttpEndpoint": "enabled"},
            "SecurityGroups": [{"GroupId": "sg-1", "GroupName": "web"}], "Tags": [], **extra}


def reservation(*instances: dict) -> dict:
    return {"ReservationId": "r-1", "OwnerId": "111122223333", "Instances": list(instances)}


PUBLIC = instance("i-public", PublicIpAddress="203.0.113.5", PublicDnsName="ec2-203-0-113-5.example.com",
                  MetadataOptions={"HttpTokens": "optional", "HttpEndpoint": "disabled"},
                  SecurityGroups=[{"GroupId": "sg-2"}, {"GroupName": "no id"}, {"GroupId": "sg-1"}])
CASES = {
    "empty": case(on(*OP, {"Reservations": []})),
    "populated": case(on(*OP, {"Reservations": [reservation(PUBLIC, instance("i-b")), reservation()]},
                         {"Reservations": [reservation(instance("i-a", State={"Name": "stopped"}, SecurityGroups=[]))]})),
    "missing_fields": case(on(*OP, {"Reservations": [{"ReservationId": "r-0"}, reservation({"InstanceId": "i-1"}, {}, {"State": {}, "MetadataOptions": {}})]})),
    "denied": case(on(*OP, error="UnauthorizedOperation")),
    "second_page_fails": case(on(*OP, {"Reservations": [reservation(PUBLIC)]}, error="RequestLimitExceeded", on_page=1)),
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*OP, {"Reservations": [reservation(PUBLIC)]})),
}
