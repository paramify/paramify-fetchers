from tests.aws_parity import ambient_cases, case, on

SINCE_BASH = "what was not read is null, not empty"

OP = ("efs", "describe_file_systems")


def fs(ident: str, **extra) -> dict:
    return {"OwnerId": "111122223333", "CreationToken": ident, "FileSystemId": ident,
            "CreationTime": "2026-01-01T00:00:00+00:00", "LifeCycleState": "available", "NumberOfMountTargets": 1,
            "SizeInBytes": {"Value": 6144}, "PerformanceMode": "generalPurpose", "Tags": [], **extra}


KEY = "arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/example"
CASES = {
    "empty": case(on(*OP, {"FileSystems": []})),
    "populated": case(on(*OP, {"FileSystems": [fs("fs-1", Encrypted=True, KmsKeyId=KEY), fs("fs-2", Encrypted=False)]},
                         {"FileSystems": [fs("fs-3"), fs("fs-4é", Encrypted=True, KmsKeyId=KEY)]})),
    "two_of_three": case(on(*OP, {"FileSystems": [fs("a", Encrypted=True), fs("b", Encrypted=True), fs("c")]})),
    "denied": case(on(*OP, error="AccessDenied")),
    "second_page_fails": case(on(*OP, {"FileSystems": [fs("fs-1", Encrypted=True)]},
                                 error="ThrottlingException", on_page=1)),
    "unreachable": case(on(*OP, error="EndpointConnectionError")),
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*OP, error="ExpiredToken")),
    "profile_name_in_file": case(on(*OP, {"FileSystems": []}), region="eu-west-1"),
    "no_region": case(region=""),
}
CASES |= ambient_cases(CASES["populated"])
