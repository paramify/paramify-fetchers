from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty"

OP = ("fsx", "describe_file_systems")
KEY = "arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/example"


def fs(ident: str, kind: str = "LUSTRE", **extra) -> dict:
    return {"FileSystemId": ident, "FileSystemType": kind, "Lifecycle": "AVAILABLE", **extra}


CASES = {
    "empty": case(on(*OP, {"FileSystems": []})),
    "no_list": case(on(*OP)),
    "populated": case(on(*OP, {"FileSystems": [fs("fs-2", "WINDOWS", KmsKeyId=KEY), fs("fs-1")]},
                         {"FileSystems": [fs("fs-3", "ONTAP", KmsKeyId=KEY)]})),
    "missing_fields": case(on(*OP, {"FileSystems": [{}, {"FileSystemId": "", "FileSystemType": "", "KmsKeyId": ""},
                                                    fs("literal", KmsKeyId="None")]})),
    "denied": case(on(*OP, error="AccessDenied")),
    "second_page_fails": case(on(*OP, {"FileSystems": [fs("fs-1", KmsKeyId=KEY)]}, error="ThrottlingException", on_page=1)),
    "not_in_use": case(on(*OP, error="SubscriptionRequiredException")),
    "not_in_use_no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"),
                                   on(*OP, error="SubscriptionRequiredException")),
}
