from tests.aws_cases.efs_encryption_status import fs
from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty"

DEFAULT, KEY = ("ec2", "get_ebs_encryption_by_default"), ("ec2", "get_ebs_default_kms_key_id")
VOLUMES, FILES = ("ec2", "describe_volumes"), ("efs", "describe_file_systems")
ARN = "arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/example"
DEFAULT_ON, KEY_SET = on(*DEFAULT, {"EbsEncryptionByDefault": True}), on(*KEY, {"KmsKeyId": ARN})
NO_VOLUMES, NO_FILES = on(*VOLUMES, {"Volumes": []}), on(*FILES, {"FileSystems": []})


def vol(ident: str, **extra) -> dict:
    return {"VolumeId": ident, "State": "in-use", "Size": 8, "VolumeType": "gp3", **extra}


CASES = {
    "empty": case(DEFAULT_ON, KEY_SET, NO_VOLUMES, NO_FILES),
    "populated": case(
        on(*DEFAULT, {"EbsEncryptionByDefault": False}), on(*KEY, {"KmsKeyId": "alias/aws/ebs"}),
        on(*VOLUMES, {"Volumes": [vol("vol-1", Encrypted=True, KmsKeyId=ARN), vol("vol-2", Encrypted=False)]},
                     {"Volumes": [vol("vol-3", Encrypted=True, State="available", Size=0)]}),
        on(*FILES, {"FileSystems": [fs("fs-1", Encrypted=True, KmsKeyId=ARN)]},
                   {"FileSystems": [fs("fs-2", Encrypted=False), fs("fs-3")]})),
    "fields_absent": case(on(*DEFAULT, {}), on(*KEY, {}), on(*VOLUMES, {"Volumes": [{"VolumeId": "vol-1"}, {}]}), NO_FILES),
    "two_of_three": case(DEFAULT_ON, KEY_SET, on(*VOLUMES, {"Volumes": [vol("a", Encrypted=True), vol("b", Encrypted=True)]}),
                         on(*FILES, {"FileSystems": [fs("c")]})),
    # An answer without its list is recorded as a failed list.
    "lists_absent": case(DEFAULT_ON, KEY_SET, on(*VOLUMES, {}), on(*FILES, {})),
    "defaults_denied": case(on(*DEFAULT, error="UnauthorizedOperation"), on(*KEY, error="UnauthorizedOperation"),
                            on(*VOLUMES, {"Volumes": [vol("a", Encrypted=True)]}), NO_FILES),
    "volumes_denied": case(DEFAULT_ON, KEY_SET, on(*VOLUMES, error="UnauthorizedOperation"),
                           on(*FILES, {"FileSystems": [fs("a", Encrypted=True)]})),
    "files_second_page_fails": case(DEFAULT_ON, KEY_SET, on(*VOLUMES, {"Volumes": [vol("a", Encrypted=True)]}),
                                    on(*FILES, {"FileSystems": [fs("a")]}, error="ThrottlingException", on_page=1)),
    "everything_fails": case(on("sts", "get_caller_identity", error="ExpiredToken"),
                             *(on(*op, error="ExpiredToken") for op in (DEFAULT, KEY, VOLUMES, FILES))),
}
