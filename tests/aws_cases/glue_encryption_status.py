from tests.aws_parity import case, on

SINCE_BASH = "what was not read is null, not empty"

CONFIGS, CATALOG = ("glue", "get_security_configurations"), ("glue", "get_data_catalog_encryption_settings")
KEY = "arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/"


def config(name: str, **encryption) -> dict:
    return {"Name": name, "EncryptionConfiguration": encryption}


FULL = config("full", S3Encryption=[{"S3EncryptionMode": "SSE-KMS", "KmsKeyArn": KEY + "s3"}, {"S3EncryptionMode": "DISABLED"}],
              CloudWatchEncryption={"CloudWatchEncryptionMode": "SSE-KMS", "KmsKeyArn": KEY + "logs"},
              JobBookmarksEncryption={"JobBookmarksEncryptionMode": "CSE-KMS", "KmsKeyArn": KEY + "bookmarks"})
OFF = config("off", S3Encryption=[{"S3EncryptionMode": "DISABLED"}], CloudWatchEncryption={"CloudWatchEncryptionMode": "DISABLED"},
             JobBookmarksEncryption={"JobBookmarksEncryptionMode": "DISABLED"})


def catalog(**settings) -> dict:
    return on(*CATALOG, {"DataCatalogEncryptionSettings": settings})


ENCRYPTED = catalog(EncryptionAtRest={"CatalogEncryptionMode": "SSE-KMS", "SseAwsKmsKeyId": KEY + "catalog"},
                    ConnectionPasswordEncryption={"ReturnConnectionPasswordEncrypted": True, "AwsKmsKeyId": KEY + "password"})
CASES = {
    "empty": case(on(*CONFIGS, {"SecurityConfigurations": []}),
                  catalog(EncryptionAtRest={"CatalogEncryptionMode": "DISABLED"},
                          ConnectionPasswordEncryption={"ReturnConnectionPasswordEncrypted": False})),
    "populated": case(on(*CONFIGS, {"SecurityConfigurations": [FULL, OFF]}, {"SecurityConfigurations": [config("a é")]}), ENCRYPTED),
    "missing_fields": case(on(*CONFIGS, {"SecurityConfigurations": [
        {}, {"Name": "none"}, config("no-s3", S3Encryption=[], CloudWatchEncryption={}, JobBookmarksEncryption={}),
        config("blank", S3Encryption=[{"KmsKeyArn": ""}], CloudWatchEncryption={"KmsKeyArn": ""},
               JobBookmarksEncryption={"KmsKeyArn": ""})]}), catalog()),
    "blank_catalog": case(on(*CONFIGS), catalog(EncryptionAtRest={"SseAwsKmsKeyId": ""}, ConnectionPasswordEncryption={"AwsKmsKeyId": ""})),
    "configs_denied": case(on(*CONFIGS, error="AccessDenied"), ENCRYPTED),
    "catalog_denied": case(on(*CONFIGS, {"SecurityConfigurations": [FULL]}), on(*CATALOG, error="AccessDenied")),
    "both_unreachable": case(on(*CONFIGS, error="EndpointConnectionError"), on(*CATALOG, error="EndpointConnectionError")),
    "second_page_fails": case(on(*CONFIGS, {"SecurityConfigurations": [FULL]}, error="ThrottlingException", on_page=1), ENCRYPTED),
}
