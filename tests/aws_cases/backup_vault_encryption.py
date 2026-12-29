from tests.aws_parity import case, on

SINCE_BASH = "KMS says who manages each key, and what was not read is null"

OP = ("backup", "list_backup_vaults")
KMS = "arn:aws-us-gov:kms:us-gov-west-1:111122223333:"


def vault(name: str, **extra) -> dict:
    return {"BackupVaultName": name, "BackupVaultArn": f"arn:aws-us-gov:backup:us-gov-west-1:111122223333:backup-vault:{name}",
            "CreationDate": "2026-01-01T00:00:00.123000+00:00", "NumberOfRecoveryPoints": 0, **extra}


def key(name: str, manager: str = "", **extra) -> dict:
    return on("kms", "describe_key", {"KeyMetadata": {"KeyId": name, "KeyManager": manager}} if manager else {}, when={"KeyId": KMS + name},
              **extra)


TWO = on(*OP, {"BackupVaultList": [vault("cmk", EncryptionKeyArn=KMS + "key/1"), vault("default", EncryptionKeyArn=KMS + "key/aws")]})
CASES = {
    "empty": case(on(*OP, {"BackupVaultList": []})),
    "populated": case(on(*OP, {"BackupVaultList": [vault("cmk", EncryptionKeyArn=KMS + "key/1", NumberOfRecoveryPoints=7, Locked=True),
                                                   vault("default", EncryptionKeyArn=KMS + "key/aws"), vault("default-2", EncryptionKeyArn=KMS + "key/aws")]},
                              {"BackupVaultList": [vault("no-key"), vault("cmk-2", EncryptionKeyArn=KMS + "key/2"), {}]}),
                      key("key/1", "CUSTOMER"), key("key/2", "CUSTOMER"), key("key/aws", "AWS")),
    "aws_owned_key": case(on(*OP, {"BackupVaultList": [
        vault("air-gapped", VaultType="LOGICALLY_AIR_GAPPED_BACKUP_VAULT", EncryptionKeyType="AWS_OWNED_KMS_KEY", EncryptionKeyArn=KMS + "key/x"),
        vault("creating", EncryptionKeyType="AWS_OWNED_KMS_KEY")]})),
    "one_key_denied": case(TWO, key("key/1", error="AccessDeniedException"), key("key/aws", "AWS")),
    "blank_key": case(on(*OP, {"BackupVaultList": [vault("a", EncryptionKeyArn="")]})),
    "denied": case(on(*OP, error="AccessDenied")),
    "second_page_fails": case(on(*OP, {"BackupVaultList": [vault("a")]}, error="ThrottlingException", on_page=1)),
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*OP, error="ExpiredToken")),
}
