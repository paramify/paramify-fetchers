from tests.aws_parity import case, on

OP = ("backup", "list_backup_vaults")
KMS = "arn:aws-us-gov:kms:us-gov-west-1:111122223333:"


def vault(name: str, **extra) -> dict:
    return {"BackupVaultName": name, "BackupVaultArn": f"arn:aws-us-gov:backup:us-gov-west-1:111122223333:backup-vault:{name}",
            "CreationDate": "2026-01-01T00:00:00.123000+00:00", "NumberOfRecoveryPoints": 0, **extra}


CASES = {
    "empty": case(on(*OP, {"BackupVaultList": []})),
    "populated": case(on(*OP, {"BackupVaultList": [vault("cmk", EncryptionKeyArn=KMS + "key/1", NumberOfRecoveryPoints=7, Locked=True),
                                                   vault("default", EncryptionKeyArn=KMS + "alias/aws/backup")]},
                              {"BackupVaultList": [vault("no-key"), vault("cmk-2", EncryptionKeyArn=KMS + "key/2"), {}]})),
    "blank_key": case(on(*OP, {"BackupVaultList": [vault("a", EncryptionKeyArn="")]})),
    "denied": case(on(*OP, error="AccessDenied")),
    "second_page_fails": case(on(*OP, {"BackupVaultList": [vault("a")]}, error="ThrottlingException", on_page=1)),
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*OP, error="ExpiredToken")),
}
