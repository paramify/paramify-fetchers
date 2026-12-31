from tests.aws_parity import case, on

SINCE_BASH = "a policy or lock that was not read is null, not none; a vault named None is a vault"

LIST, ACCESS, LOCK = ("glacier", "list_vaults"), ("glacier", "get_vault_access_policy"), ("glacier", "get_vault_lock")
POLICY = '{"Version": "2012-10-17", "Statement": [{"Sid": "é", "Effect": "Deny", "Principal": "*", "Action": "glacier:DeleteArchive"}]}'
NO_ACCESS, NO_LOCK = on(*ACCESS, error="ResourceNotFoundException"), on(*LOCK, error="ResourceNotFoundException")


def vaults(*names: str) -> dict:
    return {"VaultList": [{"VaultName": n, "VaultARN": f"arn:aws-us-gov:glacier:us-gov-west-1:111122223333:vaults/{n}"} for n in names]}


def access(name: str, text: str) -> dict:
    return on(*ACCESS, {"policy": {"Policy": text}}, when={"vaultName": name})


def lock(name: str, **fields) -> dict:
    return on(*LOCK, {"CreationDate": "2026-01-01T00:00:00.000Z", **fields}, when={"vaultName": name})


CASES = {
    "empty": case(on(*LIST, {"VaultList": []})),
    "no_list": case(on(*LIST)),
    "populated": case(on(*LIST, vaults("records", "backup"), vaults("plain")),
                      access("records", POLICY), lock("records", State="Locked", Policy=POLICY),
                      access("backup", '{"b": 1, "a": [2.5, null, false]}'), lock("backup", State="InProgress", Policy='{"z": 1, "a": 2}'),
                      NO_ACCESS, NO_LOCK),
    "policies_that_do_not_parse": case(on(*LIST, vaults("a", "b", "c", "d")), access("a", "not json"), lock("a", State="Locked", Policy="{"),
                                       access("b", '{"a": 1} more'), lock("b", State="Locked", Policy='{"a": 1} more'),
                                       access("c", "null"), lock("c", State="", Policy="null"), access("d", '"text"'), lock("d", Policy="[]")),
    "missing_fields": case(on(*LIST, {"VaultList": [{}, {"VaultName": "no-arn"}, *vaults("None", "bare")["VaultList"]]}),
                           on(*ACCESS, {"policy": {}}, when={"vaultName": "bare"}), on(*ACCESS), lock("bare"), lock("no-arn"), lock("None")),
    "policies_denied": case(on(*LIST, vaults("records")), on(*ACCESS, error="AccessDenied"), on(*LOCK, error="AccessDenied")),
    "policies_denied_no_identity": case(on("sts", "get_caller_identity", error="Throttling"), on(*LIST, vaults("records")),
                                        on(*ACCESS, error="AccessDenied"), NO_LOCK),
    "list_denied": case(on(*LIST, error="AccessDenied")),
    "second_page_fails": case(on(*LIST, vaults("records"), error="ThrottlingException", on_page=1)),
    "not_in_use": case(on(*LIST, error="SubscriptionRequiredException")),
    "not_in_use_no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"),
                                   on(*LIST, error="SubscriptionRequiredException")),
}
