from tests.aws_parity import case, on

SINCE_BASH = "a table named None is a table; what was not read is null, not empty"

LIST, DESCRIBE = ("dynamodb", "list_tables"), ("dynamodb", "describe_continuous_backups")


def backups(name: str, status: str = "ENABLED", **pitr) -> dict:
    return on(*DESCRIBE, {"ContinuousBackupsDescription": {
        "ContinuousBackupsStatus": status, **({"PointInTimeRecoveryDescription": pitr} if pitr else {})}}, when={"TableName": name})


ON = {"PointInTimeRecoveryStatus": "ENABLED", "EarliestRestorableDateTime": "2026-11-01T00:00:00+00:00",
      "LatestRestorableDateTime": "2026-12-01T11:55:00.250000+00:00"}
CASES = {
    "empty": case(on(*LIST, {"TableNames": []})),
    "populated": case(on(*LIST, {"TableNames": ["zeta", "off"]}, {"TableNames": ["none-set", "disabled", "no-latest"]}),
                      backups("zeta", **ON), backups("off", PointInTimeRecoveryStatus="DISABLED"), backups("none-set"),
                      backups("disabled", "DISABLED"),
                      backups("no-latest", PointInTimeRecoveryStatus="ENABLED", EarliestRestorableDateTime="2026-11-01T00:00:00+00:00")),
    "status_absent": case(on(*LIST, {"TableNames": ["a"]}), on(*DESCRIBE, {"ContinuousBackupsDescription": {}})),
    # A successful call that answers nothing is recorded as a failed one.
    "empty_details": case(on(*LIST, {"TableNames": ["a", "b"]}), on(*DESCRIBE, {}, when={"TableName": "a"}), backups("b", **ON)),
    "lone_table_named_none": case(on(*LIST, {"TableNames": ["None"]}), backups("None", **ON)),
    "table_named_none": case(on(*LIST, {"TableNames": ["None", "b"]}), backups("None", **ON), backups("b")),
    "list_denied": case(on(*LIST, error="AccessDeniedException")),
    "list_second_page_fails": case(on(*LIST, {"TableNames": ["a"]}, error="ThrottlingException", on_page=1)),
    "one_table_denied": case(on(*LIST, {"TableNames": ["a", "b", "c"]}), backups("a", **ON),
                             on(*DESCRIBE, error="AccessDeniedException", when={"TableName": "b"}), backups("c")),
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), on(*LIST, error="ExpiredToken")),
}
