from tests.aws_parity import case, on

DATABASES, BUCKETS = ("rds", "describe_db_instances"), ("s3", "list_buckets")
VERSIONING, REPLICATION, ENCRYPTION = (("s3", f"get_bucket_{name}") for name in ("versioning", "replication", "encryption"))
(VAULTS, POINTS, PLANS, PLAN, SELECTIONS, SELECTION, TESTS, TEST, TEST_SELECTIONS, RESTORES, JOBS) = (("backup", op) for op in (
    "list_backup_vaults", "list_recovery_points_by_backup_vault", "list_backup_plans", "get_backup_plan", "list_backup_selections",
    "get_backup_selection", "list_restore_testing_plans", "get_restore_testing_plan", "list_restore_testing_selections",
    "list_restore_jobs", "list_backup_jobs"))
GOV = on("sts", "get_caller_identity", {"Account": "111122223333", "UserId": "x", "Arn": "arn:aws-us-gov:iam::111122223333:role/reader"})
DAY = "2026-11-01T05:00:00+00:00"
DATABASE = {
    "DBInstanceIdentifier": "full", "BackupRetentionPeriod": 7, "PreferredBackupWindow": "05:00-06:00", "BackupTarget": "outposts",
    "LatestRestorableTime": DAY, "StorageEncrypted": True, "DeletionProtection": True, "KmsKeyId": "arn:key",
    "DBInstanceAutomatedBackupsReplications": [{"DBInstanceAutomatedBackupsArn": "arn:aws:rds:us-west-2:1:auto-backup:ab"},
                                               {"DBInstanceAutomatedBackupsArn": "arn:aws:rds:us-east-2:1:auto-backup:cd"}]}
OTHER_DATABASES = [
    {"DBInstanceIdentifier": "off", "BackupRetentionPeriod": 0, "StorageEncrypted": False, "DeletionProtection": False,
     "DBInstanceAutomatedBackupsReplications": []}, {"DBInstanceIdentifier": "bare"},
    {"DBInstanceIdentifier": "odd", "BackupRetentionPeriod": 1, "PreferredBackupWindow": "",
     "DBInstanceAutomatedBackupsReplications": [{}]},
    {"DBInstanceIdentifier": "short-arn", "DBInstanceAutomatedBackupsReplications": [{"DBInstanceAutomatedBackupsArn": "arn:x"}]}]


def names(*buckets: str) -> dict:
    return {"Buckets": [{"Name": b, "CreationDate": DAY} for b in buckets]}


def of(bucket: str) -> dict:
    return {"when": {"Bucket": bucket}}


def replication(*rules: dict) -> dict:
    return {"ReplicationConfiguration": {"Role": "arn:role", "Rules": list(rules)}}


SSE = {"ServerSideEncryptionConfiguration": {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]}}
BUCKET_ANSWERS = [
    on(*VERSIONING, {"Status": "Enabled", "MFADelete": "Disabled"}, **of("full")), on(*VERSIONING, {"Status": "Suspended"}, **of("off")),
    on(*VERSIONING, {}, **of("bare")), on(*VERSIONING, error="AccessDenied"),
    on(*REPLICATION, replication({"Status": "Enabled", "Destination": {"Bucket": "arn:aws:s3:::copy"}},
                                 {"Status": "Enabled", "Destination": {"Bucket": "arn:aws:s3:::second"}}), **of("full")),
    on(*REPLICATION, replication(), **of("bare")), on(*REPLICATION, error="ReplicationConfigurationNotFoundError"),
    on(*ENCRYPTION, SSE, **of("full")), on(*ENCRYPTION, {}, **of("bare")),
    on(*ENCRYPTION, error="ServerSideEncryptionConfigurationNotFoundError")]
RULE = {
    "RuleId": "rule-1", "RuleName": "daily", "ScheduleExpression": "cron(0 5 ? * * *)", "ScheduleExpressionTimezone": "Etc/UTC",
    "TargetBackupVaultName": "vault", "TargetLogicallyAirGappedBackupVaultArn": "arn:gap", "StartWindowMinutes": 60,
    "CompletionWindowMinutes": 0, "EnableContinuousBackup": True, "RecoveryPointTags": {"left": "out"},
    "Lifecycle": {"MoveToColdStorageAfterDays": 0, "DeleteAfterDays": 365, "DeleteAfterEvent": "DELETE_AFTER_COPY",
                  "OptInToArchiveForSupportedResources": True},
    "CopyActions": [{"DestinationBackupVaultArn": "arn:copy", "Lifecycle": {"DeleteAfterDays": 90}}, {"DestinationBackupVaultArn": "arn:keep"}]}
PLAN_1 = {"BackupPlanId": "plan-1", "BackupPlanArn": "arn:plan-1", "BackupPlanName": "daily", "CreationDate": DAY,
          "LastExecutionDate": "2026-11-30T05:00:00.250000-07:00", "VersionId": "left-out"}
CHOSEN = {"Resources": ["*"], "NotResources": ["arn:no"], "SelectionName": "x", "IamRoleArn": "y",
          "ListOfTags": [{"ConditionType": "STRINGEQUALS", "ConditionKey": "k", "ConditionValue": "v"}],
          "Conditions": {k: [{"ConditionKey": k, "ConditionValue": "v"}] for k in ("StringNotLike", "StringLike", "StringNotEquals", "StringEquals")}}


def selection(ident: str, answer: dict | None = None, **extra) -> dict:
    return on(*SELECTION, answer or {}, when={"BackupPlanId": "plan-1", "SelectionId": ident}, **extra)


TEST_PLAN = {"RestoreTestingPlanArn": "arn:test-1", "RestoreTestingPlanName": "weekly", "ScheduleExpression": "cron(0 5 ? * SUN *)",
             "ScheduleExpressionTimezone": "Etc/UTC", "StartWindowHours": 24, "CreationTime": DAY, "LastExecutionTime": DAY,
             "LastUpdateTime": DAY}


def restore(ident: str, start: str = "", end: str = "", **extra) -> dict:
    return {"RestoreJobId": ident, "Status": "COMPLETED", **({"CreationDate": start} if start else {}),
            **({"CompletionDate": end} if end else {}), **extra}


RESTORE_JOBS = [
    [restore("other-zone", "2026-11-20T10:00:00.250000-07:00", "2026-11-20T17:25:00.600000+00:00", StatusMessage="", PercentDone="100%",
             ResourceType="RDS", SourceResourceArn="arn:db", RecoveryPointArn="arn:point", RecoveryPointCreationDate=DAY,
             ValidationStatus="SUCCESSFUL", CreatedBy={"RestoreTestingPlanArn": "arn:test-1"}, IsParent=False, ParentJobId="p")],
    [restore("half", "2026-11-20T10:00:00+00:00", "2026-11-20T10:00:02.500000+00:00", CreatedBy={}, IsParent=True),
     restore("backwards", "2026-11-20T10:00:02.500000+00:00", "2026-11-20T10:00:00+00:00", Status="FAILED"),
     restore("instant", DAY, DAY), restore("running", DAY, Status="RUNNING"), restore("bare", Status="PENDING")]]


def job(ident: str, state: str, **extra) -> dict:
    return {"BackupJobId": ident, "State": state, **extra}


def jobs(state: str, *pages: list, **extra) -> dict:
    return on(*JOBS, *({"BackupJobs": page} for page in pages or [[]]), when={"ByState": state}, **extra)


NO_JOBS = [jobs(state) for state in ("FAILED", "ABORTED", "EXPIRED", "PARTIAL")]
SOME_JOBS = [
    jobs("FAILED", [job("job-1", "FAILED", StatusMessage="No", MessageCategory="AccessDenied", ResourceArn="arn:db", ResourceType="RDS",
                        BackupVaultName="vault", CreationDate=DAY, CompletionDate=DAY, IsParent=False, ParentJobId="p",
                        CreatedBy={"BackupPlanId": "plan-1", "BackupRuleId": "rule-1", "BackupPlanArn": "left-out"})],
         [job("job-2", "FAILED")]),
    jobs("ABORTED", [job("job-3", "ABORTED", CreatedBy={})]), jobs("EXPIRED"), jobs("PARTIAL", [job("job-4", "PARTIAL")])]
NO_RDS_S3 = [on(*DATABASES, {"DBInstances": []}), on(*BUCKETS, {"Buckets": []})]
NO_VAULTS, NO_PLANS = on(*VAULTS, {"BackupVaultList": []}), on(*PLANS, {"BackupPlansList": []})
NO_TESTS, NO_RESTORES = on(*TESTS, {"RestoreTestingPlans": []}), on(*RESTORES, {"RestoreJobs": []})
QUIET = [*NO_RDS_S3, NO_VAULTS, NO_PLANS]
SOME_VAULTS = on(*VAULTS, {"BackupVaultList": [{"BackupVaultName": "vault", "BackupVaultArn": "arn:vault", "CreationDate": DAY}]},
                 {"BackupVaultList": [{"BackupVaultName": "second"}]})
SOME_POINTS = [on(*POINTS, {"RecoveryPoints": [{"RecoveryPointArn": "arn:1", "CreationDate": DAY, "IsEncrypted": False}]},
                  {"RecoveryPoints": [{"RecoveryPointArn": "arn:2"}]}, when={"BackupVaultName": "vault"}),
               on(*POINTS, {"RecoveryPoints": []}, when={"BackupVaultName": "second"})]
SOME_PLANS = [
    on(*PLANS, {"BackupPlansList": [PLAN_1]}, {"BackupPlansList": [{"BackupPlanId": "plan-2"}]}),
    on(*PLAN, {"BackupPlan": {"BackupPlanName": "daily", "Rules": [RULE, {"RuleName": "bare", "TargetBackupVaultName": "v",
                                                                         "EnableContinuousBackup": False}]}}, when={"BackupPlanId": "plan-1"}),
    on(*PLAN, {"BackupPlan": {"BackupPlanName": "bare", "Rules": []}}, when={"BackupPlanId": "plan-2"}),
    on(*SELECTIONS, {"BackupSelectionsList": [{"SelectionId": "sel-1", "SelectionName": "one", "IamRoleArn": "arn:role", "CreationDate": DAY}]},
       {"BackupSelectionsList": [{"SelectionId": "sel-2"}, {"SelectionId": "sel-3"}]}, when={"BackupPlanId": "plan-1"}),
    on(*SELECTIONS, {"BackupSelectionsList": []}, when={"BackupPlanId": "plan-2"}),
    selection("sel-1", {"BackupSelection": CHOSEN}),
    selection("sel-2", {"BackupSelection": {"SelectionName": "x", "IamRoleArn": "y"}}), selection("sel-3", {"SelectionId": "sel-3"})]
SOME_TESTS = [
    on(*TESTS, {"RestoreTestingPlans": [TEST_PLAN]}, {"RestoreTestingPlans": [{"RestoreTestingPlanName": "bare"}]}),
    on(*TEST, {"RestoreTestingPlan": {"RecoveryPointSelection": {
        "Algorithm": "LATEST_WITHIN_WINDOW", "IncludeVaults": ["*"], "ExcludeVaults": ["x"], "RecoveryPointTypes": ["SNAPSHOT"],
        "SelectionWindowDays": 0}}}, when={"RestoreTestingPlanName": "weekly"}),
    on(*TEST, {"RestoreTestingPlan": {"RestoreTestingPlanName": "bare"}}, when={"RestoreTestingPlanName": "bare"}),
    on(*TEST_SELECTIONS, {"RestoreTestingSelections": [{
        "RestoreTestingSelectionName": "databases", "ProtectedResourceType": "RDS", "ValidationWindowHours": 0, "IamRoleArn": "arn:role",
        "CreationTime": DAY, "RestoreTestingPlanName": "left-out"}]}, {"RestoreTestingSelections": [{"ProtectedResourceType": "S3"}]},
       when={"RestoreTestingPlanName": "weekly"}),
    on(*TEST_SELECTIONS, {"RestoreTestingSelections": []}, when={"RestoreTestingPlanName": "bare"})]


def testing(error: str, *rules: dict, message: str = "", **extra) -> dict:
    """Listing the restore testing plans fails."""
    return case(*rules, *QUIET, on(*TESTS, error=error, message=message), NO_RESTORES, *NO_JOBS, **extra)


def lookback(text: str, valid: bool = True) -> dict:
    # The bash stops at a bad setting before it asks for the identity; run_fetcher always asks first.
    return case(*QUIET, NO_TESTS, NO_RESTORES, *NO_JOBS, env={"BACKUP_JOB_LOOKBACK_DAYS": text}, same_requests=valid)


CASES = {
    "empty": case(*QUIET, NO_TESTS, NO_RESTORES, *NO_JOBS),
    "populated": case(
        on(*DATABASES, {"DBInstances": [DATABASE]}, {"DBInstances": OTHER_DATABASES}),
        on(*BUCKETS, names("full", "off"), names("bare", "unreadable")), *BUCKET_ANSWERS, SOME_VAULTS, *SOME_POINTS, *SOME_PLANS,
        *SOME_TESTS, on(*RESTORES, *({"RestoreJobs": page} for page in RESTORE_JOBS)), *SOME_JOBS),
    "some_buckets": case(NO_RDS_S3[0], on(*BUCKETS, names("full", "off", "bare")), *BUCKET_ANSWERS, NO_VAULTS, NO_PLANS, NO_TESTS,
                         NO_RESTORES, *NO_JOBS, env={"BUCKETS_TO_INCLUDE": " bare  full missing official"}),
    # The text of a bucket's swallowed error still takes part in the failure code.
    "every_list_denied": case(on(*DATABASES, error="AccessDenied"), on(*BUCKETS, error="AccessDenied"), *(
        on(*op, error="AccessDeniedException") for op in (VAULTS, PLANS, TESTS, RESTORES, JOBS))),
    "bucket_error_names_the_code": case(NO_RDS_S3[0], on(*BUCKETS, names("off")), on(*VERSIONING, error="AccessDenied"), *BUCKET_ANSWERS,
                                        on(*VAULTS, error="ServiceUnavailableException"), NO_PLANS, NO_TESTS, NO_RESTORES, *NO_JOBS),
    "second_pages_fail": case(
        on(*DATABASES, {"DBInstances": [DATABASE]}, error="Throttling", on_page=1), on(*BUCKETS, names("full"), error="SlowDown", on_page=1),
        *(on(*op, {key: []}, error="ThrottlingException", on_page=1) for op, key in (
            (VAULTS, "BackupVaultList"), (PLANS, "BackupPlansList"), (TESTS, "RestoreTestingPlans"), (RESTORES, "RestoreJobs"),
            (JOBS, "BackupJobs")))),
    "details_denied": case(
        *NO_RDS_S3, SOME_VAULTS, on(*POINTS, error="AccessDeniedException", when={"BackupVaultName": "vault"}), SOME_POINTS[1],
        SOME_PLANS[0], on(*PLAN, error="AccessDeniedException", when={"BackupPlanId": "plan-1"}), SOME_PLANS[2], SOME_PLANS[3],
        on(*SELECTIONS, error="AccessDeniedException", when={"BackupPlanId": "plan-2"}), selection("sel-1", error="AccessDeniedException"),
        *SOME_PLANS[6:], SOME_TESTS[0], on(*TEST, error="AccessDeniedException", when={"RestoreTestingPlanName": "weekly"}), SOME_TESTS[2],
        SOME_TESTS[3], on(*TEST_SELECTIONS, error="AccessDeniedException", when={"RestoreTestingPlanName": "bare"}), NO_RESTORES, *NO_JOBS),
    "one_job_state_denied": case(*QUIET, NO_TESTS, NO_RESTORES, *SOME_JOBS[:2], jobs("EXPIRED", error="AccessDeniedException"), SOME_JOBS[3]),
    "govcloud": case(GOV, *QUIET, *SOME_TESTS, NO_RESTORES, *NO_JOBS),
    "govcloud_testing_denied": testing("AccessDeniedException", GOV),
    "govcloud_testing_unknown": testing("UnknownOperationException", GOV, region="us-east-1"),
    "govcloud_testing_throttled": testing("ThrottlingException", GOV),
    "govcloud_testing_expired": testing("ExpiredTokenException", GOV),
    "govcloud_testing_unreachable": testing("EndpointConnectionError", GOV),
    "govcloud_testing_down": testing("ServiceUnavailableException", GOV),
    "govcloud_testing_no_token": testing("OtherException", GOV, message="The SSO token could not be loaded"),
    # Its error leaves the run, so it does not name the cause of the other failure.
    "govcloud_testing_denied_other_failure": case(GOV, *QUIET, on(*TESTS, error="AccessDeniedException"),
                                                  on(*RESTORES, error="ServiceUnavailableException"), *NO_JOBS),
    "commercial_testing_unknown": testing("UnknownOperationException"),
    # Without the identity, the region says which partition this is.
    "no_identity_in_govcloud": testing("AccessDeniedException", on("sts", "get_caller_identity", error="ThrottlingException")),
    "no_identity_elsewhere": testing("UnknownOperationException", on("sts", "get_caller_identity", error="ThrottlingException"), region="us-east-1"),
    "ambient_govcloud_region": testing("AccessDeniedException", on("sts", "get_caller_identity", error="ThrottlingException"), region="",
                                       env={"AWS_REGION": "us-gov-east-1"}),
    "no_region": case(NO_RDS_S3[1], region=""),
    "lookback_7": lookback("7"),
    "lookback_90": lookback("90"),
    "lookback_365": lookback("365"),
    "lookback_empty": lookback(""),
    **{f"lookback_invalid_{n}": lookback(text, valid=False) for n, text in enumerate(("0", "366", "08", "30d", "-5", "1000"))},
}
