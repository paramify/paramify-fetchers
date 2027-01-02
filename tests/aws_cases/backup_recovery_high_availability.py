from tests.aws_parity import ambient_cases, case, on

SINCE_BASH = "what was not read is null, not empty"

SNAPSHOTS, POLICIES = ("ec2", "describe_snapshots"), ("dlm", "get_lifecycle_policies")
PLANS, PLAN, SELECTIONS, SELECTION, VAULTS, JOBS = (("backup", op) for op in (
    "list_backup_plans", "get_backup_plan", "list_backup_selections", "get_backup_selection", "list_backup_vaults",
    "list_backup_jobs"))
DAY = "2026-11-01T05:00:00+00:00"
KEYS = {SNAPSHOTS: "Snapshots", POLICIES: "Policies", PLANS: "BackupPlansList", VAULTS: "BackupVaultList", JOBS: "BackupJobs"}
NONE = {op: on(*op, {key: []}) for op, key in KEYS.items()}

SOME_SNAPSHOTS = on(
    *SNAPSHOTS,
    {"Snapshots": [{"SnapshotId": "snap-1", "VolumeId": "vol-1", "State": "completed", "StartTime": "2026-11-01T05:00:00.123000+00:00",
                    "Encrypted": True, "VolumeSize": 8, "Description": "Tägliche \"Sicherung\" \\ 日",
                    "Tags": [{"Key": "Name", "Value": "a"}]}]},
    {"Snapshots": [{"SnapshotId": "snap-2", "Encrypted": False, "Tags": []}]})
SOME_POLICIES = on(*POLICIES, {"Policies": [
    {"PolicyId": "policy-1", "Description": "daily", "State": "ENABLED", "Tags": {"b": "1", "a": "2"}, "PolicyType": "EBS_SNAPSHOT_MANAGEMENT"},
    {"PolicyId": "policy-2", "State": "ERROR", "DefaultPolicy": False}]})
SOME_PLANS = on(
    *PLANS,
    {"BackupPlansList": [{"BackupPlanId": "plan-1", "BackupPlanArn": "arn:plan-1", "BackupPlanName": "daily", "VersionId": "v1",
                          "CreationDate": DAY, "LastExecutionDate": "2026-11-30T05:00:00.250000-07:00",
                          "AdvancedBackupSettings": [{"ResourceType": "EC2", "BackupOptions": {"WindowsVSS": "enabled"}}]}]},
    {"BackupPlansList": [{"BackupPlanId": "plan-2"}]})
RULES = [
    {"RuleId": "rule-1", "RuleName": "daily", "ScheduleExpression": "cron(0 5 ? * * *)", "ScheduleExpressionTimezone": "Etc/UTC",
     "TargetBackupVaultName": "vault", "TargetLogicallyAirGappedBackupVaultArn": "arn:gap", "StartWindowMinutes": 60,
     "CompletionWindowMinutes": 0, "EnableContinuousBackup": True, "RecoveryPointTags": {"left": "out"},
     "Lifecycle": {"MoveToColdStorageAfterDays": 0, "DeleteAfterDays": 365, "DeleteAfterEvent": "DELETE_AFTER_COPY",
                   "OptInToArchiveForSupportedResources": True},
     "CopyActions": [{"DestinationBackupVaultArn": "arn:copy", "Lifecycle": {"DeleteAfterDays": 90}},
                     {"DestinationBackupVaultArn": "arn:keep"}]},
    {"RuleName": "bare", "TargetBackupVaultName": "vault", "EnableContinuousBackup": False}]
DETAILS = [on(*PLAN, {"BackupPlanId": "plan-1", "BackupPlan": {"BackupPlanName": "daily", "Rules": RULES}}, when={"BackupPlanId": "plan-1"}),
           on(*PLAN, {"BackupPlanId": "plan-2"}, when={"BackupPlanId": "plan-2"})]
LISTED = [
    on(*SELECTIONS, {"BackupSelectionsList": [{"SelectionId": "sel-1", "SelectionName": "databases", "BackupPlanId": "plan-1",
                                               "CreationDate": DAY, "CreatorRequestId": "left-out", "IamRoleArn": "arn:role"}]},
       {"BackupSelectionsList": [{"SelectionId": "sel-2"}, {"SelectionId": "sel-3"}]}, when={"BackupPlanId": "plan-1"}),
    on(*SELECTIONS, {"BackupSelectionsList": []}, when={"BackupPlanId": "plan-2"})]


def selection(ident: str, answer: dict | None = None, **extra) -> dict:
    return on(*SELECTION, answer or {}, when={"BackupPlanId": "plan-1", "SelectionId": ident}, **extra)


CHOSEN = [
    selection("sel-1", {"SelectionId": "sel-1", "BackupSelection": {
        "SelectionName": "x", "IamRoleArn": "y", "Resources": ["*"], "NotResources": ["arn:no"],
        "ListOfTags": [{"ConditionType": "STRINGEQUALS", "ConditionKey": "k", "ConditionValue": "v"}],
        "Conditions": {k: [{"ConditionKey": k, "ConditionValue": "v"}]
                       for k in ("StringNotLike", "StringLike", "StringNotEquals", "StringEquals")}}}),
    selection("sel-2", {"BackupSelection": {"SelectionName": "x", "IamRoleArn": "y", "Conditions": {"StringLike": []}}}),
    selection("sel-3", {"SelectionId": "sel-3"})]
SOME_VAULTS = on(
    *VAULTS,
    {"BackupVaultList": [{"BackupVaultName": "vault", "BackupVaultArn": "arn:vault", "VaultType": "BACKUP_VAULT", "CreationDate": DAY,
                          "EncryptionKeyArn": "arn:key", "NumberOfRecoveryPoints": 12, "Locked": True, "MinRetentionDays": 7,
                          "MaxRetentionDays": 365, "LockDate": "2026-12-01T00:00:00+00:00"}]},
    {"BackupVaultList": [{"BackupVaultName": "open", "NumberOfRecoveryPoints": 0, "Locked": False}]})
SOME_JOBS = on(
    *JOBS,
    {"BackupJobs": [{"BackupJobId": "job-1", "AccountId": "111122223333", "State": "COMPLETED", "ResourceArn": "arn:db", "ResourceType": "RDS",
                     "ResourceName": "db", "BackupVaultName": "vault", "BackupVaultArn": "left-out", "RecoveryPointArn": "arn:point",
                     "CreationDate": DAY, "CompletionDate": "2026-11-01T05:20:00.500000+00:00", "BackupSizeInBytes": 0, "IamRoleArn": "left-out",
                     "PercentDone": "100.0", "IsParent": False,
                     "CreatedBy": {"BackupPlanId": "plan-1", "BackupPlanArn": "left-out", "BackupRuleId": "rule-1"}}]},
    {"BackupJobs": [{"BackupJobId": "job-2", "State": "FAILED", "StatusMessage": "no\taccess", "MessageCategory": "AccessDenied",
                     "IsParent": True, "ParentJobId": "job-0", "CreatedBy": {}}, {"BackupJobId": "job-3"}]})
FULL = [SOME_SNAPSHOTS, SOME_POLICIES, SOME_PLANS, *DETAILS, *LISTED, *CHOSEN, SOME_VAULTS, SOME_JOBS]


def failing(*rules: dict, **extra) -> dict:
    """The full account, with these rules answering first."""
    return case(*rules, *FULL, **extra)


CASES = {
    "empty": case(*NONE.values()),
    "no_answers": case(*(on(*op, {}) for op in KEYS)),
    "populated": case(*FULL),
    "every_list_denied": case(*(on(*op, error="AccessDeniedException") for op in KEYS)),
    "second_pages_fail": failing(*(on(*op, {KEYS[op]: []}, error="ThrottlingException", on_page=1)
                                   for op in (SNAPSHOTS, PLANS, VAULTS, JOBS))),
    "plan_denied": failing(on(*PLAN, error="AccessDeniedException", when={"BackupPlanId": "plan-1"})),
    "selections_denied": failing(on(*SELECTIONS, error="AccessDeniedException", when={"BackupPlanId": "plan-1"})),
    "selections_second_page_fails": failing(on(*SELECTIONS, {"BackupSelectionsList": [{"SelectionId": "sel-1"}]},
                                               error="InternalServerError", on_page=1, when={"BackupPlanId": "plan-1"})),
    "selection_denied": failing(selection("sel-2", error="AccessDeniedException")),
    "details_missing": failing(*(on(*op, error="ResourceNotFoundException") for op in (PLAN, SELECTION))),
    "throttled": case(NONE[SNAPSHOTS], NONE[POLICIES], NONE[PLANS], NONE[VAULTS], on(*JOBS, error="ThrottlingException")),
    "unreachable": case(*(on(*op, error="EndpointConnectionError") for op in KEYS)),
    "expired": case(on("sts", "get_caller_identity", error="ExpiredToken"), *(on(*op, error="ExpiredTokenException") for op in KEYS)),
    "no_identity": failing(on("sts", "get_caller_identity", error="AccessDenied")),
    "no_region": case(*NONE.values(), region=""),
    "other_region": case(*FULL, region="eu-west-1"),
}
CASES |= ambient_cases(CASES["empty"])
