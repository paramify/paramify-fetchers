"""aws_backup_validation: backup plans, restore tests and job history.

The fake `aws` below pages the way the real CLI does: it merges every page of a
list operation unless the caller turns paging off. It also applies the job
filters, and prints times as CLI v2 does, with a local offset.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
FETCHER = REPO_ROOT / "fetchers" / "aws" / "backup_validation" / "fetcher.sh"

pytestmark = [pytest.mark.shell_only, pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("jq")), reason="requires bash and jq"
)]

FAKE_AWS = r"""#!/usr/bin/env python3
import json, os, sys
from datetime import datetime, timezone
args = sys.argv[1:]
with open(os.environ["FAKE_AWS_LOG"], "a") as f:
    f.write(" ".join(args) + "\n")
state = json.load(open(os.environ["FAKE_AWS_STATE"]))
op = " ".join(args[:2])
opt = lambda name: args[args.index(name) + 1] if name in args else None
key = " ".join([op] + [v for v in map(opt, ("--backup-vault-name", "--backup-plan-id", "--selection-id",
                                             "--restore-testing-plan-name", "--by-state")) if v])
if op in state["errors"]:
    sys.stderr.write("\n" + state["errors"][op] + "\n")
    sys.exit(254)
for denied in state["denied"]:
    if key == denied or op == denied:
        sys.stderr.write("An error occurred (AccessDeniedException) when calling the operation: not authorized to perform " + op + "\n")
        sys.exit(254)
if key not in state["responses"]:
    sys.stderr.write("fake aws: no response for " + key + "\n")
    sys.exit(254)
body = state["responses"][key]
if isinstance(body, dict) and "pages" in body:
    pages = body["pages"]
    name = next(iter(pages[0]))
    if "--no-paginate" in args or "--max-items" in args:
        body = dict(pages[0], NextToken="more")
    else:
        body = {name: [item for page in pages for item in page[name]]}
since = opt("--by-created-after")
if since:
    when = lambda t: datetime.fromtimestamp(t, timezone.utc) if isinstance(t, (int, float)) else datetime.fromisoformat(t.replace("Z", "+00:00"))
    body = {k: [j for j in v if when(j["CreationDate"]) > when(since)] for k, v in body.items()}
print(json.dumps(body))
"""

ACCOUNT = "111111111111"
REGION = "us-gov-west-1"
PLAN = f"arn:aws-us-gov:backup:{REGION}:{ACCOUNT}:plan:plan-1"
TEST_PLAN = f"arn:aws-us-gov:backup:{REGION}:{ACCOUNT}:restore-testing-plan:example_weekly-1"
DB = f"arn:aws-us-gov:rds:{REGION}:{ACCOUNT}:db:example-db"
LOCAL = timezone(timedelta(hours=-7))
NOW = datetime.now(LOCAL).replace(microsecond=0)


def _ago(**kw) -> str:
    return (NOW - timedelta(**kw)).isoformat()


def _restore(job_id: str, created: str | float, completed: str | float | None, **extra) -> dict:
    job = {"AccountId": ACCOUNT, "RestoreJobId": job_id, "ResourceType": "RDS", "SourceResourceArn": DB,
           "RecoveryPointArn": f"arn:aws-us-gov:rds:{REGION}:{ACCOUNT}:snapshot:awsbackup:job-1",
           "RecoveryPointCreationDate": _ago(days=3), "CreationDate": created, "IsParent": False,
           "Status": "COMPLETED" if completed else "RUNNING", "PercentDone": "100.00%"}
    return job | ({"CompletionDate": completed} if completed else {}) | extra


def _backup(job_id: str, state: str, created: str, message: str) -> dict:
    return {"BackupJobId": job_id, "State": state, "StatusMessage": message, "MessageCategory": "FAILURE",
            "ResourceArn": DB, "ResourceType": "RDS", "BackupVaultName": "example-vault", "CreationDate": created,
            "CreatedBy": {"BackupPlanId": "plan-1", "BackupPlanArn": PLAN, "BackupRuleId": "rule-1"}, "IsParent": False}


def _old_responses() -> dict:
    """What the calls the fetcher made before 0.3.0 return."""
    return {
        "sts get-caller-identity": {"Account": ACCOUNT, "Arn": f"arn:aws-us-gov:iam::{ACCOUNT}:role/example-reader"},
        "rds describe-db-instances": [
            {"DBInstanceIdentifier": "example-db", "BackupRetentionPeriod": 7, "PreferredBackupWindow": "05:00-06:00",
             "StorageEncrypted": True, "DeletionProtection": True}],
        "s3api list-buckets": ["example-bucket"],
        "s3api get-bucket-versioning": {"Status": "Enabled"},
        "s3api get-bucket-replication": {},
        "s3api get-bucket-encryption": {"ServerSideEncryptionConfiguration": {"Rules": []}},
        "backup list-backup-vaults": {"BackupVaultList": [
            {"BackupVaultName": "example-vault", "BackupVaultArn": "example-vault-arn", "CreationDate": _ago(days=90)}]},
        "backup list-recovery-points-by-backup-vault example-vault": {"RecoveryPoints": [{"Status": "COMPLETED"}]},
    }


def _empty_responses() -> dict:
    """An account that has never configured a plan or a restore test."""
    return _old_responses() | {
        "backup list-backup-plans": {"BackupPlansList": []},
        "backup list-restore-testing-plans": {"RestoreTestingPlans": []},
        "backup list-restore-jobs": {"RestoreJobs": []},
    } | {f"backup list-backup-jobs {s}": {"BackupJobs": []} for s in ("FAILED", "ABORTED", "EXPIRED", "PARTIAL")}


def _full_responses() -> dict:
    started = NOW - timedelta(days=2)
    return _empty_responses() | {
        "backup list-backup-plans": {"pages": [
            {"BackupPlansList": [{"BackupPlanId": "plan-1", "BackupPlanArn": PLAN, "BackupPlanName": "example-daily",
                                  "CreationDate": _ago(days=90), "LastExecutionDate": _ago(hours=5)}]},
            {"BackupPlansList": [{"BackupPlanId": "plan-2", "BackupPlanArn": PLAN[:-1] + "2",
                                  "BackupPlanName": "example-unused", "CreationDate": _ago(days=90)}]}]},
        "backup get-backup-plan plan-1": {"BackupPlan": {"BackupPlanName": "example-daily", "Rules": [
            {"RuleId": "rule-1", "RuleName": "daily", "ScheduleExpression": "cron(0 5 ? * * *)",
             "ScheduleExpressionTimezone": "Etc/UTC", "TargetBackupVaultName": "example-vault",
             "StartWindowMinutes": 60, "CompletionWindowMinutes": 180, "EnableContinuousBackup": True,
             "Lifecycle": {"MoveToColdStorageAfterDays": 30, "DeleteAfterDays": 365},
             "RecoveryPointTags": {"owner": "tag-not-collected"},
             "CopyActions": [{"DestinationBackupVaultArn": "example-copy-vault-arn", "Lifecycle": {"DeleteAfterDays": 90}}]},
            {"RuleId": "rule-2", "RuleName": "keep-forever", "ScheduleExpression": "cron(0 5 1 * ? *)",
             "TargetBackupVaultName": "example-vault"}]}},
        "backup get-backup-plan plan-2": {"BackupPlan": {"BackupPlanName": "example-unused", "Rules": []}},
        "backup list-backup-selections plan-1": {"pages": [
            {"BackupSelectionsList": [{"SelectionId": "sel-1", "SelectionName": "databases", "IamRoleArn": "example-role-arn"}]},
            {"BackupSelectionsList": [{"SelectionId": "sel-2", "SelectionName": "tagged", "IamRoleArn": "example-role-arn"}]}]},
        "backup list-backup-selections plan-2": {"BackupSelectionsList": []},
        "backup get-backup-selection plan-1 sel-1": {"BackupSelection": {
            "Resources": [DB], "NotResources": [DB + "-scratch"]}},
        "backup get-backup-selection plan-1 sel-2": {"BackupSelection": {
            "Resources": ["*"],
            "ListOfTags": [{"ConditionType": "STRINGEQUALS", "ConditionKey": "backup", "ConditionValue": "daily"}],
            "Conditions": {"StringEquals": [{"ConditionKey": "aws:ResourceTag/tier", "ConditionValue": "prod"}]}}},
        "backup list-restore-testing-plans": {"RestoreTestingPlans": [
            {"RestoreTestingPlanArn": TEST_PLAN, "RestoreTestingPlanName": "example_weekly",
             "ScheduleExpression": "cron(0 5 ? * SUN *)", "ScheduleExpressionTimezone": "Etc/UTC", "StartWindowHours": 24,
             "CreationTime": _ago(days=90), "LastExecutionTime": _ago(days=2)}]},
        "backup get-restore-testing-plan example_weekly": {"RestoreTestingPlan": {"RecoveryPointSelection": {
            "Algorithm": "LATEST_WITHIN_WINDOW", "IncludeVaults": ["*"], "RecoveryPointTypes": ["SNAPSHOT"],
            "SelectionWindowDays": 30}}},
        "backup list-restore-testing-selections example_weekly": {"RestoreTestingSelections": [
            {"RestoreTestingSelectionName": "databases", "ProtectedResourceType": "RDS", "ValidationWindowHours": 4,
             "IamRoleArn": "example-role-arn", "CreationTime": _ago(days=90)}]},
        "backup list-restore-jobs": {"pages": [
            {"RestoreJobs": [
                # 1500.35 seconds, start and end in different offsets.
                _restore("restore-1", (started + timedelta(milliseconds=250)).isoformat(),
                         (started + timedelta(minutes=25, milliseconds=600)).astimezone(timezone.utc).isoformat(),
                         CreatedBy={"RestoreTestingPlanArn": TEST_PLAN}, ValidationStatus="SUCCESSFUL")]},
            {"RestoreJobs": [_restore("restore-2", _ago(hours=1), None),
                             _restore("restore-old", _ago(days=45), _ago(days=44))]}]},
        "backup list-backup-jobs FAILED": {"pages": [
            {"BackupJobs": [_backup("job-1", "FAILED", _ago(days=1), "Insufficient privileges")]},
            {"BackupJobs": [_backup("job-2", "FAILED", _ago(days=4), "Resource does not exist")]}]},
        "backup list-backup-jobs EXPIRED": {"BackupJobs": [_backup("job-3", "EXPIRED", _ago(days=5), "Did not start in time")]},
    }


class Result:
    def __init__(self, proc, evidence, calls, status):
        self.proc, self.evidence, self.calls, self.status = proc, evidence, calls, status


def _run(tmp_path: Path, responses: dict, denied: tuple[str, ...] = (), script: Path = FETCHER,
         errors: dict | None = None, **env: str) -> Result:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True)
    exe = bin_dir / "aws"
    exe.write_text(FAKE_AWS)
    exe.chmod(0o755)
    (tmp_path / "state.json").write_text(json.dumps({"responses": responses, "denied": list(denied), "errors": errors or {}}))
    log = tmp_path / "calls.log"
    log.touch()
    status = tmp_path / "status.json"
    environ = {k: v for k, v in os.environ.items() if not k.startswith("AWS_")} | {
        "PATH": f"{bin_dir}:{os.environ['PATH']}", "FAKE_AWS_STATE": str(tmp_path / "state.json"),
        "FAKE_AWS_LOG": str(log), "EVIDENCE_DIR": str(tmp_path / "evidence"),
        "FETCHER_STATUS_FILE": str(status), "AWS_DEFAULT_REGION": REGION,
    } | env
    # cwd is tmp_path so the fetcher's `[ -f .env ]` never sources the repo's.
    proc = subprocess.run(["bash", str(script)], cwd=tmp_path, env=environ, capture_output=True, text=True)
    written = list((tmp_path / "evidence").glob("*.json"))
    return Result(proc, json.loads(written[0].read_text()) if written else None, log.read_text().splitlines(),
                  json.loads(status.read_text()) if status.exists() else None)


@pytest.fixture(scope="module")
def full(tmp_path_factory) -> Result:
    run = _run(tmp_path_factory.mktemp("full"), _full_responses())
    assert run.proc.returncode == 0, run.proc.stderr
    return run


def test_a_plan_shows_its_schedule_retention_and_what_it_covers(full):
    daily, unused = full.evidence["backup_plans"]  # the second plan is on the second page
    rule, forever = daily["Rules"]
    assert rule == {
        "RuleId": "rule-1", "RuleName": "daily", "ScheduleExpression": "cron(0 5 ? * * *)",
        "ScheduleExpressionTimezone": "Etc/UTC", "TargetBackupVaultName": "example-vault",
        "TargetLogicallyAirGappedBackupVaultArn": None, "StartWindowMinutes": 60, "CompletionWindowMinutes": 180,
        "Lifecycle": {"DeleteAfterDays": 365, "MoveToColdStorageAfterDays": 30, "DeleteAfterEvent": None},
        "EnableContinuousBackup": True,
        "CopyActions": [{"DestinationBackupVaultArn": "example-copy-vault-arn", "Lifecycle": {
            "DeleteAfterDays": 90, "MoveToColdStorageAfterDays": None, "DeleteAfterEvent": None}}],
    }
    assert forever["Lifecycle"]["DeleteAfterDays"] is None
    assert forever["EnableContinuousBackup"] is False and forever["CopyActions"] == []

    databases, tagged = daily["Selections"]  # the second selection is on the second page
    assert databases["Resources"] == [DB] and databases["NotResources"] == [DB + "-scratch"]
    assert databases["IamRoleArn"] == "example-role-arn" and databases["ListOfTags"] == []
    assert tagged["ListOfTags"][0]["ConditionValue"] == "daily"
    assert tagged["Conditions"]["StringEquals"] == [{"ConditionKey": "aws:ResourceTag/tier", "ConditionValue": "prod"}]
    assert tagged["Conditions"]["StringNotLike"] == []
    # A plan that was read and covers nothing reads [], not null.
    assert unused["Rules"] == [] and unused["Selections"] == [] and unused["LastExecutionDate"] is None
    assert "tag-not-collected" not in json.dumps(full.evidence)


def test_restore_jobs_show_that_tests_ran_and_how_long_they_took(full):
    # restore-old is 45 days back, outside the default window.
    tested, running = full.evidence["restore_jobs"]
    assert tested["DurationSeconds"] == 1500
    assert tested["Status"] == "COMPLETED" and tested["ValidationStatus"] == "SUCCESSFUL"
    assert tested["RestoreTestingPlanArn"] == TEST_PLAN == full.evidence["restore_testing_plans"][0]["RestoreTestingPlanArn"]
    assert running["Status"] == "RUNNING"
    assert running["DurationSeconds"] is None and running["RestoreTestingPlanArn"] is None


def test_epoch_times_give_the_same_duration(tmp_path):
    # cli_timestamp_format = wire prints times as numbers.
    start = NOW.timestamp() - 3600
    responses = _full_responses() | {"backup list-restore-jobs": {"RestoreJobs": [_restore("restore-1", start, start + 120.5)]}}
    run = _run(tmp_path, responses)
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.evidence["restore_jobs"][0]["DurationSeconds"] in (120, 121)


def test_restore_testing_plans_carry_their_selections(full):
    (plan,) = full.evidence["restore_testing_plans"]
    assert plan["ScheduleExpression"] == "cron(0 5 ? * SUN *)"
    assert plan["RecoveryPointSelection"] == {
        "Algorithm": "LATEST_WITHIN_WINDOW", "RecoveryPointTypes": ["SNAPSHOT"], "SelectionWindowDays": 30,
        "IncludeVaults": ["*"], "ExcludeVaults": []}
    assert plan["Selections"][0]["ProtectedResourceType"] == "RDS"
    assert plan["Selections"][0]["ValidationWindowHours"] == 4


def test_unsuccessful_backup_jobs_keep_their_message_and_plan(full):
    jobs = full.evidence["unsuccessful_backup_jobs"]
    assert [(j["BackupJobId"], j["State"], j["StatusMessage"]) for j in jobs] == [
        ("job-1", "FAILED", "Insufficient privileges"),
        ("job-2", "FAILED", "Resource does not exist"),  # on the second page
        ("job-3", "EXPIRED", "Did not start in time")]
    assert jobs[0]["BackupPlanId"] == "plan-1" and jobs[0]["BackupRuleId"] == "rule-1"


def test_summary_counts_and_window(full):
    summary, metadata = full.evidence["summary"], full.evidence["metadata"]
    assert summary["backup_plans"] == 2 and summary["restore_testing_plans"] == 1
    assert summary["restore_jobs"] == {"completed": 1, "started_by_restore_testing": 1, "total": 2}
    assert summary["unsuccessful_backup_jobs"] == 3
    assert metadata["lookback_days"] == 30 and metadata["backup_job_history_limit_days"] == 30
    assert metadata["restore_jobs_since"] == metadata["backup_jobs_since"]
    assert metadata["partial_failure"] is False and metadata["api_failures"] == []


def test_an_unconfigured_account_reads_empty_and_succeeds(tmp_path):
    run = _run(tmp_path, _empty_responses())
    assert run.proc.returncode == 0, run.proc.stderr
    for section in ("backup_plans", "restore_testing_plans", "restore_jobs", "unsuccessful_backup_jobs"):
        assert run.evidence[section] == []
    assert run.evidence["summary"]["unsuccessful_backup_jobs"] == 0


def _commercial(responses: dict) -> dict:
    return json.loads(json.dumps(responses).replace("arn:aws-us-gov:", "arn:aws:").replace(REGION, "us-east-2"))


def test_denied_calls_read_null_and_keep_the_old_evidence(tmp_path):
    # Everything 0.3.0 added is denied, in a commercial account. The evidence 0.2.0 wrote is still there.
    denied = ("backup list-backup-plans", "backup list-restore-testing-plans", "backup list-restore-jobs",
              "backup list-backup-jobs")
    run = _run(tmp_path, _commercial(_full_responses()), denied, AWS_DEFAULT_REGION="us-east-2")
    assert run.proc.returncode == 1
    assert run.status["code"] == "not_authorized"
    assert run.evidence["restore_testing_status"] == "read_failed"
    assert "AccessDeniedException" in run.evidence["restore_testing_error"]
    for section in ("backup_plans", "restore_testing_plans", "restore_jobs", "unsuccessful_backup_jobs"):
        assert run.evidence[section] is None and run.evidence["summary"][section] is None
    assert [r["Type"] for r in run.evidence["results"]] == ["RDS_Backup", "S3_Backup", "AWS_Backup_Vault"]
    assert run.evidence["summary"]["rds_backup_coverage"] == {"with_backups": 1, "total": 1}
    metadata = run.evidence["metadata"]
    assert metadata["partial_failure"] is True
    assert [f["operation"] for f in metadata["api_failures"]] == [
        "backup:ListBackupPlans", "backup:ListRestoreTestingPlans", "backup:ListRestoreJobs"] + ["backup:ListBackupJobs"] * 4
    assert {f["type"] for f in metadata["api_failures"]} == {"not_authorized"}


LIST_TESTS = "backup list-restore-testing-plans"
UNSUPPORTED = "An error occurred (UnknownOperationException) when calling the ListRestoreTestingPlans operation: Unknown"
ACCESS_DENIED = ("An error occurred (AccessDeniedException) when calling the ListRestoreTestingPlans operation: "
                 "User is not authorized to perform: backup:ListRestoreTestingPlans")


def _assert_not_available(run: Result, error: str) -> None:
    assert run.evidence["restore_testing_status"] == "not_available"
    assert run.evidence["restore_testing_error"] == error
    assert run.evidence["restore_testing_plans"] is None
    assert run.evidence["summary"]["restore_testing_plans"] is None
    assert not any("get-restore-testing-plan" in c or "list-restore-testing-selections" in c for c in run.calls)
    assert "INFO aws_backup_validation Restore testing is not available in GovCloud" in run.proc.stderr


@pytest.mark.parametrize("error", [UNSUPPORTED, ACCESS_DENIED], ids=["unsupported", "denied"])
def test_govcloud_without_restore_testing_is_not_a_failure(tmp_path, error):
    run = _run(tmp_path, _full_responses(), errors={LIST_TESTS: error})
    assert run.proc.returncode == 0, run.proc.stderr
    _assert_not_available(run, error)
    assert run.status is None
    assert run.evidence["metadata"]["partial_failure"] is False and run.evidence["metadata"]["api_failures"] == []
    # Restore jobs are a separate feature, and are still read.
    assert len(run.evidence["restore_jobs"]) == 2


@pytest.mark.parametrize("error, code", [
    ("An error occurred (ThrottlingException) when calling the ListRestoreTestingPlans operation: Rate exceeded", "rate_limited"),
    ("An error occurred (ExpiredTokenException) when calling the ListRestoreTestingPlans operation: expired", "auth_failed"),
    ('Could not connect to the endpoint URL: "https://backup.example/"', "target_unreachable"),
    # The shared classifier has no code for these CLI texts, but they are still network and credential trouble.
    ('Read timeout on endpoint URL: "https://backup.example/"', "partial_failure"),
    ('Connect timeout on endpoint URL: "https://backup.example/"', "partial_failure"),
    ("Error when retrieving credentials from custom-process: exited", "partial_failure"),
    ("An error occurred (ServiceUnavailableException) when calling the ListRestoreTestingPlans operation: Try again later", "partial_failure"),
], ids=["throttled", "expired", "unreachable", "read-timeout", "connect-timeout", "credentials", "service-unavailable"])
def test_govcloud_trouble_that_says_nothing_about_the_feature_still_fails(tmp_path, error, code):
    run = _run(tmp_path, _full_responses(), errors={LIST_TESTS: error})
    assert run.proc.returncode == 1 and run.status["code"] == code
    assert run.evidence["restore_testing_status"] == "read_failed"
    assert run.evidence["restore_testing_error"] == error
    assert run.evidence["restore_testing_plans"] is None
    assert [f["operation"] for f in run.evidence["metadata"]["api_failures"]] == ["backup:ListRestoreTestingPlans"]
    assert not any("get-restore-testing-plan" in c for c in run.calls)


def test_govcloud_reads_restore_testing_when_the_call_works(full):
    # The full run's caller is in aws-us-gov.
    assert full.evidence["restore_testing_status"] == "read" and full.evidence["restore_testing_error"] is None
    assert len(full.evidence["restore_testing_plans"]) == 1


@pytest.mark.parametrize("error", [UNSUPPORTED, ACCESS_DENIED], ids=["unsupported", "denied"])
def test_outside_govcloud_the_same_errors_fail(tmp_path, error):
    run = _run(tmp_path, _commercial(_full_responses()), errors={LIST_TESTS: error}, AWS_DEFAULT_REGION="us-east-2")
    assert run.proc.returncode == 1
    assert run.evidence["restore_testing_status"] == "read_failed" and run.evidence["restore_testing_error"] == error


def test_the_region_decides_the_partition_when_the_identity_call_failed(tmp_path):
    throttled = "An error occurred (ThrottlingException) when calling the GetCallerIdentity operation: Rate exceeded"
    run = _run(tmp_path, _full_responses(), errors={LIST_TESTS: ACCESS_DENIED, "sts get-caller-identity": throttled},
               AWS_DEFAULT_REGION="us-gov-east-1")
    _assert_not_available(run, ACCESS_DENIED)
    # The run still fails, for the identity call alone, and the denial is not named as its cause.
    assert run.proc.returncode == 1 and run.status["code"] == "rate_limited"
    assert "ListRestoreTestingPlans" not in run.status["error"]


def test_a_denied_restore_job_list_fails_in_govcloud_too(tmp_path):
    run = _run(tmp_path, _full_responses(), ("backup list-restore-jobs",))
    assert run.proc.returncode == 1 and run.status["code"] == "not_authorized"
    assert run.evidence["restore_jobs"] is None and run.evidence["restore_testing_status"] == "read"


def test_a_denied_detail_call_nulls_only_that_detail(tmp_path):
    run = _run(tmp_path, _full_responses(), (
        "backup get-backup-plan plan-1", "backup get-backup-selection plan-1 sel-1",
        "backup list-backup-selections plan-2", "backup get-restore-testing-plan",
        "backup list-restore-testing-selections"))
    assert run.proc.returncode == 1
    daily, unused = run.evidence["backup_plans"]
    assert daily["Rules"] is None and unused["Rules"] == []
    unread, read = daily["Selections"]
    assert unread["SelectionName"] == "databases" and unread["IamRoleArn"] == "example-role-arn"
    assert [unread[k] for k in ("Resources", "NotResources", "ListOfTags", "Conditions")] == [None] * 4
    assert read["Resources"] == ["*"]
    assert unused["Selections"] is None
    (plan,) = run.evidence["restore_testing_plans"]
    assert plan["RecoveryPointSelection"] is None and plan["Selections"] is None
    assert len(run.evidence["metadata"]["api_failures"]) == 5


def test_one_unread_job_state_nulls_the_whole_list(tmp_path):
    # With EXPIRED unread, a list of the other states would read as complete.
    run = _run(tmp_path, _full_responses(), ("backup list-backup-jobs EXPIRED",))
    assert run.proc.returncode == 1
    assert run.evidence["unsuccessful_backup_jobs"] is None
    assert run.evidence["restore_jobs"] is not None


def test_a_longer_window_reaches_older_restores_but_caps_backup_jobs(tmp_path):
    run = _run(tmp_path, _full_responses(), BACKUP_JOB_LOOKBACK_DAYS="90")
    assert run.proc.returncode == 0, run.proc.stderr
    assert [j["RestoreJobId"] for j in run.evidence["restore_jobs"]] == ["restore-1", "restore-2", "restore-old"]
    metadata = run.evidence["metadata"]
    end = datetime.fromisoformat(metadata["datetime"].replace("Z", "+00:00"))
    since = {k: end - datetime.fromisoformat(metadata[k].replace("Z", "+00:00"))
             for k in ("restore_jobs_since", "backup_jobs_since")}
    assert metadata["lookback_days"] == 90
    assert since == {"restore_jobs_since": timedelta(days=90), "backup_jobs_since": timedelta(days=30)}


@pytest.mark.parametrize("value", ["0", "366", "08", "30d", "-5", "99999999999999999999"])
def test_a_bad_window_fails_before_any_call(tmp_path, value):
    run = _run(tmp_path, _full_responses(), BACKUP_JOB_LOOKBACK_DAYS=value)
    assert run.proc.returncode == 1
    assert run.status["code"] == "bad_config" and "BACKUP_JOB_LOOKBACK_DAYS" in run.status["error"]
    assert run.calls == [] and run.evidence is None
