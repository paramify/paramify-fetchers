"""aws_backup_recovery_high_availability: EBS snapshots, DLM, and AWS Backup.

The fake `aws` below answers from a response table keyed by the operation and
its ID arguments, and applies the `--query 'Name[*]'` projection the fetcher
uses, as the real CLI does.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
FETCHER = REPO_ROOT / "fetchers" / "aws" / "backup_recovery_high_availability" / "fetcher.sh"

pytestmark = [pytest.mark.shell_only, pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("jq")), reason="requires bash and jq"
)]

FAKE_AWS = r"""#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
with open(os.environ["FAKE_AWS_LOG"], "a") as f:
    f.write(" ".join(args) + "\n")
state = json.load(open(os.environ["FAKE_AWS_STATE"]))
op = " ".join(args[:2])
opt = lambda name: args[args.index(name) + 1] if name in args else None
key = " ".join([op] + [v for v in map(opt, ("--backup-plan-id", "--selection-id")) if v])
for denied in state["denied"]:
    if key == denied or op == denied:
        sys.stderr.write("An error occurred (AccessDeniedException) when calling the operation: "
                         "User is not authorized to perform: " + op + "\n")
        sys.exit(254)
if key not in state["responses"]:
    sys.stderr.write("fake aws: no response for " + key + "\n")
    sys.exit(254)
body = state["responses"][key]
query = opt("--query")
if query:
    body = body.get(query.removesuffix("[*]"), [])
print(json.dumps(body))
"""

ACCOUNT = "111111111111"
REGION = "us-east-2"
DB = f"arn:aws:rds:{REGION}:{ACCOUNT}:db:example-db"
VAULT_ARN = f"arn:aws:backup:{REGION}:{ACCOUNT}:backup-vault:example-vault"


def _empty_responses() -> dict:
    return {
        "sts get-caller-identity": {"Account": ACCOUNT, "Arn": f"arn:aws:iam::{ACCOUNT}:role/example"},
        "ec2 describe-snapshots": {"Snapshots": []},
        "dlm get-lifecycle-policies": {"Policies": []},
        "backup list-backup-plans": {"BackupPlansList": []},
        "backup list-backup-vaults": {"BackupVaultList": []},
        "backup list-backup-jobs": {"BackupJobs": []},
    }


def _full_responses() -> dict:
    return _empty_responses() | {
        "ec2 describe-snapshots": {"Snapshots": [{"SnapshotId": "snap-1", "VolumeId": "vol-1", "State": "completed"}]},
        "backup list-backup-plans": {"BackupPlansList": [
            {"BackupPlanId": "plan-1", "BackupPlanName": "daily", "VersionId": "v1", "CreationDate": "2026-01-01T00:00:00Z"},
            {"BackupPlanId": "plan-2", "BackupPlanName": "unused", "VersionId": "v1", "CreationDate": "2026-01-01T00:00:00Z"}]},
        "backup get-backup-plan plan-1": {"BackupPlanId": "plan-1", "BackupPlan": {"BackupPlanName": "daily", "Rules": [{
            "RuleName": "daily", "RuleId": "rule-1", "TargetBackupVaultName": "example-vault",
            "ScheduleExpression": "cron(0 5 ? * * *)", "ScheduleExpressionTimezone": "Etc/UTC",
            "StartWindowMinutes": 60, "CompletionWindowMinutes": 180,
            "Lifecycle": {"DeleteAfterDays": 365, "MoveToColdStorageAfterDays": 30},
            "EnableContinuousBackup": True,
            "CopyActions": [{"DestinationBackupVaultArn": "example-copy-vault-arn", "Lifecycle": {"DeleteAfterDays": 90}}],
            "RecoveryPointTags": {"tag-not-collected": "x"}}]}},
        "backup get-backup-plan plan-2": {"BackupPlanId": "plan-2", "BackupPlan": {"BackupPlanName": "unused", "Rules": []}},
        "backup list-backup-selections plan-1": {"BackupSelectionsList": [
            {"SelectionId": "sel-1", "SelectionName": "databases", "BackupPlanId": "plan-1",
             "IamRoleArn": "example-role-arn", "CreationDate": "2026-01-01T00:00:00Z"},
            {"SelectionId": "sel-2", "SelectionName": "tagged", "BackupPlanId": "plan-1",
             "IamRoleArn": "example-role-arn", "CreationDate": "2026-01-01T00:00:00Z"}]},
        "backup list-backup-selections plan-2": {"BackupSelectionsList": []},
        "backup get-backup-selection plan-1 sel-1": {"BackupPlanId": "plan-1", "SelectionId": "sel-1", "BackupSelection": {
            "SelectionName": "databases", "IamRoleArn": "example-role-arn",
            "Resources": [DB], "NotResources": [DB + "-scratch"]}},
        "backup get-backup-selection plan-1 sel-2": {"BackupPlanId": "plan-1", "SelectionId": "sel-2", "BackupSelection": {
            "SelectionName": "tagged", "IamRoleArn": "example-role-arn", "Resources": ["*"],
            "ListOfTags": [{"ConditionType": "STRINGEQUALS", "ConditionKey": "backup", "ConditionValue": "daily"}],
            "Conditions": {"StringEquals": [{"ConditionKey": "aws:ResourceTag/tier", "ConditionValue": "prod"}]}}},
        "backup list-backup-vaults": {"BackupVaultList": [
            {"BackupVaultName": "example-vault", "BackupVaultArn": VAULT_ARN, "EncryptionKeyArn": "example-key-arn",
             "NumberOfRecoveryPoints": 12, "Locked": True, "MinRetentionDays": 7, "MaxRetentionDays": 365,
             "LockDate": "2026-02-01T00:00:00Z"}]},
        "backup list-backup-jobs": {"BackupJobs": [
            {"BackupJobId": "job-1", "AccountId": ACCOUNT, "State": "COMPLETED", "ResourceArn": DB,
             "ResourceType": "RDS", "BackupVaultName": "example-vault", "BackupVaultArn": VAULT_ARN,
             "CreationDate": "2026-12-27T05:00:00Z", "CompletionDate": "2026-12-27T05:20:00Z",
             "BackupSizeInBytes": 1024, "IamRoleArn": "example-role-arn", "PercentDone": "100.0",
             "CreatedBy": {"BackupPlanId": "plan-1", "BackupPlanArn": "example-plan-arn", "BackupRuleId": "rule-1"}}]},
    }


class Result:
    def __init__(self, proc, evidence, calls, status):
        self.proc, self.evidence, self.calls, self.status = proc, evidence, calls, status

    def records(self, record_type: str) -> list[dict]:
        return [r for r in self.evidence["results"] if r["Type"] == record_type]


def _run(tmp_path: Path, responses: dict, denied: tuple[str, ...] = ()) -> Result:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True)
    exe = bin_dir / "aws"
    exe.write_text(FAKE_AWS)
    exe.chmod(0o755)
    (tmp_path / "state.json").write_text(json.dumps({"responses": responses, "denied": list(denied)}))
    log = tmp_path / "calls.log"
    log.touch()
    status = tmp_path / "status.json"
    environ = {k: v for k, v in os.environ.items() if not k.startswith("AWS_")} | {
        "PATH": f"{bin_dir}:{os.environ['PATH']}", "FAKE_AWS_STATE": str(tmp_path / "state.json"),
        "FAKE_AWS_LOG": str(log), "EVIDENCE_DIR": str(tmp_path / "evidence"),
        "FETCHER_STATUS_FILE": str(status), "AWS_DEFAULT_REGION": REGION,
    }
    # cwd is tmp_path so the fetcher's `[ -f .env ]` never sources the repo's.
    proc = subprocess.run(["bash", str(FETCHER)], cwd=tmp_path, env=environ, capture_output=True, text=True)
    written = list((tmp_path / "evidence").glob("*.json"))
    return Result(proc, json.loads(written[0].read_text()) if written else None, log.read_text().splitlines(),
                  json.loads(status.read_text()) if status.exists() else None)


@pytest.fixture(scope="module")
def full(tmp_path_factory) -> Result:
    run = _run(tmp_path_factory.mktemp("full"), _full_responses())
    assert run.proc.returncode == 0, run.proc.stderr
    return run


def test_a_plan_shows_its_rules_and_what_it_covers(full):
    daily, unused = (r["PlanInfo"] for r in full.records("Backup_Plan"))
    assert daily["BackupPlanName"] == "daily"
    assert daily["Rules"] == [{
        "RuleId": "rule-1", "RuleName": "daily", "ScheduleExpression": "cron(0 5 ? * * *)",
        "ScheduleExpressionTimezone": "Etc/UTC", "TargetBackupVaultName": "example-vault",
        "TargetLogicallyAirGappedBackupVaultArn": None, "StartWindowMinutes": 60, "CompletionWindowMinutes": 180,
        "Lifecycle": {"DeleteAfterDays": 365, "MoveToColdStorageAfterDays": 30, "DeleteAfterEvent": None},
        "EnableContinuousBackup": True,
        "CopyActions": [{"DestinationBackupVaultArn": "example-copy-vault-arn", "Lifecycle": {
            "DeleteAfterDays": 90, "MoveToColdStorageAfterDays": None, "DeleteAfterEvent": None}}],
    }]
    databases, tagged = daily["Selections"]
    assert databases["SelectionName"] == "databases" and databases["IamRoleArn"] == "example-role-arn"
    assert databases["Resources"] == [DB] and databases["NotResources"] == [DB + "-scratch"]
    assert databases["ListOfTags"] == []
    assert tagged["Resources"] == ["*"] and tagged["ListOfTags"][0]["ConditionValue"] == "daily"
    assert tagged["Conditions"]["StringEquals"] == [{"ConditionKey": "aws:ResourceTag/tier", "ConditionValue": "prod"}]
    assert tagged["Conditions"]["StringNotLike"] == []
    # A plan that was read and covers nothing reads [], not null.
    assert unused["Rules"] == [] and unused["Selections"] == []
    assert "tag-not-collected" not in json.dumps(full.evidence)


def test_vaults_come_from_the_list_with_their_lock_settings(full):
    (vault,) = full.records("Backup_Vault")
    assert vault["VaultInfo"]["Locked"] is True and vault["VaultInfo"]["MinRetentionDays"] == 7
    assert "Described" not in vault
    assert not any("describe-backup-vault" in c for c in full.calls)


def test_jobs_keep_what_shows_they_ran(full):
    (job,) = full.records("Backup_Job")
    info = job["JobInfo"]
    assert info["State"] == "COMPLETED" and info["ResourceArn"] == DB
    assert info["CreatedBy"] == {"BackupPlanId": "plan-1", "BackupRuleId": "rule-1"}
    assert "IamRoleArn" not in info and "PercentDone" not in info


def test_a_complete_run_has_an_empty_failure_ledger(full):
    assert full.evidence["metadata"]["partial_failure"] is False
    assert full.evidence["metadata"]["api_failures"] == []
    assert [r["Type"] for r in full.evidence["results"]][:1] == ["EBS_Snapshot"]


def test_an_account_without_aws_backup_reads_empty_and_succeeds(tmp_path):
    run = _run(tmp_path, _empty_responses())
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.evidence["results"] == []
    assert run.evidence["metadata"]["partial_failure"] is False
    assert run.evidence["metadata"]["api_failures"] == []


def test_a_denied_selection_list_reads_null_and_fails(tmp_path):
    run = _run(tmp_path, _full_responses(), denied=("backup list-backup-selections plan-1",))
    assert run.proc.returncode == 1
    assert run.status["code"] == "not_authorized"
    daily, unused = (r["PlanInfo"] for r in run.records("Backup_Plan"))
    assert daily["Selections"] is None and daily["Rules"] is not None
    assert unused["Selections"] == []
    # The rest of the evidence is still there.
    assert {r["Type"] for r in run.evidence["results"]} == {"EBS_Snapshot", "Backup_Plan", "Backup_Vault", "Backup_Job"}
    metadata = run.evidence["metadata"]
    assert metadata["partial_failure"] is True
    (failure,) = metadata["api_failures"]
    assert failure["operation"] == "backup:ListBackupSelections" and failure["type"] == "not_authorized"
    assert "AccessDeniedException" in failure["message"]


def test_a_denied_detail_call_nulls_only_that_detail(tmp_path):
    run = _run(tmp_path, _full_responses(),
               denied=("backup get-backup-plan plan-1", "backup get-backup-selection plan-1 sel-2"))
    assert run.proc.returncode == 1
    daily = run.records("Backup_Plan")[0]["PlanInfo"]
    assert daily["Rules"] is None
    databases, tagged = daily["Selections"]
    assert databases["Resources"] == [DB]
    assert tagged["SelectionName"] == "tagged"
    assert all(tagged[k] is None for k in ("Resources", "NotResources", "ListOfTags", "Conditions"))
    assert [f["operation"] for f in run.evidence["metadata"]["api_failures"]] == [
        "backup:GetBackupPlan", "backup:GetBackupSelection"]


def test_a_denied_list_call_is_told_apart_from_an_empty_account(tmp_path):
    run = _run(tmp_path, _empty_responses(),
               denied=("backup list-backup-plans", "backup list-backup-vaults", "backup list-backup-jobs"))
    assert run.proc.returncode == 1
    assert run.evidence["results"] == []
    metadata = run.evidence["metadata"]
    assert metadata["partial_failure"] is True
    assert [f["operation"] for f in metadata["api_failures"]] == [
        "backup:ListBackupPlans", "backup:ListBackupVaults", "backup:ListBackupJobs"]
