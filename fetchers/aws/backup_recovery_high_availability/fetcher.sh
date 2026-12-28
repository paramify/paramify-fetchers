#!/bin/bash
#
# AWS — Backup and Recovery High Availability
#
# Lists EBS snapshots owned by this account, DLM lifecycle policies, and AWS
# Backup plans (each with its rules and what its selections cover), vaults (with
# their lock settings) and the backup jobs AWS Backup still lists (the last 30 days).
#
# Output: $EVIDENCE_DIR/aws_backup_recovery_high_availability.json
# Optional env (else the AWS CLI ambient identity/region): AWS_PROFILE, AWS_DEFAULT_REGION
# Required tools: aws, jq

set -o pipefail

[ -f .env ] && { set -a; . .env; set +a; }

OUTPUT_DIR="${EVIDENCE_DIR:-./evidence}"
mkdir -p "$OUTPUT_DIR"

# Identity/region come from the AWS CLI credential chain. A manifest target may
# set AWS_PROFILE/AWS_DEFAULT_REGION (multi-account / multi-region fanout); when
# unset, the CLI uses the ambient identity/region. The helper sets PROFILE/REGION
# (for metadata) and provides aws_target_id (for the output filename).
source "$(dirname "$0")/../_shared/aws.sh"

# Per-target output filename (profile+region) so multi-target runs don't overwrite.
_TARGET_ID="$(aws_target_id "$REGION")"
OUTPUT_JSON="$OUTPUT_DIR/aws_backup_recovery_high_availability_${_TARGET_ID}.json"
_FETCHER_TMP_JSON="$(mktemp -t aws_backup_recovery_high_availability.XXXXXX.json)"
_FAILURE_LOG="$(mktemp -t aws_backup_recovery_high_availability_fail.XXXXXX)"
_RECORDS="$(mktemp -t aws_backup_recovery_high_availability_records.XXXXXX)"
# The items to loop over, one per line. A file, not `done < <(...)`: process
# substitution needs /dev/fd, which AWS Lambda lacks, and the loop would then
# run 0 times and exit 0 with evidence that is not complete.
_ITEMS="$(mktemp -t aws_backup_recovery_high_availability_items.XXXXXX)"
_SELECTIONS="$(mktemp -t aws_backup_recovery_high_availability_selections.XXXXXX)"
_SELECTION_RECORDS="$(mktemp -t aws_backup_recovery_high_availability_selrec.XXXXXX)"
_API_FAILURES="$(mktemp -t aws_backup_recovery_high_availability_apifail.XXXXXX)"
_ERR="$(mktemp -t aws_backup_recovery_high_availability_err.XXXXXX)"
trap 'rm -f "$_FETCHER_TMP_JSON" "$_FAILURE_LOG" "$_AWS_ERR_LOG" "$_RECORDS" "$_ITEMS" "$_SELECTIONS" "$_SELECTION_RECORDS" "$_API_FAILURES" "$_ERR"' EXIT

# error_text -- what the last call left in $_ERR, on one line.
error_text() { tr '\n\r\t' '   ' < "$_ERR" | tr -s ' ' | sed 's/^ //; s/ $//' | cut -c1-500; }

# record_failure <operation> <reason> -- one failed call: a line for the runner
# (aws_finish) and an entry for metadata.api_failures, with the error text the
# call left in $_ERR.
record_failure() {
    local msg
    echo "$2" >> "$_FAILURE_LOG"
    log_error "$2"
    msg="$(error_text)"
    jq -cn --arg op "$1" --arg type "$(aws_classify_code "$_ERR")" --arg msg "${msg:-$2}" \
        '{operation: $op, type: $type, message: $msg}' >> "$_API_FAILURES"
}

CALLER_IDENTITY=$(aws sts get-caller-identity --output json 2>"$_ERR")
if [ $? -ne 0 ]; then
    record_failure "sts:GetCallerIdentity" "aws sts get-caller-identity failed"
    CALLER_IDENTITY='{"Account":"unknown","Arn":"unknown"}'
fi
ACCOUNT_ID=$(echo "$CALLER_IDENTITY" | jq -r '.Account // "unknown"')
ARN=$(echo "$CALLER_IDENTITY" | jq -r '.Arn // "unknown"')
DATETIME=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

jq -n \
  --arg profile "$PROFILE" --arg region "$REGION" --arg datetime "$DATETIME" \
  --arg account_id "$ACCOUNT_ID" --arg arn "$ARN" \
  '{"metadata": {"profile": $profile, "region": $region, "datetime": $datetime, "account_id": $account_id, "arn": $arn,
                    "partial_failure": null, "api_failures": null}, "results": []}' \
  > "$OUTPUT_JSON"

snapshots=$(aws ec2 describe-snapshots --owner-ids self --query 'Snapshots[*]' --output json 2>"$_ERR")
snap_exit=$?
if [ $snap_exit -ne 0 ]; then
    record_failure "ec2:DescribeSnapshots" "aws ec2 describe-snapshots failed (exit=$snap_exit)"
else
    # One pass over the whole list, fed on stdin (not --argjson: a large list
    # overflows the argv limit). Appending per item rewrote the file N times.
    printf '%s' "$snapshots" | jq --slurpfile items /dev/stdin \
       '.results += [$items[0][]? | {"Type": "EBS_Snapshot", "SnapshotInfo": .}]' \
       "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON"
fi

dlm_policies=$(aws dlm get-lifecycle-policies --query 'Policies[*]' --output json 2>"$_ERR")
dlm_exit=$?
if [ $dlm_exit -ne 0 ]; then
    record_failure "dlm:GetLifecyclePolicies" "aws dlm get-lifecycle-policies failed (exit=$dlm_exit)"
else
    # One pass over the whole list, fed on stdin (not --argjson: a large list
    # overflows the argv limit). Appending per item rewrote the file N times.
    printf '%s' "$dlm_policies" | jq --slurpfile items /dev/stdin \
       '.results += [$items[0][]? | {"Type": "DLM_Policy", "PolicyInfo": .}]' \
       "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON"
fi


# append_records -- append the JSON objects in $_RECORDS (one per line) to
# .results in one pass, then empty $_RECORDS for the next section.
append_records() {
    [ -s "$_RECORDS" ] || return 0
    jq --slurpfile items "$_RECORDS" '.results += $items' \
       "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON"
    : > "$_RECORDS"
}

# AWS Backup plans. list-backup-plans gives only the name, ID and dates, so each
# plan is read with get-backup-plan for its rules (schedule, retention, target
# vault, copy actions), and each selection with get-backup-selection for what it
# covers (resources, tags, conditions). A part that could not be read is null,
# so it can't be confused with an empty one: Rules: null when get-backup-plan
# failed, Selections: null when list-backup-selections failed, and Resources,
# NotResources, ListOfTags and Conditions null on a selection whose
# get-backup-selection failed.
backup_plans=$(aws backup list-backup-plans --query 'BackupPlansList[*]' --output json 2>"$_ERR")
plans_exit=$?
if [ $plans_exit -ne 0 ]; then
    record_failure "backup:ListBackupPlans" "aws backup list-backup-plans failed (exit=$plans_exit)"
else
    printf '%s' "$backup_plans" | jq -c '.[]?' > "$_ITEMS"
    while read -r plan; do
        [ -n "$plan" ] || continue
        plan_id=$(printf '%s' "$plan" | jq -r '.BackupPlanId')

        rules=null
        plan_detail=$(aws backup get-backup-plan --backup-plan-id "$plan_id" --output json 2>"$_ERR")
        detail_exit=$?
        if [ $detail_exit -ne 0 ]; then
            record_failure "backup:GetBackupPlan" "aws backup get-backup-plan ($plan_id) failed (exit=$detail_exit)"
        elif ! rules=$(printf '%s' "$plan_detail" | jq -c '
                def lifecycle: {DeleteAfterDays, MoveToColdStorageAfterDays, DeleteAfterEvent};
                [.BackupPlan.Rules[]? | {
                    RuleId, RuleName, ScheduleExpression, ScheduleExpressionTimezone,
                    TargetBackupVaultName, TargetLogicallyAirGappedBackupVaultArn,
                    StartWindowMinutes, CompletionWindowMinutes,
                    Lifecycle: (.Lifecycle // {} | lifecycle),
                    EnableContinuousBackup: (.EnableContinuousBackup == true),
                    CopyActions: [.CopyActions[]? | {DestinationBackupVaultArn, Lifecycle: (.Lifecycle // {} | lifecycle)}]
                }]' 2>/dev/null); then
            : > "$_ERR"
            record_failure "backup:GetBackupPlan" "aws backup get-backup-plan ($plan_id) returned a response that could not be read"
            rules=null
        fi

        echo null > "$_SELECTIONS"
        selections=$(aws backup list-backup-selections --backup-plan-id "$plan_id" \
            --query 'BackupSelectionsList[*]' --output json 2>"$_ERR")
        sel_exit=$?
        if [ $sel_exit -ne 0 ]; then
            record_failure "backup:ListBackupSelections" "aws backup list-backup-selections ($plan_id) failed (exit=$sel_exit)"
        else
            : > "$_SELECTION_RECORDS"
            # Its own list file: $_ITEMS still feeds the plan loop.
            printf '%s' "$selections" | jq -c '.[]?' > "$_SELECTIONS"
            while read -r selection; do
                [ -n "$selection" ] || continue
                selection_id=$(printf '%s' "$selection" | jq -r '.SelectionId')
                detail=$(aws backup get-backup-selection --backup-plan-id "$plan_id" \
                    --selection-id "$selection_id" --output json 2>"$_ERR")
                get_exit=$?
                if [ $get_exit -ne 0 ] || ! printf '%s' "$detail" | jq -e 'type == "object"' >/dev/null 2>&1; then
                    record_failure "backup:GetBackupSelection" \
                        "aws backup get-backup-selection ($plan_id $selection_id) failed (exit=$get_exit)"
                    detail=null
                fi
                printf '%s' "$detail" | jq -c --argjson selection "$selection" '
                    .BackupSelection as $d
                    | ($selection | {SelectionId, SelectionName, IamRoleArn, CreationDate}) + (
                        if $d == null then {Resources: null, NotResources: null, ListOfTags: null, Conditions: null}
                        else {
                            Resources: ($d.Resources // []), NotResources: ($d.NotResources // []),
                            ListOfTags: ($d.ListOfTags // []),
                            Conditions: {
                                StringEquals: ($d.Conditions.StringEquals // []),
                                StringNotEquals: ($d.Conditions.StringNotEquals // []),
                                StringLike: ($d.Conditions.StringLike // []),
                                StringNotLike: ($d.Conditions.StringNotLike // [])
                            }
                        } end)' >> "$_SELECTION_RECORDS"
            done < "$_SELECTIONS"
            jq -cs . "$_SELECTION_RECORDS" > "$_SELECTIONS"
        fi

        printf '%s' "$plan" | jq -c --argjson rules "$rules" --slurpfile selections "$_SELECTIONS" \
            '{"Type": "Backup_Plan", "PlanInfo": (. + {"Rules": $rules, "Selections": $selections[0]})}' >> "$_RECORDS"
    done < "$_ITEMS"
    append_records
fi

# AWS Backup vaults. list-backup-vaults already returns the encryption key, the
# recovery point count and the lock settings (Locked, MinRetentionDays,
# MaxRetentionDays, LockDate), so no call per vault is needed.
backup_vaults=$(aws backup list-backup-vaults --query 'BackupVaultList[*]' --output json 2>"$_ERR")
vaults_exit=$?
if [ $vaults_exit -ne 0 ]; then
    record_failure "backup:ListBackupVaults" "aws backup list-backup-vaults failed (exit=$vaults_exit)"
else
    printf '%s' "$backup_vaults" | jq --slurpfile items /dev/stdin \
       '.results += [$items[0][]? | {"Type": "Backup_Vault", "VaultInfo": .}]' \
       "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON"
fi

# AWS Backup jobs, every state. With no filter AWS Backup returns the jobs of
# the last 30 days, which is all it keeps. A busy account runs thousands, so
# each keeps only what shows whether it ran, on what, and under which plan.
backup_jobs=$(aws backup list-backup-jobs --query 'BackupJobs[*]' --output json 2>"$_ERR")
jobs_exit=$?
if [ $jobs_exit -ne 0 ]; then
    record_failure "backup:ListBackupJobs" "aws backup list-backup-jobs failed (exit=$jobs_exit)"
else
    printf '%s' "$backup_jobs" | jq --slurpfile items /dev/stdin \
       '.results += [$items[0][]? | {"Type": "Backup_Job", "JobInfo": {
            BackupJobId, AccountId, State, StatusMessage, MessageCategory,
            ResourceArn, ResourceType, ResourceName, BackupVaultName, RecoveryPointArn,
            CreationDate, CompletionDate, BackupSizeInBytes, IsParent, ParentJobId,
            CreatedBy: (.CreatedBy // null | if . == null then null else {BackupPlanId, BackupRuleId} end)}}]' \
       "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON"
fi

# The failure ledger: one entry per failed call, for a validator to read.
jq --slurpfile failures "$_API_FAILURES" \
   '.metadata.partial_failure = ($failures | length > 0) | .metadata.api_failures = $failures' \
   "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON" || {
    aws_report_render_failed "could not write the failure ledger to $OUTPUT_JSON"
    exit 1
}

aws_finish
