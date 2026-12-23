#!/bin/bash
#
# AWS — Backup and Recovery High Availability
#
# Lists EBS snapshots owned by this account, DLM lifecycle policies, and AWS
# Backup plans (with their resource selections), vaults (described one by one)
# and the backup jobs AWS Backup still lists (the last 30 days).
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
trap 'rm -f "$_FETCHER_TMP_JSON" "$_FAILURE_LOG" "$_AWS_ERR_LOG" "$_RECORDS" "$_ITEMS"' EXIT

CALLER_IDENTITY=$(aws sts get-caller-identity --output json 2>/dev/null)
if [ $? -ne 0 ]; then
    echo "aws sts get-caller-identity failed" >> "$_FAILURE_LOG"
    CALLER_IDENTITY='{"Account":"unknown","Arn":"unknown"}'
fi
ACCOUNT_ID=$(echo "$CALLER_IDENTITY" | jq -r '.Account // "unknown"')
ARN=$(echo "$CALLER_IDENTITY" | jq -r '.Arn // "unknown"')
DATETIME=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

jq -n \
  --arg profile "$PROFILE" --arg region "$REGION" --arg datetime "$DATETIME" \
  --arg account_id "$ACCOUNT_ID" --arg arn "$ARN" \
  '{"metadata": {"profile": $profile, "region": $region, "datetime": $datetime, "account_id": $account_id, "arn": $arn}, "results": []}' \
  > "$OUTPUT_JSON"

snapshots=$(aws ec2 describe-snapshots --owner-ids self --query 'Snapshots[*]' --output json 2>/dev/null)
snap_exit=$?
if [ $snap_exit -ne 0 ]; then
    echo "aws ec2 describe-snapshots failed (exit=$snap_exit)" >> "$_FAILURE_LOG"
    log_error "Failed to describe EBS snapshots"
else
    # One pass over the whole list, fed on stdin (not --argjson: a large list
    # overflows the argv limit). Appending per item rewrote the file N times.
    printf '%s' "$snapshots" | jq --slurpfile items /dev/stdin \
       '.results += [$items[0][]? | {"Type": "EBS_Snapshot", "SnapshotInfo": .}]' \
       "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON"
fi

dlm_policies=$(aws dlm get-lifecycle-policies --query 'Policies[*]' --output json 2>/dev/null)
dlm_exit=$?
if [ $dlm_exit -ne 0 ]; then
    echo "aws dlm get-lifecycle-policies failed (exit=$dlm_exit)" >> "$_FAILURE_LOG"
    log_error "Failed to list DLM policies"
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

# AWS Backup plans, each with the resource selections that say what it covers.
# A plan whose selections could not be listed keeps Selections: null (an empty
# list means the plan selects nothing).
backup_plans=$(aws backup list-backup-plans --query 'BackupPlansList[*]' --output json 2>/dev/null)
plans_exit=$?
if [ $plans_exit -ne 0 ]; then
    echo "aws backup list-backup-plans failed (exit=$plans_exit)" >> "$_FAILURE_LOG"
    log_error "Failed to list AWS Backup plans"
else
    printf '%s' "$backup_plans" | jq -c '.[]?' > "$_ITEMS"
    while read -r plan; do
        [ -n "$plan" ] || continue
        plan_id=$(printf '%s' "$plan" | jq -r '.BackupPlanId')
        selections=$(aws backup list-backup-selections --backup-plan-id "$plan_id" \
            --query 'BackupSelectionsList[*]' --output json 2>/dev/null)
        sel_exit=$?
        if [ $sel_exit -ne 0 ]; then
            echo "aws backup list-backup-selections ($plan_id) failed (exit=$sel_exit)" >> "$_FAILURE_LOG"
            log_error "Failed to list selections of backup plan $plan_id"
            selections=null
        fi
        printf '%s' "$selections" | jq -c --argjson plan "$plan" \
            '{"Type": "Backup_Plan", "PlanInfo": ($plan + {"Selections": .})}' >> "$_RECORDS"
    done < "$_ITEMS"
    append_records
fi

# AWS Backup vaults. describe-backup-vault adds the lock settings (Locked,
# MinRetentionDays, MaxRetentionDays, LockDate) to what the list returns; a
# vault that could not be described keeps its list entry and Described: false.
backup_vaults=$(aws backup list-backup-vaults --query 'BackupVaultList[*]' --output json 2>/dev/null)
vaults_exit=$?
if [ $vaults_exit -ne 0 ]; then
    echo "aws backup list-backup-vaults failed (exit=$vaults_exit)" >> "$_FAILURE_LOG"
    log_error "Failed to list AWS Backup vaults"
else
    printf '%s' "$backup_vaults" | jq -c '.[]?' > "$_ITEMS"
    while read -r vault; do
        [ -n "$vault" ] || continue
        vault_name=$(printf '%s' "$vault" | jq -r '.BackupVaultName')
        described=$(aws backup describe-backup-vault --backup-vault-name "$vault_name" --output json 2>/dev/null)
        desc_exit=$?
        if [ $desc_exit -ne 0 ] || ! printf '%s' "$described" | jq -e 'type == "object"' >/dev/null 2>&1; then
            echo "aws backup describe-backup-vault ($vault_name) failed (exit=$desc_exit)" >> "$_FAILURE_LOG"
            log_error "Failed to describe backup vault $vault_name"
            printf '%s' "$vault" | jq -c '{"Type": "Backup_Vault", "Described": false, "VaultInfo": .}' >> "$_RECORDS"
        else
            printf '%s' "$described" | jq -c --argjson vault "$vault" \
                '{"Type": "Backup_Vault", "Described": true, "VaultInfo": ($vault + .)}' >> "$_RECORDS"
        fi
    done < "$_ITEMS"
    append_records
fi

# AWS Backup jobs, every state. With no filter AWS Backup returns the jobs of
# the last 30 days, which is all it keeps.
backup_jobs=$(aws backup list-backup-jobs --query 'BackupJobs[*]' --output json 2>/dev/null)
jobs_exit=$?
if [ $jobs_exit -ne 0 ]; then
    echo "aws backup list-backup-jobs failed (exit=$jobs_exit)" >> "$_FAILURE_LOG"
    log_error "Failed to list AWS Backup jobs"
else
    printf '%s' "$backup_jobs" | jq --slurpfile items /dev/stdin \
       '.results += [$items[0][]? | {"Type": "Backup_Job", "JobInfo": .}]' \
       "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON"
fi

aws_finish
