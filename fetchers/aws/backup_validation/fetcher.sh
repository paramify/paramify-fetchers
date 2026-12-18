#!/bin/bash
# Validates backup posture across RDS (retention, window, cross-region replication,
# encryption, deletion protection), S3 (versioning, replication, encryption), and
# AWS Backup (vaults, recovery points, backup plans, restore testing plans, restore
# jobs and unsuccessful backup jobs), with coverage summaries.
# Honors BUCKETS_TO_INCLUDE (space-separated) to limit which S3 buckets are processed.
# Output: $EVIDENCE_DIR/aws_backup_validation.json
# Optional env (else the AWS CLI ambient identity/region): AWS_PROFILE, AWS_DEFAULT_REGION
# Optional env: BUCKETS_TO_INCLUDE, BACKUP_JOB_LOOKBACK_DAYS (default 30)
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

LOOKBACK_DAYS="${BACKUP_JOB_LOOKBACK_DAYS:-30}"
case "$LOOKBACK_DAYS" in
    *[!0-9]*|0*|????*) LOOKBACK_VALID=false ;;
    *) LOOKBACK_VALID=true; [ "$LOOKBACK_DAYS" -le 365 ] || LOOKBACK_VALID=false ;;
esac
if [ "$LOOKBACK_VALID" = false ]; then
    aws_report_target_misconfigured "BACKUP_JOB_LOOKBACK_DAYS must be a whole number from 1 to 365, got '$LOOKBACK_DAYS'"
    rm -f "$_AWS_ERR_LOG"
    exit 1
fi

OUTPUT_JSON="$OUTPUT_DIR/aws_backup_validation_${_TARGET_ID}.json"
_FETCHER_TMP_JSON="$(mktemp -t aws_backup_validation.XXXXXX.json)"
_FAILURE_LOG="$(mktemp -t aws_backup_validation_fail.XXXXXX)"
_S3_NAMES="$(mktemp -t aws_backup_validation_s3_names.XXXXXX)"
_S3_RESPONSES="$(mktemp -t aws_backup_validation_s3.XXXXXX.json)"
_VAULT_RESPONSES="$(mktemp -t aws_backup_validation_vaults.XXXXXX.json)"
_API_FAILURES="$(mktemp -t aws_backup_validation_apifail.XXXXXX)"
_ERR="$(mktemp -t aws_backup_validation_err.XXXXXX)"
_WORK="$(mktemp -d -t aws_backup_validation_work.XXXXXX)"
trap 'rm -f "$_FETCHER_TMP_JSON" "$_FAILURE_LOG" "$_AWS_ERR_LOG" "$_S3_NAMES" "$_S3_RESPONSES" "$_VAULT_RESPONSES" "$_API_FAILURES" "$_ERR"; rm -rf "$_WORK"' EXIT

log_info() { printf '%s INFO aws_backup_validation %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }
log_error() { printf '%s ERROR aws_backup_validation %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }

# error_text -- what the last call left in $_ERR, on one line.
error_text() { tr '\n\r\t' '   ' < "$_ERR" | tr -s ' ' | sed 's/^ //; s/ $//' | cut -c1-500; }

# record_failure <operation> <reason> -- one failed call, for the runner and for
# metadata.api_failures. The error text is what the call left in $_ERR.
record_failure() {
    local msg
    echo "$2" >> "$_FAILURE_LOG"
    msg="$(error_text)"
    jq -cn --arg op "$1" --arg type "$(aws_classify_code "$_ERR")" --arg msg "${msg:-$2}" \
        '{operation: $op, type: $type, message: $msg}' >> "$_API_FAILURES"
}

# backup_call <label> <aws backup arguments...> -- the response goes to
# $_WORK/resp. Returns 1, with the reason in $CALL_FAILURE, when it could not be read.
backup_call() {
    local label="$1" ec
    shift
    aws backup "$@" "${AWS_ARGS[@]}" --output json > "$_WORK/resp" 2>"$_ERR"
    ec=$?
    if [ $ec -ne 0 ]; then
        CALL_FAILURE="aws backup $label failed (exit=$ec)"
        return 1
    fi
    if ! jq -e 'type == "object"' "$_WORK/resp" >/dev/null 2>&1; then
        CALL_FAILURE="aws backup $label returned no JSON object"
        return 1
    fi
}

# backup_read <operation> <label> <aws backup arguments...> -- backup_call for a
# required read: a failure is recorded.
backup_read() {
    local op="$1"
    shift
    backup_call "$@" && return 0
    record_failure "backup:$op" "$CALL_FAILURE"
    return 1
}

# in_govcloud -- the partition of the caller, or of the region when the identity
# call failed.
in_govcloud() {
    case "$ARN" in
        arn:aws-us-gov:*) return 0 ;;
        arn:*) return 1 ;;
    esac
    case "${REGION:-${AWS_REGION:-}}" in us-gov-*) return 0 ;; esac
    return 1
}

# feature_not_offered -- true when the error in $_ERR can mean that this partition
# does not offer the feature: any API error except throttling, bad credentials,
# network trouble and a temporary AWS fault (a 5xx). aws_classify_code does not know the CLI's own timeout, TLS,
# proxy and credential texts, so they are matched here.
feature_not_offered() {
    [ -s "$_ERR" ] || return 1
    case "$(aws_classify_code "$_ERR")" in auth_failed|rate_limited|target_unreachable) return 1 ;; esac
    ! grep -qiE 'ServiceUnavailable|InternalFailure|InternalServer|InternalError|timeout on endpoint|timed out|failed to establish a connection|SSL validation failed|connect to proxy|credentials|SSO token|login session token|config profile' "$_ERR"
}

# shape_failed <operation> <file> -- the call worked but jq could not shape its
# response: record it, and leave null in <file> rather than an empty section.
shape_failed() {
    : > "$_ERR"
    record_failure "backup:$1" "could not shape the backup:$1 response"
    echo null > "$2"
}

# No explicit --profile/--region: the CLI reads AWS_PROFILE/AWS_DEFAULT_REGION
# from the env (set by the runner from a target, or ambient). Kept as an (empty)
# array so the existing "${AWS_ARGS[@]}" call sites are unchanged.
AWS_ARGS=()
COMPONENT="aws_backup_validation"

CALLER_IDENTITY=$(aws sts get-caller-identity "${AWS_ARGS[@]}" --output json 2>"$_ERR")
if [ $? -ne 0 ]; then
    record_failure "sts:GetCallerIdentity" "aws sts get-caller-identity failed"
    CALLER_IDENTITY='{"Account":"unknown","Arn":"unknown"}'
fi
ACCOUNT_ID=$(echo "$CALLER_IDENTITY" | jq -r '.Account // "unknown"')
ARN=$(echo "$CALLER_IDENTITY" | jq -r '.Arn // "unknown"')
DATETIME=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

# ListBackupJobs returns the last 30 days only, so the backup job window never
# claims more than that. AWS documents no limit for ListRestoreJobs.
BACKUP_JOB_HISTORY_DAYS=30
BACKUP_JOB_DAYS=$LOOKBACK_DAYS
[ "$BACKUP_JOB_DAYS" -gt "$BACKUP_JOB_HISTORY_DAYS" ] && BACKUP_JOB_DAYS=$BACKUP_JOB_HISTORY_DAYS
RESTORE_JOBS_SINCE=$(jq -nr --arg now "$DATETIME" --arg days "$LOOKBACK_DAYS" '($now | fromdateiso8601) - ($days | tonumber) * 86400 | todate')
BACKUP_JOBS_SINCE=$(jq -nr --arg now "$DATETIME" --arg days "$BACKUP_JOB_DAYS" '($now | fromdateiso8601) - ($days | tonumber) * 86400 | todate')

# Set BUCKETS_TO_INCLUDE for specific s3 buckets to include (space-separated string).
if [ -n "${BUCKETS_TO_INCLUDE:-}" ]; then
    buckets_to_include=($BUCKETS_TO_INCLUDE)
else
    buckets_to_include=() # If empty, all available buckets will be included in the output
fi

jq -n \
  --arg profile "$PROFILE" --arg region "$REGION" --arg datetime "$DATETIME" \
  --arg account_id "$ACCOUNT_ID" --arg arn "$ARN" \
  --arg lookback_days "$LOOKBACK_DAYS" --arg history_days "$BACKUP_JOB_HISTORY_DAYS" \
  --arg restore_since "$RESTORE_JOBS_SINCE" --arg backup_since "$BACKUP_JOBS_SINCE" \
  '{"metadata": {"profile": $profile, "region": $region, "datetime": $datetime, "account_id": $account_id, "arn": $arn,
                 "lookback_days": ($lookback_days | tonumber), "restore_jobs_since": $restore_since,
                 "backup_jobs_since": $backup_since, "backup_job_history_limit_days": ($history_days | tonumber),
                 "partial_failure": null, "api_failures": null},
    "results": [], "summary": {},
    "backup_plans": null, "restore_testing_status": null, "restore_testing_error": null, "restore_testing_plans": null, "restore_jobs": null, "unsuccessful_backup_jobs": null}' \
  > "$OUTPUT_JSON"

# --- per-script data collection (ported from upstream) ---

# 1. RDS Backup Validation
rds_instances=$(aws rds describe-db-instances "${AWS_ARGS[@]}" --query 'DBInstances[*]' --output json 2>"$_ERR")
ec=$?
if [ $ec -ne 0 ]; then
    record_failure "rds:DescribeDBInstances" "aws rds describe-db-instances failed (exit=$ec)"
    rds_instances='[]'
fi
if [ -z "$rds_instances" ] || ! echo "$rds_instances" | jq . >/dev/null 2>&1; then
    rds_instances='[]'
fi

if [ "$(echo "$rds_instances" | jq -r 'length')" -gt 0 ]; then
    log_info "Found $(echo "$rds_instances" | jq -r 'length') RDS instances"
    # Build all RDS_Backup results in one jq pass (transform JSON, merge once)
    rds_results_json="$(echo "$rds_instances" | jq -c '
      map(
        . as $inst
        | {
            Type: "RDS_Backup",
            InstanceId: $inst.DBInstanceIdentifier,
            BackupEnabled: (($inst.BackupRetentionPeriod // 0) > 0),
            BackupRetentionPeriod: ($inst.BackupRetentionPeriod // 0),
            BackupWindow: ($inst.PreferredBackupWindow // ""),
            BackupTarget: ($inst.BackupTarget // "region"),
            LatestRestorableTime: ($inst.LatestRestorableTime // "N/A"),
            CrossRegionReplication: (($inst.DBInstanceAutomatedBackupsReplications // []) | length > 0),
            ReplicationDestination: (
              ($inst.DBInstanceAutomatedBackupsReplications // [])[0].DBInstanceAutomatedBackupsArn?
              | if . then (split(":")[3] // "") else "" end
            ),
            StorageEncrypted: ($inst.StorageEncrypted == true),
            DeletionProtection: ($inst.DeletionProtection == true),
            KmsKeyId: ($inst.KmsKeyId // "N/A"),
            InstanceInfo: $inst
          }
      )
    ')"

    # On stdin, not --argjson: InstanceInfo carries each instance whole, and a
    # few dozen instances overflow Linux's 128 KiB argv limit.
    tmp_out="$(mktemp "${OUTPUT_DIR%/}/.${COMPONENT}.rds_merge.XXXXXX")"
    printf '%s' "$rds_results_json" | jq --slurpfile rds /dev/stdin '.results += $rds[0]' "$OUTPUT_JSON" > "$tmp_out" \
      && mv "$tmp_out" "$OUTPUT_JSON" \
      || {
        rm -f "$tmp_out" 2>/dev/null || true
        echo "failed to merge RDS results into $OUTPUT_JSON" >> "$_FAILURE_LOG"
        log_error "Failed to merge RDS results into $OUTPUT_JSON"
      }
else
    log_info "No RDS instances found"
fi

# 2. S3 Backup Validation
s3_buckets=$(aws s3api list-buckets "${AWS_ARGS[@]}" --query 'Buckets[*].Name' --output json 2>"$_ERR")
ec=$?
if [ $ec -ne 0 ]; then
    record_failure "s3:ListAllMyBuckets" "aws s3api list-buckets failed (exit=$ec)"
    s3_buckets='[]'
fi
if [ -z "$s3_buckets" ] || ! echo "$s3_buckets" | jq . >/dev/null 2>&1; then
    s3_buckets='[]'
fi

if [ "$(echo "$s3_buckets" | jq -r 'length')" -gt 0 ]; then
    log_info "Found $(echo "$s3_buckets" | jq -r 'length') S3 buckets"
    while read -r bucket_name; do
        [ -z "$bucket_name" ] && continue

        if [ ${#buckets_to_include[@]} -eq 0 ] || [[ " ${buckets_to_include[@]} " =~ " ${bucket_name} " ]]; then
            # Get bucket versioning status (empty / not configured is valid evidence)
            versioning_status=$(aws s3api get-bucket-versioning "${AWS_ARGS[@]}" --bucket "$bucket_name" --output json 2>/dev/null)
            # Get cross-region replication status (NoSuchReplicationConfiguration is valid -> no replication)
            replication_status=$(aws s3api get-bucket-replication "${AWS_ARGS[@]}" --bucket "$bucket_name" --output json 2>/dev/null)
            # Get bucket encryption (no encryption config is valid evidence)
            encryption_status=$(aws s3api get-bucket-encryption "${AWS_ARGS[@]}" --bucket "$bucket_name" --output json 2>/dev/null)

            # Ensure valid JSON
            versioning_status=${versioning_status:-'{}'}
            replication_status=${replication_status:-'{}'}
            encryption_status=${encryption_status:-'{}'}

            # Appended in order; the records are built in one jq pass after the
            # loop -- no jq process or output rewrite per bucket.
            printf '%s\n' "$bucket_name" >> "$_S3_NAMES"
            printf '%s\n%s\n%s\n' "$versioning_status" "$replication_status" "$encryption_status" >> "$_S3_RESPONSES"
        else
            log_info "Skipping bucket: $bucket_name"
        fi
    done < <(echo "$s3_buckets" | jq -r '.[]')

    # VersioningEnabled / ReplicationEnabled / EncryptionEnabled are the
    # truthiness tests the per-bucket `jq -e` checks made.
    jq --rawfile names "$_S3_NAMES" --slurpfile responses "$_S3_RESPONSES" '
        ($names | split("\n")) as $names
        | .results += [range(0; ($responses | length) / 3) as $i
            | $responses[3 * $i] as $versioning
            | $responses[3 * $i + 1] as $replication
            | $responses[3 * $i + 2] as $encryption
            | {"Type": "S3_Backup", "BucketName": $names[$i],
               "VersioningEnabled": ($versioning.Status == "Enabled"),
               "ReplicationEnabled": (if $replication.ReplicationConfiguration then true else false end),
               "ReplicationDestination": (if $replication.ReplicationConfiguration
                    then ($replication.ReplicationConfiguration.Rules[0].Destination.Bucket // "N/A" | tostring) else "" end),
               "EncryptionEnabled": (if $encryption.ServerSideEncryptionConfiguration then true else false end),
               "VersioningInfo": $versioning, "ReplicationInfo": $replication, "EncryptionInfo": $encryption}]
    ' "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON"
else
    log_info "No S3 buckets found"
fi

# 3. AWS Backup Validation
backup_vaults=$(aws backup list-backup-vaults "${AWS_ARGS[@]}" --output json 2>"$_ERR")
ec=$?
if [ $ec -ne 0 ]; then
    record_failure "backup:ListBackupVaults" "aws backup list-backup-vaults failed (exit=$ec)"
    backup_vaults='{"BackupVaultList": []}'
fi
if [ -z "$backup_vaults" ] || ! echo "$backup_vaults" | jq . >/dev/null 2>&1; then
    backup_vaults='{"BackupVaultList": []}'
fi

if [ "$(echo "$backup_vaults" | jq -r '.BackupVaultList | length')" -gt 0 ]; then
    log_info "Found $(echo "$backup_vaults" | jq -r '.BackupVaultList | length') backup vaults"
    while read -r vault; do
        vault_name=$(echo "$vault" | jq -r '.BackupVaultName')

        # Get recovery points for this vault (empty list is valid evidence)
        recovery_points=$(aws backup list-recovery-points-by-backup-vault "${AWS_ARGS[@]}" --backup-vault-name "$vault_name" --output json 2>"$_ERR")
        ec=$?
        if [ $ec -ne 0 ]; then
            record_failure "backup:ListRecoveryPointsByBackupVault" "aws backup list-recovery-points-by-backup-vault ($vault_name) failed (exit=$ec)"
            recovery_points='{"RecoveryPoints": []}'
        fi
        if [ -z "$recovery_points" ] || ! echo "$recovery_points" | jq . >/dev/null 2>&1; then
            recovery_points='{"RecoveryPoints": []}'
        fi

        # Appended and merged once after the loop. A vault under an AWS Backup
        # plan holds thousands of recovery points: as --argjson that overflowed
        # Linux's 128 KiB argv limit and the vault silently fell out.
        printf '%s\n%s\n' "$vault" "$recovery_points" >> "$_VAULT_RESPONSES"
    done < <(echo "$backup_vaults" | jq -c '.BackupVaultList[]')

    jq --slurpfile responses "$_VAULT_RESPONSES" '
        .results += [range(0; ($responses | length) / 2) as $i
            | $responses[2 * $i] as $vault
            | {"Type": "AWS_Backup_Vault", "VaultName": $vault.BackupVaultName, "VaultArn": $vault.BackupVaultArn,
               "CreationDate": $vault.CreationDate, "RecoveryPoints": $responses[2 * $i + 1]}]
    ' "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON"
else
    log_info "No AWS Backup vaults found"
fi

# 4. AWS Backup plans, restore tests and job history
# Each section's file holds null until every call behind it has worked, so a
# section that could not be read stays null and an empty one reads [].
for section in backup_plans restore_testing_plans restore_jobs unsuccessful_backup_jobs; do
    echo null > "$_WORK/$section"
done

# Backup plans: what runs when, how long it is kept, and what it covers.
if backup_read ListBackupPlans "list-backup-plans" list-backup-plans; then
    jq -c '.BackupPlansList[]?' "$_WORK/resp" > "$_WORK/plan_list"
    : > "$_WORK/plans"
    while read -r plan; do
        plan_id=$(printf '%s' "$plan" | jq -r '.BackupPlanId')

        echo null > "$_WORK/rules"
        if backup_read GetBackupPlan "get-backup-plan ($plan_id)" get-backup-plan --backup-plan-id "$plan_id"; then
            jq -c '
                def lifecycle: {DeleteAfterDays, MoveToColdStorageAfterDays, DeleteAfterEvent};
                [.BackupPlan.Rules[]? | {
                    RuleId, RuleName, ScheduleExpression, ScheduleExpressionTimezone,
                    TargetBackupVaultName, TargetLogicallyAirGappedBackupVaultArn,
                    StartWindowMinutes, CompletionWindowMinutes,
                    Lifecycle: (.Lifecycle // {} | lifecycle),
                    EnableContinuousBackup: (.EnableContinuousBackup == true),
                    CopyActions: [.CopyActions[]? | {DestinationBackupVaultArn, Lifecycle: (.Lifecycle // {} | lifecycle)}]
                }]' "$_WORK/resp" > "$_WORK/rules" || shape_failed GetBackupPlan "$_WORK/rules"
        fi

        echo null > "$_WORK/selections"
        if backup_read ListBackupSelections "list-backup-selections ($plan_id)" list-backup-selections --backup-plan-id "$plan_id"; then
            jq -c '.BackupSelectionsList[]?' "$_WORK/resp" > "$_WORK/selection_list"
            : > "$_WORK/selection_records"
            while read -r selection; do
                selection_id=$(printf '%s' "$selection" | jq -r '.SelectionId')
                if ! backup_read GetBackupSelection "get-backup-selection ($plan_id $selection_id)" \
                    get-backup-selection --backup-plan-id "$plan_id" --selection-id "$selection_id"; then
                    echo null > "$_WORK/resp"
                fi
                printf '%s' "$selection" | jq -c --slurpfile detail "$_WORK/resp" '
                    $detail[0].BackupSelection as $d
                    | {SelectionId, SelectionName, IamRoleArn} + (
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
                        } end)' >> "$_WORK/selection_records"
            done < "$_WORK/selection_list"
            jq -cs . "$_WORK/selection_records" > "$_WORK/selections"
        fi

        printf '%s' "$plan" | jq -c --slurpfile rules "$_WORK/rules" --slurpfile selections "$_WORK/selections" '
            {BackupPlanId, BackupPlanArn, BackupPlanName, CreationDate, LastExecutionDate,
             Rules: $rules[0], Selections: $selections[0]}' >> "$_WORK/plans"
    done < "$_WORK/plan_list"
    jq -cs . "$_WORK/plans" > "$_WORK/backup_plans"
fi

# Restore testing plans. list-restore-testing-selections already returns the
# resource type and the validation window, so no call per selection is needed.
# AWS does not offer restore testing in GovCloud and does not document what the
# API answers there, so an error there can be "not available" and not a failure.
RESTORE_TESTING_STATUS=read
: > "$_WORK/restore_testing_error"
cp "$_AWS_ERR_LOG" "$_WORK/err_log"
if ! backup_call "list-restore-testing-plans" list-restore-testing-plans; then
    error_text > "$_WORK/restore_testing_error"
    [ -s "$_WORK/restore_testing_error" ] || echo "$CALL_FAILURE" > "$_WORK/restore_testing_error"
    if in_govcloud && feature_not_offered; then
        RESTORE_TESTING_STATUS=not_available
        # Out of the shared error log too, or it would name the cause of another call's failure.
        cp "$_WORK/err_log" "$_AWS_ERR_LOG"
        log_info "Restore testing is not available in GovCloud; AWS answered: $(cat "$_WORK/restore_testing_error")"
    else
        RESTORE_TESTING_STATUS=read_failed
        record_failure "backup:ListRestoreTestingPlans" "$CALL_FAILURE"
    fi
fi
if [ "$RESTORE_TESTING_STATUS" = read ]; then
    jq -c '.RestoreTestingPlans[]?' "$_WORK/resp" > "$_WORK/plan_list"
    : > "$_WORK/plans"
    while read -r plan; do
        plan_name=$(printf '%s' "$plan" | jq -r '.RestoreTestingPlanName')

        echo null > "$_WORK/recovery_points"
        if backup_read GetRestoreTestingPlan "get-restore-testing-plan ($plan_name)" \
            get-restore-testing-plan --restore-testing-plan-name "$plan_name"; then
            jq -c '.RestoreTestingPlan.RecoveryPointSelection // {}
                | {Algorithm, RecoveryPointTypes: (.RecoveryPointTypes // []), SelectionWindowDays,
                   IncludeVaults: (.IncludeVaults // []), ExcludeVaults: (.ExcludeVaults // [])}' \
                "$_WORK/resp" > "$_WORK/recovery_points" || shape_failed GetRestoreTestingPlan "$_WORK/recovery_points"
        fi

        echo null > "$_WORK/selections"
        if backup_read ListRestoreTestingSelections "list-restore-testing-selections ($plan_name)" \
            list-restore-testing-selections --restore-testing-plan-name "$plan_name"; then
            jq -c '[.RestoreTestingSelections[]?
                | {RestoreTestingSelectionName, ProtectedResourceType, ValidationWindowHours, IamRoleArn, CreationTime}]' \
                "$_WORK/resp" > "$_WORK/selections" || shape_failed ListRestoreTestingSelections "$_WORK/selections"
        fi

        printf '%s' "$plan" | jq -c --slurpfile points "$_WORK/recovery_points" --slurpfile selections "$_WORK/selections" '
            {RestoreTestingPlanArn, RestoreTestingPlanName, ScheduleExpression, ScheduleExpressionTimezone,
             StartWindowHours, CreationTime, LastExecutionTime, LastUpdateTime,
             RecoveryPointSelection: $points[0], Selections: $selections[0]}' >> "$_WORK/plans"
    done < "$_WORK/plan_list"
    jq -cs . "$_WORK/plans" > "$_WORK/restore_testing_plans"
fi

# Restore jobs. The CLI prints times as ISO 8601 with a local offset, or as epoch
# seconds when cli_timestamp_format is wire.
if backup_read ListRestoreJobs "list-restore-jobs" list-restore-jobs --by-created-after "$RESTORE_JOBS_SINCE"; then
    jq -c '
        def epoch:
            if type == "number" then .
            elif type == "string" then
                (capture("^(?<t>[0-9T:-]{19})(?<f>[.][0-9]+)?(?<z>Z|[+-][0-9]{2}:?[0-9]{2})?$") // null) as $m
                | if $m == null then null
                  else (($m.t + "Z") | fromdateiso8601)
                       + (if ($m.f // "") == "" then 0 else ("0" + $m.f | tonumber) end)
                       - (if ($m.z // "Z") | IN("Z", "") then 0
                          else (if $m.z[0:1] == "-" then -1 else 1 end)
                               * (($m.z[1:3] | tonumber) * 3600 + ($m.z[-2:] | tonumber) * 60) end)
                  end
            else null end;
        [.RestoreJobs[]? | (.CreationDate | epoch) as $start | (.CompletionDate | epoch) as $end | {
            RestoreJobId, Status, StatusMessage, ResourceType, SourceResourceArn,
            RecoveryPointArn, RecoveryPointCreationDate, CreationDate, CompletionDate,
            DurationSeconds: (if $start == null or $end == null then null else ($end - $start | round) end),
            ValidationStatus, RestoreTestingPlanArn: .CreatedBy.RestoreTestingPlanArn,
            IsParent, ParentJobId
        }]' "$_WORK/resp" > "$_WORK/restore_jobs" || shape_failed ListRestoreJobs "$_WORK/restore_jobs"
fi

# Backup jobs that did not succeed, one state per call: an account can hold many
# thousands of completed jobs, and the API filters on a single state.
jobs_read=true
: > "$_WORK/job_records"
for state in FAILED ABORTED EXPIRED PARTIAL; do
    if backup_read ListBackupJobs "list-backup-jobs ($state)" list-backup-jobs --by-state "$state" --by-created-after "$BACKUP_JOBS_SINCE"; then
        jq -c '.BackupJobs[]? | {
            BackupJobId, State, StatusMessage, MessageCategory, ResourceArn, ResourceType, BackupVaultName,
            CreationDate, CompletionDate,
            BackupPlanId: .CreatedBy.BackupPlanId, BackupRuleId: .CreatedBy.BackupRuleId,
            IsParent, ParentJobId}' "$_WORK/resp" >> "$_WORK/job_records"
    else
        jobs_read=false
    fi
done
[ "$jobs_read" = true ] && jq -cs . "$_WORK/job_records" > "$_WORK/unsuccessful_backup_jobs"

# Generate summary (one pass over the results)
tmp_summary="$(mktemp "${OUTPUT_DIR%/}/.${COMPONENT}.summary.XXXXXX")"
jq --slurpfile backup_plans "$_WORK/backup_plans" --slurpfile restore_testing_plans "$_WORK/restore_testing_plans" \
   --slurpfile restore_jobs "$_WORK/restore_jobs" --slurpfile backup_jobs "$_WORK/unsuccessful_backup_jobs" \
   --slurpfile failures "$_API_FAILURES" --arg testing_status "$RESTORE_TESTING_STATUS" \
   --rawfile testing_error "$_WORK/restore_testing_error" \
   'def count(f): [.results[] | select(f)] | length;
    def size: if . == null then null else length end;
    count(.Type == "RDS_Backup") as $total_rds
    | count(.Type == "S3_Backup") as $total_s3
    | .summary = {
       "rds_backup_coverage": {"with_backups": count(.Type == "RDS_Backup" and .BackupEnabled == true), "total": $total_rds},
       "rds_replication_coverage": {"with_replication": count(.Type == "RDS_Backup" and .CrossRegionReplication == true), "total": $total_rds},
       "rds_encryption_coverage": {"with_encryption": count(.Type == "RDS_Backup" and .StorageEncrypted == true), "total": $total_rds},
       "rds_deletion_protection": {"with_protection": count(.Type == "RDS_Backup" and .DeletionProtection == true), "total": $total_rds},
       "s3_versioning_coverage": {"with_versioning": count(.Type == "S3_Backup" and .VersioningEnabled == true), "total": $total_s3},
       "s3_replication_coverage": {"with_replication": count(.Type == "S3_Backup" and .ReplicationEnabled == true), "total": $total_s3},
       "s3_encryption_coverage": {"with_encryption": count(.Type == "S3_Backup" and .EncryptionEnabled == true), "total": $total_s3},
       "backup_vaults": count(.Type == "AWS_Backup_Vault"),
       "backup_plans": ($backup_plans[0] | size),
       "restore_testing_plans": ($restore_testing_plans[0] | size),
       "restore_jobs": ($restore_jobs[0] | if . == null then null else {
           "completed": (map(select(.Status == "COMPLETED")) | length),
           "started_by_restore_testing": (map(select(.RestoreTestingPlanArn != null)) | length),
           "total": length} end),
       "unsuccessful_backup_jobs": ($backup_jobs[0] | size)
   }
    | .backup_plans = $backup_plans[0]
    | .restore_testing_status = $testing_status
    | .restore_testing_error = ($testing_error | rtrimstr("\n") | if . == "" then null else . end)
    | .restore_testing_plans = $restore_testing_plans[0]
    | .restore_jobs = $restore_jobs[0]
    | .unsuccessful_backup_jobs = $backup_jobs[0]
    | .metadata.partial_failure = ($failures | length > 0)
    | .metadata.api_failures = $failures' "$OUTPUT_JSON" > "$tmp_summary" && mv "$tmp_summary" "$OUTPUT_JSON" || {
        rm -f "$tmp_summary"
        aws_report_render_failed "could not render $OUTPUT_JSON from the collected responses"
        exit 1
    }

aws_finish
