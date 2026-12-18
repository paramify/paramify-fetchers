#!/bin/bash
#
# AWS — Secrets Manager Rotation
#
# For each Secrets Manager secret in the region, reports automatic rotation
# status, rotation interval in days, last-rotated date, the KMS key used, the
# owning service, the primary region and the resource policy. Never reads a
# secret value.
#
# Output: $EVIDENCE_DIR/aws_secrets_manager_rotation.json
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
OUTPUT_JSON="$OUTPUT_DIR/aws_secrets_manager_rotation_${_TARGET_ID}.json"
_FETCHER_TMP_JSON="$(mktemp -t aws_secrets_manager_rotation.XXXXXX.json)"
_FAILURE_LOG="$(mktemp -t aws_secrets_manager_rotation_fail.XXXXXX)"
_API_FAILURES="$(mktemp -t aws_secrets_manager_rotation_apifail.XXXXXX)"
_ERR="$(mktemp -t aws_secrets_manager_rotation_err.XXXXXX)"
_ARNS="$(mktemp -t aws_secrets_manager_rotation_arns.XXXXXX)"
_RESP="$(mktemp -t aws_secrets_manager_rotation_resp.XXXXXX)"
_POLICIES="$(mktemp -t aws_secrets_manager_rotation_policies.XXXXXX)"
trap 'rm -f "$_FETCHER_TMP_JSON" "$_FAILURE_LOG" "$_AWS_ERR_LOG" "$_API_FAILURES" "$_ERR" "$_ARNS" "$_RESP" "$_POLICIES"' EXIT

log_info() { printf '%s INFO aws_secrets_manager_rotation %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }
log_error() { printf '%s ERROR aws_secrets_manager_rotation %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }

# record_failure <operation> <reason> -- one failed call, for the runner and for
# metadata.api_failures. The error text is what the call left in $_ERR.
record_failure() {
    local msg
    echo "$2" >> "$_FAILURE_LOG"
    msg="$(tr '\n\r\t' '   ' < "$_ERR" | tr -s ' ' | cut -c1-500)"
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

# list-secrets already returns every field read here (ARN, Name, RotationEnabled,
# RotationRules, LastRotatedDate, KmsKeyId, OwningService, PrimaryRegion), so one
# paginated call replaces a describe-secret per secret. It leaves out secrets
# that are scheduled for deletion.
secrets=$(aws secretsmanager list-secrets --query 'SecretList[*]' --output json 2>"$_ERR")
list_exit=$?
if [ $list_exit -ne 0 ]; then
    record_failure "secretsmanager:ListSecrets" "aws secretsmanager list-secrets failed (exit=$list_exit)"
    log_error "Failed to list secrets"
else
    printf '%s' "$secrets" | jq --slurpfile secrets /dev/stdin '
        .results += [$secrets[0][]? | {
            arn: (.ARN // "Unknown"),
            name: (.Name // "Unknown"),
            rotation_enabled: (.RotationEnabled // false),
            rotation_interval_days: (.RotationRules.AutomaticallyAfterDays // null),
            last_rotated_date: (.LastRotatedDate // null),
            kms_key_id: (.KmsKeyId // null),
            owning_service: (.OwningService // null),
            primary_region: (.PrimaryRegion // null),
            has_resource_policy: null,
            resource_policy: null
        }]' "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON"

    # One line per secret, in list order: [<policy>] when it has one, [] when it
    # has none, and null when the policy could not be read.
    printf '%s' "$secrets" | jq -r '.[]? | .ARN // .Name // ""' > "$_ARNS"
    while read -r secret_id; do
        policy=null
        aws secretsmanager get-resource-policy --secret-id "$secret_id" --output json > "$_RESP" 2>"$_ERR"
        ec=$?
        if [ $ec -ne 0 ]; then
            record_failure "secretsmanager:GetResourcePolicy" "aws secretsmanager get-resource-policy ($secret_id) failed (exit=$ec)"
        elif ! policy=$(jq -ce 'if type != "object" then error("not an object")
                elif .ResourcePolicy == null then []
                else [.ResourcePolicy | fromjson | if type == "object" then . else error("not an object") end] end' \
                "$_RESP" 2>/dev/null); then
            policy=null
            record_failure "secretsmanager:GetResourcePolicy" "aws secretsmanager get-resource-policy ($secret_id) returned no readable policy document"
        fi
        printf '%s\n' "$policy" >> "$_POLICIES"
    done < "$_ARNS"
fi

jq --slurpfile policies "$_POLICIES" --slurpfile failures "$_API_FAILURES" '
    .metadata.partial_failure = ($failures | length > 0)
    | .metadata.api_failures = $failures
    | .results = [.results | to_entries[] | $policies[.key] as $policy | .value
        | .has_resource_policy = (if $policy == null then null else ($policy | length > 0) end)
        | .resource_policy = ($policy | if . == null then null else .[0] end)]
' "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON" || {
    aws_report_render_failed "could not add the resource policies to $OUTPUT_JSON"
    exit 1
}

aws_finish
