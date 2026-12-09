#!/bin/bash
# Account-level and per-bucket S3 Block Public Access, with bucket policy status.

set -o pipefail

[ -f .env ] && { set -a; . .env; set +a; }

OUTPUT_DIR="${EVIDENCE_DIR:-./evidence}"
mkdir -p "$OUTPUT_DIR"

source "$(dirname "$0")/../_shared/aws.sh"

# No region in the id: bucket naming is global, so one file per profile covers
# the account, however many regional targets the manifest fans out to.
_TARGET_ID="$(aws_target_id)"
OUTPUT_JSON="$OUTPUT_DIR/aws_s3_public_access_block_${_TARGET_ID}.json"
_FAILURE_LOG="$(mktemp -t aws_s3_bpa_fail.XXXXXX)"
_API_FAILURES="$(mktemp -t aws_s3_bpa_apifail.XXXXXX)"
_ERR="$(mktemp -t aws_s3_bpa_err.XXXXXX)"
_BUCKETS="$(mktemp -t aws_s3_bpa_buckets.XXXXXX)"
_RENDER="$(mktemp -t aws_s3_bpa_render.XXXXXX)"
trap 'rm -f "$_FAILURE_LOG" "$_API_FAILURES" "$_ERR" "$_BUCKETS" "$_RENDER" "$_AWS_ERR_LOG"' EXIT

log_info() { printf '%s INFO aws_s3_public_access_block %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }
log_error() { printf '%s ERROR aws_s3_public_access_block %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }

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

ALLOWLIST=$(jq -Rcn --arg raw "${S3_PUBLIC_BUCKET_ALLOWLIST:-}" \
    '$raw | split(",") | map(sub("^ +";"") | sub(" +$";"")) | map(select(length > 0))')

# Account-level Block Public Access. "Never configured" is the case this fetcher
# exists to make explicit, so it is a recorded fact and not a collection failure.
ACCOUNT_BPA='null'
ACCOUNT_BPA_CONFIGURED=false
if [ "$ACCOUNT_ID" = "unknown" ]; then
    log_error "Account ID unknown; the account-level Block Public Access call cannot be made"
else
    resp=$(aws s3control get-public-access-block --account-id "$ACCOUNT_ID" --output json 2>"$_ERR")
    if [ $? -eq 0 ]; then
        ACCOUNT_BPA=$(printf '%s' "$resp" | jq -c '.PublicAccessBlockConfiguration // null')
        ACCOUNT_BPA_CONFIGURED=true
    elif grep -qi 'NoSuchPublicAccessBlockConfiguration' "$_ERR"; then
        log_info "No account-level Block Public Access configuration; every bucket's own settings decide"
    else
        record_failure "s3control:GetPublicAccessBlock" "aws s3control get-public-access-block failed"
        log_error "Failed to read the account-level Block Public Access configuration"
    fi
fi

bucket_names='[]'
resp=$(aws s3api list-buckets --output json 2>"$_ERR")
if [ $? -ne 0 ]; then
    record_failure "s3:ListAllMyBuckets" "aws s3api list-buckets failed"
    log_error "Failed to list buckets"
else
    bucket_names=$(printf '%s' "$resp" | jq -c '[.Buckets[]?.Name | select(. != null and . != "")]')
fi

while read -r bucket; do
    [ -z "$bucket" ] && continue
    bpa='null'
    bpa_configured=false
    bpa_readable=true
    resp=$(aws s3api get-public-access-block --bucket "$bucket" --output json 2>"$_ERR")
    if [ $? -eq 0 ]; then
        bpa=$(printf '%s' "$resp" | jq -c '.PublicAccessBlockConfiguration // null')
        bpa_configured=true
    elif grep -qi 'NoSuchPublicAccessBlockConfiguration' "$_ERR"; then
        : # no configuration on this bucket; a fact, not a failure
    else
        bpa_readable=false
        record_failure "s3:GetBucketPublicAccessBlock" "aws s3api get-public-access-block ($bucket) failed"
        log_error "Failed to read Block Public Access on bucket $bucket"
    fi

    policy_is_public='null'
    resp=$(aws s3api get-bucket-policy-status --bucket "$bucket" --output json 2>"$_ERR")
    if [ $? -eq 0 ]; then
        policy_is_public=$(printf '%s' "$resp" | jq -c '.PolicyStatus.IsPublic // false')
    elif grep -qi 'NoSuchBucketPolicy' "$_ERR"; then
        # No policy at all cannot make a bucket public, so this is "not public",
        # not "unknown".
        policy_is_public=false
    else
        record_failure "s3:GetBucketPolicyStatus" "aws s3api get-bucket-policy-status ($bucket) failed"
        log_error "Failed to read the policy status of bucket $bucket"
    fi

    jq -cn --arg name "$bucket" --argjson bpa "$bpa" --argjson configured "$bpa_configured" \
        --argjson readable "$bpa_readable" --argjson public "$policy_is_public" '{
        name: $name,
        bucket_bpa: (if $bpa == null then null else {
            block_public_acls: ($bpa.BlockPublicAcls // false),
            ignore_public_acls: ($bpa.IgnorePublicAcls // false),
            block_public_policy: ($bpa.BlockPublicPolicy // false),
            restrict_public_buckets: ($bpa.RestrictPublicBuckets // false)} end),
        bucket_bpa_configured: $configured,
        bucket_bpa_readable: $readable,
        policy_is_public: $public}' >> "$_BUCKETS"
done < <(printf '%s' "$bucket_names" | jq -r '.[]')

jq -n \
  --arg profile "$PROFILE" --arg region "$REGION" --arg datetime "$DATETIME" \
  --arg account_id "$ACCOUNT_ID" --arg arn "$ARN" \
  --argjson account_bpa "$ACCOUNT_BPA" --argjson account_configured "$ACCOUNT_BPA_CONFIGURED" \
  --argjson allowlist "$ALLOWLIST" \
  --slurpfile buckets "$_BUCKETS" --slurpfile failures "$_API_FAILURES" '
    (if $account_bpa == null then null else {
        block_public_acls: ($account_bpa.BlockPublicAcls // false),
        ignore_public_acls: ($account_bpa.IgnorePublicAcls // false),
        block_public_policy: ($account_bpa.BlockPublicPolicy // false),
        restrict_public_buckets: ($account_bpa.RestrictPublicBuckets // false)} end) as $account
    | (($account != null) and ($account | to_entries | all(.value == true))) as $account_full
    | ($buckets | map(.name as $name | . + {
        allowlisted: (($allowlist | index($name)) != null),
        bucket_bpa_full: (if .bucket_bpa == null then false
                          else (.bucket_bpa | to_entries | all(.value == true)) end),
        status: (if (.policy_is_public == null) or (.bucket_bpa_readable | not) then "unknown"
                 elif .policy_is_public then "public"
                 else "not-public" end)
      })) as $results
    | {
        metadata: {
            profile: $profile, region: $region, datetime: $datetime,
            account_id: $account_id, arn: $arn,
            partial_failure: ($failures | length > 0), api_failures: $failures
        },
        account_bpa: $account,
        summary: {
            account_bpa_configured: $account_configured,
            account_bpa_full: $account_full,
            buckets: ($results | length),
            public_buckets: ($results | map(select(.status == "public")) | length),
            public_not_allowlisted: ($results | map(select(.status == "public" and (.allowlisted | not))) | length),
            public_not_allowlisted_buckets: ($results | map(select(.status == "public" and (.allowlisted | not)) | .name)),
            buckets_without_full_bpa: ($results | map(select(.bucket_bpa_full | not)) | length),
            buckets_unreadable: ($results | map(select(.status == "unknown")) | length),
            buckets_unreadable_names: ($results | map(select(.status == "unknown") | .name)),
            allowlisted_buckets: ($results | map(select(.allowlisted) | .name))
        },
        results: ($results | sort_by(.name))
    }' > "$_RENDER" || {
    log_error "Failed to render the evidence JSON"
    report_failure "could not render $OUTPUT_JSON from the collected S3 responses" internal_error
    exit 1
}
mv "$_RENDER" "$OUTPUT_JSON"

aws_finish
