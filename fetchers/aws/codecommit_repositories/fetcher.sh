#!/bin/bash
# AWS CodeCommit repositories and their metadata for the account/region.

set -o pipefail

[ -f .env ] && { set -a; . .env; set +a; }

OUTPUT_DIR="${EVIDENCE_DIR:-./evidence}"
mkdir -p "$OUTPUT_DIR"

source "$(dirname "$0")/../_shared/aws.sh"

_TARGET_ID="$(aws_target_id "$REGION")"
OUTPUT_JSON="$OUTPUT_DIR/aws_codecommit_repositories_${_TARGET_ID}.json"
_FETCHER_TMP_JSON="$(mktemp -t aws_codecommit_repositories.XXXXXX.json)"
_FAILURE_LOG="$(mktemp -t aws_codecommit_repositories_fail.XXXXXX)"
_API_FAILURES="$(mktemp -t aws_codecommit_repositories_apifail.XXXXXX)"
_ERR="$(mktemp -t aws_codecommit_repositories_err.XXXXXX)"
trap 'rm -f "$_FETCHER_TMP_JSON" "$_FAILURE_LOG" "$_API_FAILURES" "$_ERR" "$_AWS_ERR_LOG"' EXIT

log_info() { printf '%s INFO aws_codecommit_repositories %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }
log_error() { printf '%s ERROR aws_codecommit_repositories %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }

# record_failure <operation> <label> -- log the call for aws_finish and keep
# {operation, type, message} for the evidence file's metadata.api_failures.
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
  '{metadata: {profile: $profile, region: $region, datetime: $datetime, account_id: $account_id, arn: $arn, partial_failure: false, api_failures: []}, results: []}' \
  > "$OUTPUT_JSON"

# The CLI follows nextToken itself, so this is every repository in the region.
repo_names=$(aws codecommit list-repositories --query 'repositories[].repositoryName' --output json 2>"$_ERR")
list_exit=$?
if [ $list_exit -ne 0 ] && aws_service_unavailable "$_ERR"; then
    log_info "CodeCommit is not in use for this account/region; recording no repositories"
elif [ $list_exit -ne 0 ]; then
    record_failure "codecommit:ListRepositories" "aws codecommit list-repositories failed (exit=$list_exit)"
    log_error "Failed to list CodeCommit repositories"
else
    while IFS= read -r name; do
        [ -n "$name" ] || continue
        meta=$(aws codecommit get-repository --repository-name "$name" --query 'repositoryMetadata' --output json 2>"$_ERR")
        if [ $? -ne 0 ]; then
            record_failure "codecommit:GetRepository" "aws codecommit get-repository failed for $name"
            continue
        fi
        printf '%s' "$meta" | jq --slurpfile m /dev/stdin '
            .results += [$m[0] | {
                repository_name: .repositoryName,
                repository_id: (.repositoryId // null),
                arn: (.Arn // null),
                account_id: (.accountId // null),
                description: (.repositoryDescription // null),
                default_branch: (.defaultBranch // null),
                clone_url_http: (.cloneUrlHttp // null),
                clone_url_ssh: (.cloneUrlSsh // null),
                kms_key_id: (.kmsKeyId // null),
                creation_date: (.creationDate // null),
                last_modified_date: (.lastModifiedDate // null)
            }]' "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON"
    done < <(printf '%s' "$repo_names" | jq -r '.[]?')
fi

if [ -s "$_API_FAILURES" ]; then
    jq --slurpfile f "$_API_FAILURES" '.metadata.partial_failure = true | .metadata.api_failures = $f' \
        "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON"
fi

aws_finish
