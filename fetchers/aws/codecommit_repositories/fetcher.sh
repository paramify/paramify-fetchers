#!/bin/bash
# AWS CodeCommit repositories and their metadata for the account/region.

set -o pipefail

[ -f .env ] && { set -a; . .env; set +a; }

OUTPUT_DIR="${EVIDENCE_DIR:-./evidence}"
mkdir -p "$OUTPUT_DIR"

source "$(dirname "$0")/../_shared/aws.sh"

_TARGET_ID="$(aws_target_id "$REGION")"
OUTPUT_JSON="$OUTPUT_DIR/aws_codecommit_repositories_${_TARGET_ID}.json"
_FAILURE_LOG="$(mktemp -t aws_codecommit_repositories_fail.XXXXXX)"
_API_FAILURES="$(mktemp -t aws_codecommit_repositories_apifail.XXXXXX)"
_ERR="$(mktemp -t aws_codecommit_repositories_err.XXXXXX)"
_BATCHES="$(mktemp -t aws_codecommit_repositories_batches.XXXXXX)"
_NAME_BATCHES="$(mktemp -t aws_codecommit_repositories_name_batches.XXXXXX)"
_BATCH_ERRORS="$(mktemp -t aws_codecommit_repositories_batch_errors.XXXXXX)"
trap 'rm -f "$_FAILURE_LOG" "$_API_FAILURES" "$_ERR" "$_BATCHES" "$_AWS_ERR_LOG" "$_NAME_BATCHES" "$_BATCH_ERRORS"' EXIT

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

# service_status keeps an account where CodeCommit is not in use apart from one
# with no repositories (both have results: []), and from a list call that failed.
service_status="unknown"
repo_names='[]'

# The CLI follows nextToken itself, so this is every repository in the region.
listed=$(aws codecommit list-repositories --query 'repositories[].repositoryName' --output json 2>"$_ERR")
list_exit=$?
if [ $list_exit -ne 0 ] && aws_service_unavailable "$_ERR"; then
    log_info "CodeCommit is not in use for this account/region; recording not-enabled status"
    service_status="not-enabled"
elif [ $list_exit -ne 0 ]; then
    record_failure "codecommit:ListRepositories" "aws codecommit list-repositories failed (exit=$list_exit)"
    log_error "Failed to list CodeCommit repositories"
else
    service_status="enabled"
    repo_names=$(printf '%s' "$listed" | jq -c '[.[]? | select(. != null and . != "")]')
    # batch-get-repositories takes up to 25 names per call. Each line written to
    # $_BATCHES is either the call's response, or the names of a batch whose call
    # failed with the classified error, so every listed repository gets a row.
    printf '%s' "$repo_names" | jq -r '. as $a | range(0; $a | length; 25) | $a[.:.+25] | join(" ")' > "$_NAME_BATCHES"
    while read -r batch; do
        [ -z "$batch" ] && continue
        # shellcheck disable=SC2086  # repository names cannot contain spaces
        resp=$(aws codecommit batch-get-repositories --repository-names $batch --output json 2>"$_ERR")
        get_exit=$?
        if [ $get_exit -ne 0 ]; then
            record_failure "codecommit:BatchGetRepositories" "aws codecommit batch-get-repositories ($batch) failed (exit=$get_exit)"
            jq -cn --arg names "$batch" --arg type "$(aws_classify_code "$_ERR")" \
                --arg msg "$(tr '\n\r\t' '   ' < "$_ERR" | tr -s ' ' | cut -c1-500)" \
                '{failed: ($names | split(" ")), error: {type: $type, message: $msg}}' >> "$_BATCHES"
            continue
        fi
        printf '%s' "$resp" | jq -c '.' >> "$_BATCHES"
        # A repository the call could read no details for (for example, its KMS
        # key is disabled or not accessible) fails the run like a failed call.
        printf '%s' "$resp" | jq -r '.errors[]? | [.repositoryName // .repositoryId, .errorCode, (.errorMessage // "")] | @tsv' > "$_BATCH_ERRORS"
        while IFS=$'\t' read -r name code msg; do
            printf '%s: %s\n' "$code" "$msg" > "$_ERR"
            record_failure "codecommit:BatchGetRepositories" "aws codecommit batch-get-repositories could not read $name ($code)"
        done < "$_BATCH_ERRORS"
    done < "$_NAME_BATCHES"
fi

# One row per listed repository, in list order. A repository whose details
# could not be read keeps its row, with null details and the error; one deleted
# between the list and the batch call is marked RepositoryDoesNotExist.
jq -n \
  --arg profile "$PROFILE" --arg region "$REGION" --arg datetime "$DATETIME" \
  --arg account_id "$ACCOUNT_ID" --arg arn "$ARN" --arg status "$service_status" \
  --argjson names "$repo_names" --slurpfile batches "$_BATCHES" --slurpfile failures "$_API_FAILURES" '
    (reduce ($batches[] | .repositories[]?) as $r ({}; .[$r.repositoryName] = $r)) as $found
    | (reduce ($batches[] | .errors[]? | {name: (.repositoryName // .repositoryId), error: {type: .errorCode, message: (.errorMessage // null)}}) as $e
        ({}; .[$e.name] = $e.error)) as $errors
    | (reduce ($batches[] | .repositoriesNotFound[]?) as $n ({}; .[$n] = {type: "RepositoryDoesNotExist", message: "the repository was listed but no longer exists"})) as $gone
    | ([$batches[] | select(.failed) | .error as $err | .failed[] | {key: ., value: $err}] | from_entries) as $failed
    | {
        metadata: {
            profile: $profile, region: $region, datetime: $datetime,
            account_id: $account_id, arn: $arn, service_status: $status,
            partial_failure: ($failures | length > 0), api_failures: $failures
        },
        results: [$names[] as $name | ($found[$name] // null) as $m | {
            repository_name: $name,
            repository_id: ($m.repositoryId // null),
            arn: ($m.Arn // null),
            account_id: ($m.accountId // null),
            description: ($m.repositoryDescription // null),
            default_branch: ($m.defaultBranch // null),
            clone_url_http: ($m.cloneUrlHttp // null),
            clone_url_ssh: ($m.cloneUrlSsh // null),
            kms_key_id: ($m.kmsKeyId // null),
            creation_date: ($m.creationDate // null),
            last_modified_date: ($m.lastModifiedDate // null),
            error: (if $m then null else ($errors[$name] // $gone[$name] // $failed[$name]
                    // {type: "partial_failure", message: "no details were returned for this repository"}) end)
        }]
    }' > "$OUTPUT_JSON"

aws_finish
