#!/bin/bash
# RDS instances and Aurora clusters with their automatic minor version upgrade setting.

set -o pipefail

[ -f .env ] && { set -a; . .env; set +a; }

OUTPUT_DIR="${EVIDENCE_DIR:-./evidence}"
mkdir -p "$OUTPUT_DIR"

source "$(dirname "$0")/../_shared/aws.sh"

_TARGET_ID="$(aws_target_id "$REGION")"
OUTPUT_JSON="$OUTPUT_DIR/aws_rds_auto_minor_upgrade_${_TARGET_ID}.json"
_FAILURE_LOG="$(mktemp -t aws_rds_auto_minor_upgrade_fail.XXXXXX)"
_API_FAILURES="$(mktemp -t aws_rds_auto_minor_upgrade_apifail.XXXXXX)"
_ERR="$(mktemp -t aws_rds_auto_minor_upgrade_err.XXXXXX)"
_RENDER="$(mktemp -t aws_rds_auto_minor_upgrade_render.XXXXXX)"
trap 'rm -f "$_FAILURE_LOG" "$_API_FAILURES" "$_ERR" "$_RENDER" "$_AWS_ERR_LOG"' EXIT

log_info() { printf '%s INFO aws_rds_auto_minor_upgrade %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }
log_error() { printf '%s ERROR aws_rds_auto_minor_upgrade %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }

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

EXCLUDED=$(jq -Rcn --arg raw "${RDS_EXCLUDE_IDENTIFIERS:-}" \
    '$raw | split(",") | map(sub("^ +";"") | sub(" +$";"")) | map(select(length > 0))')

# The CLI follows Marker itself, so each of these is every resource in the region.
instances='[]'
resp=$(aws rds describe-db-instances --output json 2>"$_ERR")
if [ $? -ne 0 ]; then
    record_failure "rds:DescribeDBInstances" "aws rds describe-db-instances failed"
    log_error "Failed to list RDS DB instances"
else
    instances=$(printf '%s' "$resp" | jq -c '.DBInstances // []')
fi

clusters='[]'
resp=$(aws rds describe-db-clusters --output json 2>"$_ERR")
if [ $? -ne 0 ]; then
    record_failure "rds:DescribeDBClusters" "aws rds describe-db-clusters failed"
    log_error "Failed to list RDS DB clusters"
else
    clusters=$(printf '%s' "$resp" | jq -c '.DBClusters // []')
fi

# A resource whose response has no AutoMinorVersionUpgrade key records null, not
# false: not every engine returns the field on a cluster, and reading its absence
# as "disabled" would manufacture a finding.
jq -n \
  --arg profile "$PROFILE" --arg region "$REGION" --arg datetime "$DATETIME" \
  --arg account_id "$ACCOUNT_ID" --arg arn "$ARN" \
  --argjson instances "$instances" --argjson clusters "$clusters" \
  --argjson excluded "$EXCLUDED" --slurpfile failures "$_API_FAILURES" '
    def auto: if has("AutoMinorVersionUpgrade") then .AutoMinorVersionUpgrade else null end;
    def window: if (.PreferredMaintenanceWindow // "") == "" then null else .PreferredMaintenanceWindow end;
    ([$instances[] | {
        identifier: .DBInstanceIdentifier,
        kind: "instance",
        engine: (.Engine // null),
        engine_version: (.EngineVersion // null),
        auto_minor_version_upgrade: auto,
        preferred_maintenance_window: window,
        cluster_identifier: (.DBClusterIdentifier // null)
     }] + [$clusters[] | {
        identifier: .DBClusterIdentifier,
        kind: "cluster",
        engine: (.Engine // null),
        engine_version: (.EngineVersion // null),
        auto_minor_version_upgrade: auto,
        preferred_maintenance_window: window,
        cluster_identifier: null
     }]
     | map(.identifier as $id | . + {excluded: (($excluded | index($id)) != null)})) as $rows
    | ($rows | map(select(.excluded | not))) as $scope
    | {
        metadata: {
            profile: $profile, region: $region, datetime: $datetime,
            account_id: $account_id, arn: $arn,
            partial_failure: ($failures | length > 0), api_failures: $failures
        },
        summary: {
            total: ($scope | length),
            auto_minor_upgrade_enabled: ($scope | map(select(.auto_minor_version_upgrade == true)) | length),
            missing_auto_minor_upgrade: ($scope | map(select(.auto_minor_version_upgrade == false) | .identifier)),
            auto_minor_upgrade_unknown: ($scope | map(select(.auto_minor_version_upgrade == null) | .identifier)),
            missing_maintenance_window: ($scope | map(select(.preferred_maintenance_window == null) | .identifier)),
            excluded: ($rows | map(select(.excluded) | .identifier))
        },
        results: $rows
    }' > "$_RENDER" || {
    # Rendered to a temp file and moved: without this the run leaves a truncated
    # file behind and aws_finish still logs success, because jq's exit code is
    # the only signal that the evidence was never built.
    log_error "Failed to render the evidence JSON"
    report_failure "could not render $OUTPUT_JSON from the collected RDS responses" internal_error
    exit 1
}
mv "$_RENDER" "$OUTPUT_JSON"

aws_finish
