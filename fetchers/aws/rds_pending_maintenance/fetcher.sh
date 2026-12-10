#!/bin/bash
# RDS minor-version currency against ValidUpgradeTargets, plus pending maintenance actions.

set -o pipefail

[ -f .env ] && { set -a; . .env; set +a; }

OUTPUT_DIR="${EVIDENCE_DIR:-./evidence}"
mkdir -p "$OUTPUT_DIR"

source "$(dirname "$0")/../_shared/aws.sh"

_TARGET_ID="$(aws_target_id "$REGION")"
OUTPUT_JSON="$OUTPUT_DIR/aws_rds_pending_maintenance_${_TARGET_ID}.json"
_FAILURE_LOG="$(mktemp -t aws_rds_pending_maintenance_fail.XXXXXX)"
_API_FAILURES="$(mktemp -t aws_rds_pending_maintenance_apifail.XXXXXX)"
_ERR="$(mktemp -t aws_rds_pending_maintenance_err.XXXXXX)"
_TARGETS="$(mktemp -t aws_rds_pending_maintenance_targets.XXXXXX)"
_RENDER="$(mktemp -t aws_rds_pending_maintenance_render.XXXXXX)"
trap 'rm -f "$_FAILURE_LOG" "$_API_FAILURES" "$_ERR" "$_TARGETS" "$_RENDER" "$_AWS_ERR_LOG"' EXIT

log_info() { printf '%s INFO aws_rds_pending_maintenance %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }
log_error() { printf '%s ERROR aws_rds_pending_maintenance %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }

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

MAX_BEHIND="${RDS_MAX_MINOR_VERSIONS_BEHIND:-1}"
case "$MAX_BEHIND" in
    ''|*[!0-9]*)
        aws_report_target_misconfigured "RDS_MAX_MINOR_VERSIONS_BEHIND must be a whole number, got '$MAX_BEHIND'"
        exit 1
        ;;
esac
EXCLUDED=$(jq -Rcn --arg raw "${RDS_EXCLUDE_IDENTIFIERS:-}" \
    '$raw | split(",") | map(sub("^ +";"") | sub(" +$";"")) | map(select(length > 0))')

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

ROWS=$(jq -cn --argjson instances "$instances" --argjson clusters "$clusters" '
    [$instances[] | {
        identifier: .DBInstanceIdentifier, kind: "instance", arn: (.DBInstanceArn // null),
        engine: (.Engine // null), observed: (.EngineVersion // null),
        cluster_identifier: (.DBClusterIdentifier // null)
     }]
    + [$clusters[] | {
        identifier: .DBClusterIdentifier, kind: "cluster", arn: (.DBClusterArn // null),
        engine: (.Engine // null), observed: (.EngineVersion // null),
        cluster_identifier: null
     }]')

# One lookup per distinct engine/version pair, not one per resource: an Aurora
# cluster and its member instances all report the same version.
while IFS=$'\t' read -r engine version; do
    [ -z "$engine" ] || [ -z "$version" ] && continue
    resp=$(aws rds describe-db-engine-versions --engine "$engine" --engine-version "$version" --output json 2>"$_ERR")
    if [ $? -ne 0 ]; then
        record_failure "rds:DescribeDBEngineVersions" "aws rds describe-db-engine-versions ($engine $version) failed"
        log_error "Failed to read upgrade targets for $engine $version"
        jq -cn --arg e "$engine" --arg v "$version" --arg type "$(aws_classify_code "$_ERR")" \
            '{engine: $e, version: $v, targets: null, error: $type}' >> "$_TARGETS"
        continue
    fi
    # An engine version AWS does not recognize comes back with no DBEngineVersions
    # at all; that is "could not establish currency" (null), not "no upgrades
    # available" ([]), and the two must not collapse into one another.
    printf '%s' "$resp" | jq -c --arg e "$engine" --arg v "$version" '
        . as $resp | {engine: $e, version: $v,
          targets: (if (($resp.DBEngineVersions // []) | length) == 0 then null
                    else [$resp.DBEngineVersions[] | .ValidUpgradeTarget[]?] end),
          error: null}' >> "$_TARGETS"
done < <(printf '%s' "$ROWS" | jq -r '[.[] | select(.engine != null and .observed != null) | {engine, observed}] | unique[] | [.engine, .observed] | @tsv')

pending='[]'
resp=$(aws rds describe-pending-maintenance-actions --output json 2>"$_ERR")
if [ $? -ne 0 ]; then
    record_failure "rds:DescribePendingMaintenanceActions" "aws rds describe-pending-maintenance-actions failed"
    log_error "Failed to read pending maintenance actions"
else
    pending=$(printf '%s' "$resp" | jq -c '.PendingMaintenanceActions // []')
fi

# available_since and days_behind stay null throughout: RDS publishes no release
# date for an engine version, so claiming an age here would be invented.
jq -n \
  --arg profile "$PROFILE" --arg region "$REGION" --arg datetime "$DATETIME" \
  --arg account_id "$ACCOUNT_ID" --arg arn "$ARN" --argjson max_behind "$MAX_BEHIND" \
  --argjson rows "$ROWS" --argjson pending "$pending" --argjson excluded "$EXCLUDED" \
  --slurpfile targets "$_TARGETS" --slurpfile failures "$_API_FAILURES" '
    def vkey: (. // "") | split(".") | map(if test("^[0-9]+$") then tonumber else . end);
    def epoch: if . == null or . == "" then null
               else (sub("\\.[0-9]+";"")) as $t
                    | (if ($t | test("[+-][0-9]{2}:[0-9]{2}$"))
                       then ($t | capture("^(?<b>.+)(?<s>[+-])(?<hh>[0-9]{2}):(?<mm>[0-9]{2})$")) as $m
                            | (try (($m.b + "Z") | fromdateiso8601) catch null)
                            | (if . == null then null
                               else . - (if $m.s == "+" then 1 else -1 end)
                                        * (($m.hh | tonumber) * 3600 + ($m.mm | tonumber) * 60) end)
                       else (try ($t | fromdateiso8601) catch null)
                       end) end;
    ($datetime | epoch) as $now
    | (reduce $targets[] as $t ({}; .["\($t.engine)|\($t.version)"] = $t)) as $lookup
    | (reduce ($pending[] | {arn: .ResourceIdentifier, details: (.PendingMaintenanceActionDetails // [])}) as $p
        ({}; .[$p.arn] = $p.details)) as $actions
    | ($rows | map(
        . as $r
        | ($lookup["\($r.engine)|\($r.observed)"] // null) as $t
        | ($t.targets // null) as $all
        | (if $all == null then null else [$all[] | select(.IsMajorVersionUpgrade != true)] end) as $minor
        | (if $minor == null then null else ($minor | length) end) as $behind
        | (if ($minor // []) | length == 0 then null else ($minor | max_by(.EngineVersion | vkey) | .EngineVersion) end) as $latest
        | ($actions[$r.arn // ""] // []) as $acts
        | {
            resource: $r.identifier,
            identifier: $r.identifier,
            kind: $r.kind,
            cluster_identifier: $r.cluster_identifier,
            engine: $r.engine,
            observed: $r.observed,
            latest_available: $latest,
            available_since: null,
            days_behind: null,
            reference_source: "rds:DescribeDBEngineVersions",
            reference_retrieved_at: $datetime,
            minor_versions_behind: $behind,
            auto_upgrade_target_available: (if $minor == null then null else ([$minor[] | select(.AutoUpgrade == true)] | length > 0) end),
            pending_actions: [$acts[] | {
                action: (.Action // null),
                description: (.Description // null),
                auto_applied_after: (.AutoAppliedAfterDate // null),
                forced_apply: (.ForcedApplyDate // null),
                current_apply: (.CurrentApplyDate // null),
                opt_in_status: (.OptInStatus // null),
                forced_apply_in_the_past: (((.ForcedApplyDate // null) | epoch) as $f
                                           | if $f == null or $now == null then false else $f < $now end)
            }],
            status: (if $behind == null then "unavailable"
                     elif $behind == 0 then "current"
                     elif $behind <= $max_behind then "behind"
                     else "past_threshold" end),
            excluded: (($excluded | index($r.identifier)) != null)
          })) as $results
    | ($results | map(select(.excluded | not))) as $scope
    | {
        metadata: {
            profile: $profile, region: $region, datetime: $datetime,
            account_id: $account_id, arn: $arn,
            partial_failure: ($failures | length > 0), api_failures: $failures
        },
        summary: {
            total: ($scope | length),
            max_minor_versions_behind: $max_behind,
            current: ($scope | map(select(.status == "current")) | length),
            behind: ($scope | map(select(.status == "behind")) | length),
            past_threshold: ($scope | map(select(.status == "past_threshold")) | length),
            unavailable: ($scope | map(select(.status == "unavailable")) | length),
            resources_past_threshold: ($scope | map(select(.status == "past_threshold") | .resource)),
            no_auto_upgrade_target: ($scope | map(select((.minor_versions_behind // 0) > 0 and .auto_upgrade_target_available == false) | .resource)),
            pending_actions: ($scope | map(.pending_actions | length) | add // 0),
            resources_with_pending_actions: ($scope | map(select((.pending_actions | length) > 0) | .resource)),
            forced_apply_in_the_past: ($scope | map(select([.pending_actions[] | select(.forced_apply_in_the_past)] | length > 0) | .resource)),
            excluded: ($results | map(select(.excluded) | .resource))
        },
        results: $results
    }' > "$_RENDER" || {
    log_error "Failed to render the evidence JSON"
    report_failure "could not render $OUTPUT_JSON from the collected RDS responses" internal_error
    exit 1
}
mv "$_RENDER" "$OUTPUT_JSON"

aws_finish
