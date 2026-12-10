#!/bin/bash
# Engine version timeline per RDS resource, rebuilt from snapshot metadata.

set -o pipefail

[ -f .env ] && { set -a; . .env; set +a; }

OUTPUT_DIR="${EVIDENCE_DIR:-./evidence}"
mkdir -p "$OUTPUT_DIR"

source "$(dirname "$0")/../_shared/aws.sh"

_TARGET_ID="$(aws_target_id "$REGION")"
OUTPUT_JSON="$OUTPUT_DIR/aws_rds_engine_version_history_${_TARGET_ID}.json"
_FAILURE_LOG="$(mktemp -t aws_rds_version_history_fail.XXXXXX)"
_API_FAILURES="$(mktemp -t aws_rds_version_history_apifail.XXXXXX)"
_ERR="$(mktemp -t aws_rds_version_history_err.XXXXXX)"
_SNAPS="$(mktemp -t aws_rds_version_history_snaps.XXXXXX)"
_RENDER="$(mktemp -t aws_rds_version_history_render.XXXXXX)"
trap 'rm -f "$_FAILURE_LOG" "$_API_FAILURES" "$_ERR" "$_SNAPS" "$_RENDER" "$_AWS_ERR_LOG"' EXIT

log_info() { printf '%s INFO aws_rds_engine_version_history %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }
log_error() { printf '%s ERROR aws_rds_engine_version_history %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }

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

LOOKBACK="${RDS_HISTORY_LOOKBACK_DAYS:-400}"
case "$LOOKBACK" in
    ''|*[!0-9]*)
        aws_report_target_misconfigured "RDS_HISTORY_LOOKBACK_DAYS must be a whole number, got '$LOOKBACK'"
        exit 1
        ;;
esac

# collect <aws-subcommand> <snapshot-type> <source-key> <kind> <api-operation> -- one snapshot
# listing, normalized to {source, kind, version, created_at, snapshot_type}.
# Snapshot identifiers are read but never kept: their names carry internal
# naming, and the claim needs only the version and when it was first seen.
collect() {
    local subcommand="$1" snapshot_type="$2" source_key="$3" kind="$4" op="$5" resp list_key
    list_key=$([ "$kind" = "cluster" ] && echo DBClusterSnapshots || echo DBSnapshots)
    resp=$(aws rds "$subcommand" --snapshot-type "$snapshot_type" --output json 2>"$_ERR")
    if [ $? -ne 0 ]; then
        record_failure "rds:$op" "aws rds $subcommand --snapshot-type $snapshot_type failed"
        log_error "Failed to list $snapshot_type $kind snapshots"
        return
    fi
    printf '%s' "$resp" | jq -c \
        --arg key "$source_key" --arg kind "$kind" --arg type "$snapshot_type" --arg list "$list_key" '
        .[$list][]? | select(.[$key] != null and .SnapshotCreateTime != null) | {
            source: .[$key], kind: $kind, version: (.EngineVersion // null),
            created_at: .SnapshotCreateTime, snapshot_type: $type
        }' >> "$_SNAPS"
}

for snapshot_type in automated manual awsbackup; do
    collect describe-db-snapshots "$snapshot_type" DBInstanceIdentifier instance DescribeDBSnapshots
    collect describe-db-cluster-snapshots "$snapshot_type" DBClusterIdentifier cluster DescribeDBClusterSnapshots
done

# One timeline entry per version CHANGE, not per snapshot: a daily automated
# snapshot would otherwise give 400 identical rows per resource.
jq -n \
  --arg profile "$PROFILE" --arg region "$REGION" --arg datetime "$DATETIME" \
  --arg account_id "$ACCOUNT_ID" --arg arn "$ARN" --argjson lookback "$LOOKBACK" \
  --slurpfile snaps "$_SNAPS" --slurpfile failures "$_API_FAILURES" '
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
    | ($now - ($lookback * 86400)) as $cutoff
    | [$snaps[] | select((.created_at | epoch) != null and (.created_at | epoch) >= $cutoff)] as $kept
    | ($kept | group_by(.source) | map(
        (. | sort_by(.created_at | epoch)) as $ordered
        | {
            identifier: $ordered[0].source,
            kind: $ordered[0].kind,
            snapshots_read: ($ordered | length),
            timeline: (reduce $ordered[] as $s ([];
                if (length == 0) or (.[-1].version != $s.version)
                then . + [{version: $s.version, first_seen_at: $s.created_at, snapshot_type: $s.snapshot_type}]
                else . end)),
            window_start_at: $ordered[0].created_at,
            window_end_at: $ordered[-1].created_at
          }
        | . + {current_version: (.timeline[-1].version),
               last_change_at: (if (.timeline | length) > 1 then .timeline[-1].first_seen_at else null end)}
      ) | sort_by(.identifier)) as $results
    | {
        metadata: {
            profile: $profile, region: $region, datetime: $datetime,
            account_id: $account_id, arn: $arn, lookback_days: $lookback,
            partial_failure: ($failures | length > 0), api_failures: $failures
        },
        summary: {
            lookback_days: $lookback,
            resources: ($results | length),
            snapshots_read: ($results | map(.snapshots_read) | add // 0),
            version_changes: ($results | map((.timeline | length) - 1) | add // 0),
            resources_with_one_version: ($results | map(select((.timeline | length) == 1)) | length)
        },
        results: $results
    }' > "$_RENDER" || {
    log_error "Failed to render the evidence JSON"
    report_failure "could not render $OUTPUT_JSON from the collected RDS snapshots" internal_error
    exit 1
}
mv "$_RENDER" "$OUTPUT_JSON"

aws_finish
