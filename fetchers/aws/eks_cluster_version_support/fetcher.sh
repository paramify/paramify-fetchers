#!/bin/bash
# EKS cluster Kubernetes versions against the AWS support calendar.

set -o pipefail

[ -f .env ] && { set -a; . .env; set +a; }

OUTPUT_DIR="${EVIDENCE_DIR:-./evidence}"
mkdir -p "$OUTPUT_DIR"

source "$(dirname "$0")/../_shared/aws.sh"

_TARGET_ID="$(aws_target_id "$REGION")"
OUTPUT_JSON="$OUTPUT_DIR/aws_eks_cluster_version_support_${_TARGET_ID}.json"
_FAILURE_LOG="$(mktemp -t aws_eks_version_support_fail.XXXXXX)"
_API_FAILURES="$(mktemp -t aws_eks_version_support_apifail.XXXXXX)"
_ERR="$(mktemp -t aws_eks_version_support_err.XXXXXX)"
_CLUSTERS="$(mktemp -t aws_eks_version_support_clusters.XXXXXX)"
_RENDER="$(mktemp -t aws_eks_version_support_render.XXXXXX)"
trap 'rm -f "$_FAILURE_LOG" "$_API_FAILURES" "$_ERR" "$_CLUSTERS" "$_RENDER" "$_AWS_ERR_LOG"' EXIT

log_info() { printf '%s INFO aws_eks_cluster_version_support %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }
log_error() { printf '%s ERROR aws_eks_cluster_version_support %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }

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

MIN_DAYS="${EKS_MIN_DAYS_BEFORE_EOS:-60}"
case "$MIN_DAYS" in
    ''|*[!0-9]*) aws_report_target_misconfigured "EKS_MIN_DAYS_BEFORE_EOS must be a whole number, got '$MIN_DAYS'"; exit 1 ;;
esac

CALENDAR_CONFIG="${EKS_SUPPORT_CALENDAR:-}"
if [ -n "$CALENDAR_CONFIG" ] && ! printf '%s' "$CALENDAR_CONFIG" | jq -e 'type == "object"' >/dev/null 2>&1; then
    aws_report_target_misconfigured "EKS_SUPPORT_CALENDAR must be a JSON object keyed by Kubernetes version"
    exit 1
fi

cluster_names='[]'
resp=$(aws eks list-clusters --output json 2>"$_ERR")
if [ $? -ne 0 ]; then
    record_failure "eks:ListClusters" "aws eks list-clusters failed"
    log_error "Failed to list EKS clusters"
else
    cluster_names=$(printf '%s' "$resp" | jq -c '[.clusters[]? | select(. != null and . != "")]')
fi

while read -r name; do
    [ -z "$name" ] && continue
    resp=$(aws eks describe-cluster --name "$name" --output json 2>"$_ERR")
    if [ $? -ne 0 ]; then
        record_failure "eks:DescribeCluster" "aws eks describe-cluster ($name) failed"
        log_error "Failed to describe cluster $name"
        jq -cn --arg n "$name" '{name: $n, version: null, platform_version: null, cluster_status: null}' >> "$_CLUSTERS"
        continue
    fi
    printf '%s' "$resp" | jq -c --arg n "$name" '{
        name: $n, version: (.cluster.version // null),
        platform_version: (.cluster.platformVersion // null),
        cluster_status: (.cluster.status // null)}' >> "$_CLUSTERS"
done < <(printf '%s' "$cluster_names" | jq -r '.[]')

# The support calendar. eks:DescribeClusterVersions is not in every partition,
# so a run that cannot reach it falls back to the configured calendar -- and
# records which source it used, because dates from a hand-maintained map and
# dates from AWS are not the same evidence.
CALENDAR='[]'
CALENDAR_SOURCE="none"
resp=$(aws eks describe-cluster-versions --output json 2>"$_ERR")
if [ $? -eq 0 ]; then
    CALENDAR=$(printf '%s' "$resp" | jq -c '[.clusterVersions[]? | {
        version: .clusterVersion,
        support_status: (.status // .clusterVersionStatus // null),
        end_of_standard_support: (.endOfStandardSupportDate // null),
        end_of_extended_support: (.endOfExtendedSupportDate // null),
        release_date: (.releaseDate // null)}]')
    CALENDAR_SOURCE="api"
elif [ -n "$CALENDAR_CONFIG" ]; then
    log_info "eks:DescribeClusterVersions is unavailable here; using the configured support_calendar"
    CALENDAR=$(printf '%s' "$CALENDAR_CONFIG" | jq -c 'to_entries | map({
        version: .key,
        support_status: (.value.status // null),
        end_of_standard_support: (.value.end_of_standard_support // null),
        end_of_extended_support: (.value.end_of_extended_support // null),
        release_date: (.value.release_date // null)})')
    CALENDAR_SOURCE="config"
else
    record_failure "eks:DescribeClusterVersions" "aws eks describe-cluster-versions failed and no support_calendar is configured"
    log_error "No support calendar available: eks:DescribeClusterVersions failed and EKS_SUPPORT_CALENDAR is unset"
fi

jq -n \
  --arg profile "$PROFILE" --arg region "$REGION" --arg datetime "$DATETIME" \
  --arg account_id "$ACCOUNT_ID" --arg arn "$ARN" --arg source "$CALENDAR_SOURCE" \
  --argjson min_days "$MIN_DAYS" --argjson calendar "$CALENDAR" \
  --slurpfile clusters "$_CLUSTERS" --slurpfile failures "$_API_FAILURES" '
    def vkey: (. // "") | split(".") | map(if test("^[0-9]+$") then tonumber else . end);
    def epoch: if . == null or . == "" then null
               else (sub("\\.[0-9]+";"")) as $t
                    | (if ($t | test("[+-][0-9]{2}:[0-9]{2}$"))
                       then ($t | capture("^(?<b>.+)(?<s>[+-])(?<hh>[0-9]{2}):(?<mm>[0-9]{2})$")) as $m
                            | (try (($m.b + "Z") | fromdateiso8601) catch null)
                            | (if . == null then null
                               else . - (if $m.s == "+" then 1 else -1 end)
                                        * (($m.hh | tonumber) * 3600 + ($m.mm | tonumber) * 60) end)
                       else (try (($t | if test("^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
                               then . + "T00:00:00Z" else . end) | fromdateiso8601) catch null)
                       end) end;
    ($datetime | epoch) as $now
    | (reduce $calendar[] as $c ({}; .[$c.version] = $c)) as $by_version
    | ([$calendar[] | select(.support_status == "STANDARD_SUPPORT")] | if length == 0 then null
       else (max_by(.version | vkey)) end) as $newest
    | ($clusters | map(
        . as $c
        | ($by_version[$c.version // ""] // null) as $ref
        | (($ref.end_of_standard_support // null) | epoch) as $eos
        | (if $eos == null or $now == null then null else (($eos - $now) / 86400 | floor) end) as $days_left
        | (($newest.release_date // null) | epoch) as $released
        | {
            resource: $c.name,
            observed: $c.version,
            latest_available: ($newest.version // null),
            available_since: ($newest.release_date // null),
            days_behind: (if $released == null or $now == null or $newest == null or $c.version == $newest.version
                          then null else (($now - $released) / 86400 | floor) end),
            reference_source: $source,
            reference_retrieved_at: $datetime,
            support_status: ($ref.support_status // null),
            end_of_standard_support: ($ref.end_of_standard_support // null),
            end_of_extended_support: ($ref.end_of_extended_support // null),
            days_until_end_of_standard_support: $days_left,
            platform_version: $c.platform_version,
            cluster_status: $c.cluster_status,
            status: (if $ref == null then "unavailable"
                     elif ($ref.support_status != "STANDARD_SUPPORT") then "past_threshold"
                     elif ($days_left == null or $days_left < $min_days) then "past_threshold"
                     elif ($newest != null and $c.version != $newest.version) then "behind"
                     else "current" end)
          })) as $results
    | {
        metadata: {
            profile: $profile, region: $region, datetime: $datetime,
            account_id: $account_id, arn: $arn,
            reference_source: $source, support_calendar_versions: ($calendar | length),
            partial_failure: ($failures | length > 0), api_failures: $failures
        },
        summary: {
            clusters: ($results | length),
            min_days_before_end_of_standard_support: $min_days,
            current: ($results | map(select(.status == "current")) | length),
            behind: ($results | map(select(.status == "behind")) | length),
            past_threshold: ($results | map(select(.status == "past_threshold")) | length),
            unavailable: ($results | map(select(.status == "unavailable")) | length),
            clusters_past_threshold: ($results | map(select(.status == "past_threshold") | .resource)),
            reference_source: $source,
            latest_available_version: ($newest.version // null),
            reference_retrieved_at: $datetime
        },
        results: ($results | sort_by(.resource))
    }' > "$_RENDER" || {
    log_error "Failed to render the evidence JSON"
    report_failure "could not render $OUTPUT_JSON from the collected EKS responses" internal_error
    exit 1
}
mv "$_RENDER" "$OUTPUT_JSON"

aws_finish
