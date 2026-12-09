#!/bin/bash
# EKS cluster, node group and add-on update events from CloudTrail event history.

set -o pipefail

[ -f .env ] && { set -a; . .env; set +a; }

OUTPUT_DIR="${EVIDENCE_DIR:-./evidence}"
mkdir -p "$OUTPUT_DIR"

source "$(dirname "$0")/../_shared/aws.sh"

_TARGET_ID="$(aws_target_id "$REGION")"
OUTPUT_JSON="$OUTPUT_DIR/aws_eks_update_events_${_TARGET_ID}.json"
_FAILURE_LOG="$(mktemp -t aws_eks_update_events_fail.XXXXXX)"
_API_FAILURES="$(mktemp -t aws_eks_update_events_apifail.XXXXXX)"
_ERR="$(mktemp -t aws_eks_update_events_err.XXXXXX)"
_EVENTS="$(mktemp -t aws_eks_update_events_events.XXXXXX)"
_TRUNCATED="$(mktemp -t aws_eks_update_events_trunc.XXXXXX)"
_RENDER="$(mktemp -t aws_eks_update_events_render.XXXXXX)"
trap 'rm -f "$_FAILURE_LOG" "$_API_FAILURES" "$_ERR" "$_EVENTS" "$_TRUNCATED" "$_RENDER" "$_AWS_ERR_LOG"' EXIT

log_info() { printf '%s INFO aws_eks_update_events %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }
log_error() { printf '%s ERROR aws_eks_update_events %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }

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

LOOKBACK="${EKS_EVENTS_LOOKBACK_DAYS:-35}"
case "$LOOKBACK" in
    ''|*[!0-9]*) aws_report_target_misconfigured "EKS_EVENTS_LOOKBACK_DAYS must be a whole number, got '$LOOKBACK'"; exit 1 ;;
esac
if [ "$LOOKBACK" -lt 1 ] || [ "$LOOKBACK" -gt 90 ]; then
    aws_report_target_misconfigured "EKS_EVENTS_LOOKBACK_DAYS must be 1 to 90; CloudTrail event history reaches back 90 days, got '$LOOKBACK'"
    exit 1
fi
MAX_PAGES="${EKS_EVENTS_MAX_PAGES:-40}"
case "$MAX_PAGES" in
    ''|*[!0-9]*) aws_report_target_misconfigured "EKS_EVENTS_MAX_PAGES must be a whole number, got '$MAX_PAGES'"; exit 1 ;;
esac

# `date +%s` with no -d/-v flag is portable across GNU and BSD date, so the
# window is plain arithmetic rather than a flag that exists on only one of them.
NOW_EPOCH_S=$(date -u +%s)
START_EPOCH_S=$(( NOW_EPOCH_S - LOOKBACK * 86400 ))
DATETIME=$(jq -rn --argjson e "$NOW_EPOCH_S" '$e | todateiso8601')
WINDOW_START=$(jq -rn --argjson e "$START_EPOCH_S" '$e | todateiso8601')

CLUSTER_FILTER=$(jq -Rcn --arg raw "${EKS_EVENTS_CLUSTER_NAMES:-}" \
    '$raw | split(",") | map(sub("^ +";"") | sub(" +$";"")) | map(select(length > 0))')

EVENT_NAMES="UpdateClusterVersion UpdateNodegroupVersion UpdateNodegroupConfig CreateAddon UpdateAddon DeleteAddon"

# lookup <event-name> -- one paged LookupEvents walk. Paged by hand (--max-items
# 50 plus --starting-token) rather than letting the CLI auto-paginate, because
# LookupEvents allows two requests a second and the sleep below is the only
# place that rate can be held to.
lookup() {
    local event_name="$1" token="" page=0 resp
    while :; do
        if [ -n "$token" ]; then
            resp=$(aws cloudtrail lookup-events \
                --lookup-attributes "AttributeKey=EventName,AttributeValue=$event_name" \
                --start-time "$WINDOW_START" --end-time "$DATETIME" \
                --page-size 50 --max-items 50 --starting-token "$token" --output json 2>"$_ERR")
        else
            resp=$(aws cloudtrail lookup-events \
                --lookup-attributes "AttributeKey=EventName,AttributeValue=$event_name" \
                --start-time "$WINDOW_START" --end-time "$DATETIME" \
                --page-size 50 --max-items 50 --output json 2>"$_ERR")
        fi
        if [ $? -ne 0 ]; then
            record_failure "cloudtrail:LookupEvents" "aws cloudtrail lookup-events ($event_name) failed"
            log_error "Failed to look up $event_name events"
            return
        fi
        printf '%s' "$resp" | jq -c '.Events[]?' >> "$_EVENTS"
        token=$(printf '%s' "$resp" | jq -r '.NextToken // ""')
        [ -z "$token" ] && return
        page=$(( page + 1 ))
        if [ "$page" -ge "$MAX_PAGES" ]; then
            echo "$event_name" >> "$_TRUNCATED"
            : > "$_ERR"
            record_failure "cloudtrail:LookupEvents" "aws cloudtrail lookup-events ($event_name) hit the $MAX_PAGES-page cap; the window is incomplete"
            log_error "Paging for $event_name hit the $MAX_PAGES-page cap; the window is incomplete"
            return
        fi
        sleep 0.5
    done
}

for event_name in $EVENT_NAMES; do
    lookup "$event_name"
done

# CloudTrailEvent is a JSON string, so the fields the claim needs -- which
# cluster, which version, who -- are only reachable through fromjson.
jq -n \
  --arg profile "$PROFILE" --arg region "$REGION" --arg datetime "$DATETIME" \
  --arg account_id "$ACCOUNT_ID" --arg arn "$ARN" --arg window_start "$WINDOW_START" \
  --argjson lookback "$LOOKBACK" --argjson filter "$CLUSTER_FILTER" --arg names "$EVENT_NAMES" \
  --slurpfile events "$_EVENTS" --slurpfile failures "$_API_FAILURES" \
  --rawfile truncated "$_TRUNCATED" '
    def detail: (try (.CloudTrailEvent | fromjson) catch {});
    def principal_of($d):
        ($d.userIdentity // {}) as $u
        | if ($u.sessionContext.sessionIssuer.userName // null) != null
          then "\($u.sessionContext.sessionIssuer.userName)/\(($u.arn // "") | split("/") | last // "")"
          else ($u.userName // ($u.arn // "" | split("/") | last) // null) end
        | if . == null or . == "" or . == "/" then null else (. | sub("/$";"")) end;
    def source_type($d):
        ($d.sourceIPAddress // null)
        | if . == null or . == "" then null
          elif test("\\.amazonaws\\.com$") then "aws-internal"
          else "public" end;
    ($names | split(" ")) as $all_names
    | [$events[] | detail as $d | ($d.requestParameters // {}) as $p | {
        event_id: (.EventId // $d.eventID // null),
        event_time: ($d.eventTime // (.EventTime // null)),
        event_name: (.EventName // $d.eventName // null),
        cluster: ($p.clusterName // $p.name // null),
        nodegroup: ($p.nodegroupName // null),
        addon: ($p.addonName // null),
        requested_version: ($p.version // $p.addonVersion // $p.releaseVersion // null),
        requested_release_version: ($p.releaseVersion // null),
        principal: principal_of($d),
        principal_type: (($d.userIdentity // {}).type // null),
        source_ip_type: source_type($d)
      }] as $rows
    | ($rows | map(select(($filter | length) == 0 or ((.cluster // "") | IN($filter[]))))) as $kept
    | ($truncated | split("\n") | map(select(length > 0)) | unique) as $trunc
    | {
        metadata: {
            profile: $profile, region: $region, datetime: $datetime,
            account_id: $account_id, arn: $arn,
            window_start: $window_start, window_end: $datetime,
            lookback_days: $lookback, cluster_names: $filter,
            partial_failure: ($failures | length > 0), api_failures: $failures
        },
        summary: {
            lookback_days: $lookback,
            window_start: $window_start,
            window_end: $datetime,
            events: ($kept | length),
            events_by_name: (reduce $all_names[] as $n ({}; .[$n] = 0)
                             | reduce $kept[] as $e (.; if .[$e.event_name] == null then . else .[$e.event_name] += 1 end)),
            clusters: ($kept | map(.cluster) | map(select(. != null)) | unique | length),
            filtered_out: (($rows | length) - ($kept | length)),
            truncated_event_names: $trunc
        },
        results: ($kept | sort_by(.event_time) | reverse)
    }' > "$_RENDER" || {
    log_error "Failed to render the evidence JSON"
    report_failure "could not render $OUTPUT_JSON from the collected CloudTrail events" internal_error
    exit 1
}
mv "$_RENDER" "$OUTPUT_JSON"

aws_finish
