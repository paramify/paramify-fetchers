#!/bin/bash
#
# AWS — CloudWatch detections on the CloudTrail log groups
#
# The log groups that CloudTrail trails deliver to, each group's metric filters, the
# CloudWatch alarms on those filters' metrics and the anomaly detectors that cover the groups.
#
# Output: $EVIDENCE_DIR/aws_cloudwatch_detections_<profile>.json
# Optional env (else the AWS CLI ambient identity/region): AWS_PROFILE, AWS_DEFAULT_REGION
# Optional config: CLOUDWATCH_DETECTIONS_EXTRA_LOG_GROUPS
# Required tools: aws, jq

set -o pipefail

[ -f .env ] && { set -a; . .env; set +a; }

OUTPUT_DIR="${EVIDENCE_DIR:-./evidence}"
mkdir -p "$OUTPUT_DIR"

source "$(dirname "$0")/../_shared/aws.sh"

# No region in the id: list-trails returns the trails of every region, and each log
# group is read in its own region, so one file per profile covers the account.
_TARGET_ID="$(aws_target_id)"
OUTPUT_JSON="$OUTPUT_DIR/aws_cloudwatch_detections_${_TARGET_ID}.json"
_TMP="$(mktemp -d -t aws_cw_detections.XXXXXX)"
_FAILURE_LOG="$_TMP/failures"
_API_FAILURES="$_TMP/api_failures"
_ERR="$_TMP/err"
for f in failures api_failures err trail_list trails.jsonl groups.jsonl regions alarms.jsonl detectors.jsonl \
         alarm_failed_regions detector_failed_regions; do
    : > "$_TMP/$f"
done
trap 'rm -rf "$_TMP" "$_AWS_ERR_LOG"' EXIT

PAGE_SIZE=50

log_info() { printf '%s INFO aws_cloudwatch_detections %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }
log_error() { printf '%s ERROR aws_cloudwatch_detections %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }

# record_failure <operation> <label> -- log a failed call for aws_finish, and for
# metadata.api_failures with the error text the call left in $_ERR.
record_failure() {
    local msg
    echo "$2" >> "$_FAILURE_LOG"
    log_error "$2"
    msg="$(tr '\n\r\t' '   ' < "$_ERR" | tr -s ' ' | cut -c1-500)"
    jq -cn --arg op "$1" --arg type "$(aws_classify_code "$_ERR")" --arg msg "${msg:-$2}" \
        '{operation: $op, type: $type, message: $msg}' >> "$_API_FAILURES"
}

# paged <out> <aws args...> -- every page of a list call, one JSON object per line in
# <out>. Paged by hand (--max-items plus --starting-token) so each page is checked.
# Returns 1, with the reason in $_ERR, when a page fails.
paged() {
    local out="$1" token="" next
    shift
    : > "$out"
    while :; do
        if [ -n "$token" ]; then
            aws "$@" --max-items "$PAGE_SIZE" --starting-token "$token" --output json > "$_TMP/page" 2>"$_ERR" || return 1
        else
            aws "$@" --max-items "$PAGE_SIZE" --output json > "$_TMP/page" 2>"$_ERR" || return 1
        fi
        if ! jq -ce 'select(type == "object")' "$_TMP/page" >> "$out" 2>/dev/null; then
            echo "the response was not a JSON object" > "$_ERR"
            return 1
        fi
        next=$(jq -r '.NextToken // empty' "$_TMP/page")
        if [ -n "$next" ] && [ "$next" = "$token" ]; then
            echo "the same page token came back twice" > "$_ERR"
            return 1
        fi
        token="$next"
        [ -z "$token" ] && return 0
    done
}

EXTRA_LOG_GROUPS=$(jq -Rcn --arg raw "${CLOUDWATCH_DETECTIONS_EXTRA_LOG_GROUPS:-}" \
    '$raw | split(",") | map(sub("^ +";"") | sub(" +$";"")) | map(select(length > 0))')

# An extra log group must be an ARN. The ARN gives the region and the account, so the
# evidence does not depend on the target's region, and one file per profile stays true.
if printf '%s' "$EXTRA_LOG_GROUPS" | jq -e 'any(.[]; startswith("arn:") | not)' >/dev/null; then
    log_error "extra_log_groups names a log group without its ARN"
    aws_report_target_misconfigured "extra_log_groups names a log group without its ARN; give each log group as an ARN"
    exit 1
fi

if ! CALLER_IDENTITY=$(aws sts get-caller-identity --output json 2>"$_ERR"); then
    record_failure "sts:GetCallerIdentity" "aws sts get-caller-identity failed"
    CALLER_IDENTITY='{"Account":"unknown","Arn":"unknown"}'
fi
ACCOUNT_ID=$(echo "$CALLER_IDENTITY" | jq -r '.Account // "unknown"')
ARN=$(echo "$CALLER_IDENTITY" | jq -r '.Arn // "unknown"')
DATETIME=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

# Trails. list-trails returns the trails of every region; get-trail by ARN reads a
# trail from any region, and from a member account for an organization trail.
TRAILS_LISTED=true
if paged "$_TMP/trail_list" cloudtrail list-trails; then
    jq -c '.Trails[]? | select(.TrailARN != null)' "$_TMP/trail_list" > "$_TMP/listed_trails"
    while read -r listed; do
        trail_arn=$(printf '%s' "$listed" | jq -r '.TrailARN')
        if aws cloudtrail get-trail --name "$trail_arn" --output json > "$_TMP/trail" 2>"$_ERR" \
           && jq -ce '.Trail | select(type == "object")' "$_TMP/trail" >> "$_TMP/trails.jsonl" 2>/dev/null; then
            :
        else
            record_failure "cloudtrail:GetTrail" "aws cloudtrail get-trail ($trail_arn) failed"
            printf '%s' "$listed" | jq -c '. + {_unread: true}' >> "$_TMP/trails.jsonl"
        fi
    done < "$_TMP/listed_trails"
else
    record_failure "cloudtrail:ListTrails" "aws cloudtrail list-trails failed"
    TRAILS_LISTED=false
fi

# One record per log group, from the trails and from extra_log_groups. A group is keyed
# by region, account and name, so two trails that deliver to one group give one record,
# and an organization trail's group never hides a local group with the same name.
jq -cn --slurpfile trails "$_TMP/trails.jsonl" --argjson extras "$EXTRA_LOG_GROUPS" '
    def parse: capture("^arn:[^:]+:logs:(?<region>[^:]+):(?<account>[^:]*):log-group:(?<name>.+?)(:\\*)?$");
    def from_arn($arn): ([$arn | parse] | first) as $p
        | if $p == null then {log_group_name: null, log_group_arn: $arn, region: null, account_id: null}
          else {log_group_name: $p.name, log_group_arn: ($arn | sub(":\\*$"; "")),
                region: $p.region, account_id: $p.account} end;
    [ ($trails[] | select((._unread | not) and ((.CloudWatchLogsLogGroupArn // "") != ""))
        | from_arn(.CloudWatchLogsLogGroupArn) + {trail: .TrailARN, extra: false}),
      ($extras[] | from_arn(.) + {trail: null, extra: true}) ]
    | group_by(if .log_group_name == null then [.log_group_arn] else [.region, .account_id, .log_group_name] end)
    | .[] | {
        log_group_name: .[0].log_group_name,
        log_group_arn: (map(.log_group_arn // empty) | first // null),
        region: .[0].region,
        account_id: .[0].account_id,
        delivered_by_trails: (map(.trail // empty) | unique),
        from_config: any(.[]; .extra)
    }' > "$_TMP/groups_in.jsonl" || {
    aws_report_render_failed "could not list the log groups from the trails"
    exit 1
}

while read -r group; do
    name=$(printf '%s' "$group" | jq -r '.log_group_name // empty')
    region=$(printf '%s' "$group" | jq -r '.region // empty')
    account=$(printf '%s' "$group" | jq -r '.account_id // empty')
    : > "$_TMP/filter_pages"
    if [ -z "$name" ] || [ -z "$region" ]; then
        printf 'not a log group ARN: %s\n' "$(printf '%s' "$group" | jq -r '.log_group_arn')" > "$_ERR"
        record_failure "logs:DescribeMetricFilters" "the log group ARN could not be read"
        status=failed
    elif [ "$ACCOUNT_ID" != "unknown" ] && [ "$account" != "unknown" ] && [ "$account" != "$ACCOUNT_ID" ]; then
        # An organization trail seen from a member account delivers to the management
        # account's log group, which this identity cannot read.
        status=other_account
    elif paged "$_TMP/filter_pages" logs describe-metric-filters --log-group-name "$name" --region "$region"; then
        status=read
        echo "$region" >> "$_TMP/regions"
    elif grep -q 'ResourceNotFoundException' "$_ERR"; then
        status=not_found
    else
        record_failure "logs:DescribeMetricFilters" "aws logs describe-metric-filters ($name, $region) failed"
        status=failed
        echo "$region" >> "$_TMP/regions"
    fi
    printf '%s' "$group" | jq -c --arg status "$status" --slurpfile pages "$_TMP/filter_pages" '. + {
        status: $status,
        metric_filters: (
            if $status == "read" then [$pages[].metricFilters[]? | {
                filter_name: .filterName,
                filter_pattern: .filterPattern,
                metric_transformations: [.metricTransformations[]? | {
                    metric_namespace: .metricNamespace,
                    metric_name: .metricName,
                    metric_value: .metricValue,
                    default_value: .defaultValue,
                    unit: .unit,
                    dimensions: .dimensions
                }]
            }] | sort_by(.filter_name)
            elif $status == "not_found" then []
            else null end)
    }' >> "$_TMP/groups.jsonl"
done < "$_TMP/groups_in.jsonl"

# Alarms and anomaly detectors are regional: read each in the region of the log groups.
sort -u "$_TMP/regions" > "$_TMP/region_list"
while read -r region; do
    [ -z "$region" ] && continue
    if paged "$_TMP/alarm_pages" cloudwatch describe-alarms --alarm-types MetricAlarm CompositeAlarm --region "$region"; then
        jq -c --arg r "$region" '
            (.MetricAlarms[]? | . + {_type: "MetricAlarm"}),
            (.CompositeAlarms[]? | . + {_type: "CompositeAlarm"}) | . + {_region: $r}' \
            "$_TMP/alarm_pages" >> "$_TMP/alarms.jsonl"
    else
        record_failure "cloudwatch:DescribeAlarms" "aws cloudwatch describe-alarms ($region) failed"
        echo "$region" >> "$_TMP/alarm_failed_regions"
    fi
    if paged "$_TMP/detector_pages" logs list-log-anomaly-detectors --region "$region"; then
        jq -c --arg r "$region" '.anomalyDetectors[]? | . + {_region: $r}' \
            "$_TMP/detector_pages" >> "$_TMP/detectors.jsonl"
    else
        record_failure "logs:ListLogAnomalyDetectors" "aws logs list-log-anomaly-detectors ($region) failed"
        echo "$region" >> "$_TMP/detector_failed_regions"
    fi
done < "$_TMP/region_list"

if ! jq -n \
  --arg profile "$PROFILE" --arg region "$REGION" --arg datetime "$DATETIME" \
  --arg account_id "$ACCOUNT_ID" --arg arn "$ARN" \
  --argjson listed "$TRAILS_LISTED" --argjson extras "$EXTRA_LOG_GROUPS" \
  --slurpfile trails "$_TMP/trails.jsonl" \
  --slurpfile groups "$_TMP/groups.jsonl" \
  --slurpfile alarms "$_TMP/alarms.jsonl" \
  --slurpfile detectors "$_TMP/detectors.jsonl" \
  --rawfile alarm_failed "$_TMP/alarm_failed_regions" \
  --rawfile detector_failed "$_TMP/detector_failed_regions" \
  --slurpfile failures "$_API_FAILURES" '
    def lines: split("\n") | map(select(length > 0));
    def key: capture("^arn:[^:]+:logs:(?<region>[^:]+):(?<account>[^:]*):log-group:(?<name>.+?)(:\\*)?$")
        | "\(.region)|\(.account)|\(.name)";
    def group_key: "\(.region)|\(.account_id)|\(.log_group_name)";
    def alarm_metrics: [{ns: .Namespace, name: .MetricName}, (.Metrics[]?.MetricStat.Metric? | {ns: .Namespace, name: .MetricName})]
        | map(select(.name != null));
    # A quoted alarm name runs to the closing quote, so it can hold spaces and parentheses.
    def rule_refs: [(.AlarmRule // "")
        | scan("(?:ALARM|OK|INSUFFICIENT_DATA)\\s*\\(\\s*(?:\"([^\"]*)\"|([^\\s()\"]+))\\s*\\)")
        | .[0] // .[1]];
    def actions: {
        actions_enabled: .ActionsEnabled,
        alarm_actions: (.AlarmActions // []),
        ok_actions: (.OKActions // []),
        insufficient_data_actions: (.InsufficientDataActions // [])
    };
    ($alarm_failed | lines) as $alarm_failed
    | ($detector_failed | lines) as $detector_failed
    | [$trails[] | {
        trail_name: .Name,
        trail_arn: .TrailARN,
        home_region: .HomeRegion,
        read: (._unread | not),
        delivers_to_cloudwatch_logs: (if ._unread then null else ((.CloudWatchLogsLogGroupArn // "") != "") end),
        cloudwatch_logs_log_group_arn: (if (.CloudWatchLogsLogGroupArn // "") == "" then null else .CloudWatchLogsLogGroupArn end),
        cloudwatch_logs_role_arn: (if (.CloudWatchLogsRoleArn // "") == "" then null else .CloudWatchLogsRoleArn end),
        is_multi_region: (if ._unread then null else (.IsMultiRegionTrail // false) end),
        is_organization_trail: (if ._unread then null else (.IsOrganizationTrail // false) end)
      }] as $trail_records
    | ($listed and all($trail_records[]; .read)) as $trails_complete
    # A group in another account is not read, so the counts that need its filters or its
    # detectors are null, as for a failed group.
    | ($trails_complete and all($groups[]; .status == "read" or .status == "not_found")) as $filters_complete
    | ($alarm_failed | length == 0) as $alarms_complete
    | ($trails_complete and ($detector_failed | length == 0)
        and all($groups[]; .status != "other_account" and .region != null)) as $detectors_complete
    | [$groups[] | select(.status == "read") | . as $g | .metric_filters[] | {
        region: $g.region, account_id: $g.account_id, log_group_name: $g.log_group_name, filter_name,
        metrics: [.metric_transformations[] | {ns: .metric_namespace, name: .metric_name}]
      }] as $filters
    | [$alarms[] | select(._type == "MetricAlarm") | . as $a | alarm_metrics as $m
        | [$filters[] | select(.region == $a._region and any(.metrics[]; . as $fm | any($m[]; . == $fm)))
            | {log_group_name, account_id, filter_name}] as $hits
        | select($hits | length > 0)
        | {
            alarm_name: .AlarmName, alarm_arn: .AlarmArn, alarm_type: "MetricAlarm", region: ._region,
            state_value: .StateValue, state_updated_timestamp: .StateUpdatedTimestamp,
            metric_namespace: .Namespace, metric_name: .MetricName, dimensions: (.Dimensions // []),
            metrics: (.Metrics // []),
            statistic: (.Statistic // .ExtendedStatistic), period: .Period,
            evaluation_periods: .EvaluationPeriods, datapoints_to_alarm: .DatapointsToAlarm,
            threshold: .Threshold, threshold_metric_id: .ThresholdMetricId,
            comparison_operator: .ComparisonOperator, treat_missing_data: .TreatMissingData
          } + actions + {matched_metric_filters: $hits}] as $metric_alarms
    | [$alarms[] | select(._type == "CompositeAlarm") | . as $c | rule_refs as $refs
        | [$metric_alarms[] | select(.region == $c._region
              and (.alarm_name as $n | .alarm_arn as $an | any($refs[]; . == $n or . == $an))) | .alarm_name] as $hits
        | select($hits | length > 0)
        | {
            alarm_name: .AlarmName, alarm_arn: .AlarmArn, alarm_type: "CompositeAlarm", region: ._region,
            state_value: .StateValue, state_updated_timestamp: .StateUpdatedTimestamp,
            alarm_rule: .AlarmRule
          } + actions + {matched_alarms: $hits}] as $composite_alarms
    | ($metric_alarms + $composite_alarms | sort_by(.region, .alarm_name)) as $matched_alarms
    | [$detectors[] | . as $d | [.logGroupArnList[]? | key] as $keys
        | [$groups[] | select(.region == $d._region and .status != "other_account"
            and (group_key as $gk | any($keys[]; . == $gk)))] as $covered
        | select($covered | length > 0)
        | {
            detector_name: .detectorName, detector_arn: .anomalyDetectorArn, region: ._region,
            status: .anomalyDetectorStatus, evaluation_frequency: .evaluationFrequency,
            filter_pattern: .filterPattern, anomaly_visibility_time_days: .anomalyVisibilityTime,
            log_group_arns: (.logGroupArnList // []), covered_log_groups: [$covered[].log_group_name],
            _covered: [$covered[] | group_key]
          }] as $matched_detectors
    | [$groups[] | . as $g | group_key as $gk | . + {
        metric_filters: (if .metric_filters == null then null else [.metric_filters[] | . as $f | . + {
            alarm_names: (if any($alarm_failed[]; . == $g.region) then null else
                [$metric_alarms[] | select(.region == $g.region and any(.matched_metric_filters[];
                    .log_group_name == $g.log_group_name and .account_id == $g.account_id
                    and .filter_name == $f.filter_name)) | .alarm_name] end)
        }] end),
        anomaly_detector_names: (
            if .status == "other_account" or .region == null then null
            elif .status == "not_found" then []
            elif any($detector_failed[]; . == $g.region) then null
            else [$matched_detectors[] | select(any(._covered[]; . == $gk)) | .detector_name] end)
      }] as $group_records
    | [$group_records[] | . as $g | (.metric_filters // [])[] | select(.alarm_names == [])
        | {log_group_name: $g.log_group_name, region: $g.region, filter_name}] as $without_alarm
    | {
        metadata: {
            profile: $profile, region: $region, datetime: $datetime, account_id: $account_id, arn: $arn,
            extra_log_groups: $extras,
            partial_failure: ($failures | length > 0), api_failures: $failures
        },
        summary: {
            trails: (if $trails_complete then ($trail_records | length) else null end),
            trails_delivering_to_cloudwatch_logs:
                (if $trails_complete then ([$trail_records[] | select(.delivers_to_cloudwatch_logs)] | length) else null end),
            trails_without_cloudwatch_logs:
                (if $trails_complete then ([$trail_records[] | select(.delivers_to_cloudwatch_logs | not)] | length) else null end),
            log_groups: (if $trails_complete then ($group_records | length) else null end),
            log_groups_not_found: (if $trails_complete then ([$group_records[] | select(.status == "not_found")] | length) else null end),
            log_groups_in_other_account:
                (if $trails_complete then ([$group_records[] | select(.status == "other_account")] | length) else null end),
            metric_filters: (if $filters_complete then ($filters | length) else null end),
            metric_filters_with_alarm: (if $filters_complete and $alarms_complete
                then ([$group_records[].metric_filters[]? | select(.alarm_names | length > 0)] | length) else null end),
            metric_filters_without_alarm: (if $filters_complete and $alarms_complete then ($without_alarm | length) else null end),
            alarms: (if $filters_complete and $alarms_complete then ($matched_alarms | length) else null end),
            alarms_with_actions: (if $filters_complete and $alarms_complete
                then ([$matched_alarms[] | select(.actions_enabled == true and (.alarm_actions | length > 0))] | length)
                else null end),
            anomaly_detectors: (if $detectors_complete then ($matched_detectors | length) else null end)
        },
        # Each list uses the same check as its summary count. results.trails needs only
        # list-trails: a trail that get-trail could not read is in it with read false.
        results: {
            trails: (if $listed then ($trail_records | sort_by(.trail_arn)) else null end),
            trails_without_cloudwatch_logs: (if $trails_complete then [$trail_records[]
                | select(.delivers_to_cloudwatch_logs == false)
                | {trail_name, trail_arn, home_region}] | sort_by(.trail_arn) else null end),
            log_groups: (if $trails_complete then ($group_records | sort_by(.region, .log_group_name, .account_id))
                else null end),
            alarms: (if $filters_complete and $alarms_complete then $matched_alarms else null end),
            anomaly_detectors: (if $detectors_complete
                then ($matched_detectors | map(del(._covered)) | sort_by(.region, .detector_name)) else null end),
            metric_filters_without_alarm: (if $filters_complete and $alarms_complete then $without_alarm else null end)
        }
    }' > "$_TMP/out.json"; then
    log_error "Failed to render the evidence JSON"
    aws_report_render_failed "could not render $OUTPUT_JSON from the collected CloudWatch responses"
    exit 1
fi
mv "$_TMP/out.json" "$OUTPUT_JSON"

aws_finish
