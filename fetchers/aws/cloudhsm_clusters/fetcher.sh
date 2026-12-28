#!/bin/bash
# CloudHSM clusters in the region: state, mode, network, backup settings, each HSM, and the latest backups.

set -o pipefail

[ -f .env ] && { set -a; . .env; set +a; }

OUTPUT_DIR="${EVIDENCE_DIR:-./evidence}"
mkdir -p "$OUTPUT_DIR"

source "$(dirname "$0")/../_shared/aws.sh"

# CloudHSM is regional, so the region is in the file name.
_TARGET_ID="$(aws_target_id "$REGION")"
OUTPUT_JSON="$OUTPUT_DIR/aws_cloudhsm_clusters_${_TARGET_ID}.json"
_WORK="$(mktemp -d -t aws_cloudhsm_clusters.XXXXXX)"
_FAILURE_LOG="$_WORK/failures"
_API_FAILURES="$_WORK/api_failures"
_ERR="$_WORK/err"
: > "$_FAILURE_LOG"
: > "$_API_FAILURES"
trap 'rm -rf "$_WORK" "$_AWS_ERR_LOG"' EXIT

# Most backups kept in the evidence for each cluster, newest first. Every
# backup is still counted.
BACKUPS_PER_CLUSTER=10
# Items for each page that the fetcher reads by hand.
PAGE_ITEMS=100

log_info() { printf '%s INFO aws_cloudhsm_clusters %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }
log_error() { printf '%s ERROR aws_cloudhsm_clusters %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }

record_failure() {
    local msg
    echo "$2" >> "$_FAILURE_LOG"
    log_error "$2"
    msg="$(tr '\n\r\t' '   ' < "$_ERR" | tr -s ' ' | cut -c1-500)"
    jq -cn --arg op "$1" --arg type "$(aws_classify_code "$_ERR")" --arg msg "${msg:-$2}" \
        '{operation: $op, type: $type, message: $msg}' >> "$_API_FAILURES"
}

# page_all <out.jsonl> <aws args...> -- every page of a list call, one JSON
# object for each line of <out.jsonl>. Returns 1 when a call fails (its stderr
# is in $_ERR), 2 when a page is not a JSON object, 3 when AWS repeats a token.
page_all() {
    local out="$1" token="" next; shift
    : > "$out"
    while :; do
        if [ -n "$token" ]; then
            aws "$@" --max-items "$PAGE_ITEMS" --starting-token "$token" --output json > "$_WORK/page.json" 2>"$_ERR" || return 1
        else
            aws "$@" --max-items "$PAGE_ITEMS" --output json > "$_WORK/page.json" 2>"$_ERR" || return 1
        fi
        jq -e 'type == "object"' "$_WORK/page.json" >/dev/null 2>&1 || return 2
        jq -c . "$_WORK/page.json" >> "$out"
        next=$(jq -r '.NextToken // empty' "$_WORK/page.json")
        [ -n "$next" ] && [ "$next" = "$token" ] && return 3
        token="$next"
        [ -z "$token" ] && return 0
    done
}

# page_failure <rc> <operation> <label> -- records why page_all stopped.
page_failure() {
    case "$1" in
        2) : > "$_ERR"; record_failure "$2" "$3 returned a page that is not a JSON object" ;;
        3) : > "$_ERR"; record_failure "$2" "$3 returned the same page token twice" ;;
        *) record_failure "$2" "$3 failed" ;;
    esac
}

if ! CALLER_IDENTITY=$(aws sts get-caller-identity --output json 2>"$_ERR"); then
    record_failure "sts:GetCallerIdentity" "aws sts get-caller-identity failed"
    CALLER_IDENTITY='{"Account":"unknown","Arn":"unknown"}'
fi
ACCOUNT_ID=$(echo "$CALLER_IDENTITY" | jq -r '.Account // "unknown"')
ARN=$(echo "$CALLER_IDENTITY" | jq -r '.Arn // "unknown"')
DATETIME=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

# service_status: available (clusters read), unsupported (CloudHSM has no
# endpoint in this region) or read_failed.
SERVICE_STATUS=available
SERVICE_DETAIL=""
echo null > "$_WORK/clusters.json"
echo null > "$_WORK/backups.json"

# not_offered_in <region> -- true when AWS's published availability (a public
# SSM parameter, as aws_discovery_beta reads it) does not list <region> for
# CloudHSM. False when the list names it or could not be read. AWS does not
# document whether the service is listed as cloudhsmv2 or cloudhsm, so both
# lists are read, and a region in either one is offered.
not_offered_in() {
    local name regions read_any=false
    for name in cloudhsmv2 cloudhsm; do
        regions=$(aws ssm get-parameters-by-path --path "/aws/service/global-infrastructure/services/$name/regions" \
            --query 'Parameters[].Value' --output json 2>/dev/null) || continue
        printf '%s' "$regions" | jq -e 'type == "array" and length > 0' >/dev/null 2>&1 || continue
        read_any=true
        printf '%s' "$regions" | jq -e --arg r "$1" 'index($r) != null' >/dev/null 2>&1 && return 1
    done
    [ "$read_any" = true ]
}

cp "$_AWS_ERR_LOG" "$_WORK/err_log"
page_all "$_WORK/cluster_pages.jsonl" cloudhsmv2 describe-clusters
rc=$?
cp "$_AWS_ERR_LOG" "$_WORK/err_log_after"
# Where AWS does not offer CloudHSM, the CLI cannot connect to the cloudhsmv2
# endpoint. A network failure gives the same text, so the published
# availability decides. A connect timeout is not matched: it stays a failure.
NO_ENDPOINT_REGION=""
if [ $rc -eq 1 ] && [ ! -s "$_WORK/cluster_pages.jsonl" ] && grep -q 'Could not connect to the endpoint URL' "$_ERR"; then
    # The standard, FIPS (cloudhsmv2-fips) and dual-stack (api.aws) endpoints.
    NO_ENDPOINT_REGION=$(sed -nE 's#.*https://cloudhsmv2(-fips)?\.([a-z0-9-]+)\.(amazonaws\.com|api\.aws).*#\2#p' "$_ERR" | head -1)
fi
if [ -n "$NO_ENDPOINT_REGION" ] && cp "$_ERR" "$_WORK/describe_err" && not_offered_in "$NO_ENDPOINT_REGION"; then
    SERVICE_STATUS=unsupported
    SERVICE_DETAIL="$(tr '\n\r\t' '   ' < "$_WORK/describe_err" | tr -s ' ' | sed 's/^ *//;s/ *$//' | cut -c1-500)"
    echo '[]' > "$_WORK/clusters.json"
    # Out of the shared error log too, or it would be the cause of another failure.
    cp "$_WORK/err_log" "$_AWS_ERR_LOG"
    log_info "AWS does not offer CloudHSM in $NO_ENDPOINT_REGION; recording it as unsupported"
elif [ $rc -ne 0 ]; then
    SERVICE_STATUS=read_failed
    # The availability lookup is not the cause, so its errors leave the shared log.
    [ -s "$_WORK/describe_err" ] && cp "$_WORK/describe_err" "$_ERR"
    cp "$_WORK/err_log_after" "$_AWS_ERR_LOG"
    page_failure "$rc" "cloudhsm:DescribeClusters" "aws cloudhsmv2 describe-clusters"
else
    # The certificates and the PRECO password never leave this filter.
    if ! jq -cs '[.[].Clusters[]? | {
            cluster_id: .ClusterId,
            state: .State,
            state_message: .StateMessage,
            hsm_type: .HsmType,
            mode: .Mode,
            vpc_id: .VpcId,
            subnet_mapping: .SubnetMapping,
            security_group: .SecurityGroup,
            network_type: .NetworkType,
            create_timestamp: .CreateTimestamp,
            backup_policy: .BackupPolicy,
            backup_retention_policy: (.BackupRetentionPolicy
                | if . == null then null else {type: .Type, value: .Value} end),
            source_backup_id: .SourceBackupId,
            certificates_present: ((.Certificates // {}) as $c | {
                cluster_csr: (($c.ClusterCsr // "") != ""),
                hsm_certificate: (($c.HsmCertificate // "") != ""),
                aws_hardware_certificate: (($c.AwsHardwareCertificate // "") != ""),
                manufacturer_hardware_certificate: (($c.ManufacturerHardwareCertificate // "") != ""),
                cluster_certificate: (($c.ClusterCertificate // "") != "")}),
            hsms: [.Hsms[]? | {
                hsm_id: .HsmId,
                availability_zone: .AvailabilityZone,
                subnet_id: .SubnetId,
                eni_id: .EniId,
                eni_ip: .EniIp,
                eni_ipv6: .EniIpV6,
                state: .State,
                state_message: .StateMessage}],
            # Only a working HSM counts for the zones, so a cluster with one
            # working HSM never reads as spread across zones.
            hsm_availability_zones: ([.Hsms[]? | select(.State == "ACTIVE") | .AvailabilityZone
                | select(. != null)] | unique)
        }] | sort_by(.cluster_id)' "$_WORK/cluster_pages.jsonl" > "$_WORK/clusters.json" 2>/dev/null; then
        SERVICE_STATUS=read_failed
        echo null > "$_WORK/clusters.json"
        : > "$_ERR"
        record_failure "cloudhsm:DescribeClusters" "the aws cloudhsmv2 describe-clusters answer could not be read"
    fi
fi

# One call for the backups of every cluster, not one for each cluster.
if [ "$SERVICE_STATUS" = available ] && [ "$(jq 'length' "$_WORK/clusters.json")" -gt 0 ]; then
    # A region holds few clusters, so the filter is short enough for argv.
    filters=$(jq -c '{clusterIds: [.[].cluster_id]}' "$_WORK/clusters.json")
    page_all "$_WORK/backup_pages.jsonl" cloudhsmv2 describe-backups --filters "$filters"
    rc=$?
    if [ $rc -ne 0 ]; then
        page_failure "$rc" "cloudhsm:DescribeBackups" "aws cloudhsmv2 describe-backups"
    elif ! jq -cs '[.[].Backups[]? | {
            cluster_id: .ClusterId,
            backup_id: .BackupId,
            backup_state: .BackupState,
            create_timestamp: .CreateTimestamp,
            never_expires: .NeverExpires,
            delete_timestamp: .DeleteTimestamp}]' "$_WORK/backup_pages.jsonl" > "$_WORK/backups.json" 2>/dev/null; then
        echo null > "$_WORK/backups.json"
        : > "$_ERR"
        record_failure "cloudhsm:DescribeBackups" "the aws cloudhsmv2 describe-backups answer could not be read"
    fi
fi

# The CLI prints times as ISO 8601 with the local offset (CLI v2) or as epoch
# seconds, so the newest-first sort reads them as instants, not as text.
if ! jq -n \
  --arg profile "$PROFILE" --arg region "$REGION" --arg datetime "$DATETIME" \
  --arg account_id "$ACCOUNT_ID" --arg arn "$ARN" \
  --arg status "$SERVICE_STATUS" --arg detail "$SERVICE_DETAIL" \
  --argjson limit "$BACKUPS_PER_CLUSTER" \
  --slurpfile clusters "$_WORK/clusters.json" --slurpfile backups "$_WORK/backups.json" \
  --slurpfile failures "$_API_FAILURES" '
    def epoch:
      if type == "number" then .
      elif type == "string" then
        (capture("^(?<d>[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(\\.[0-9]+)?(?<z>Z|[+-][0-9]{2}:?[0-9]{2})?$") // null) as $m
        | if $m == null then null
          else ($m.d + "Z" | fromdateiso8601)
             - (($m.z // "Z") | sub(":"; "") | if . == "Z" then 0
                else ((.[1:3] | tonumber) * 3600 + (.[3:5] | tonumber) * 60) * (if .[0:1] == "-" then -1 else 1 end) end)
          end
      else null end;
    $clusters[0] as $c
    | $backups[0] as $b
    | (if $c == null then null else [$c[] | .cluster_id as $id | . + {
        backups: (if $b == null then null else
            [$b[] | select(.cluster_id == $id) | del(.cluster_id)] as $mine
            | {total: ($mine | length),
               ready: ([$mine[] | select(.backup_state == "READY")] | length),
               latest: ($mine | sort_by([(.create_timestamp | epoch) // -1, .backup_id]) | reverse | .[:$limit])}
          end)}] end) as $results
    | {
        metadata: {
            profile: $profile, region: $region, datetime: $datetime,
            account_id: $account_id, arn: $arn,
            partial_failure: ($failures | length > 0), api_failures: $failures
        },
        service_status: $status,
        service_status_detail: (if $detail == "" then null else $detail end),
        backups_per_cluster_limit: $limit,
        summary: {
            clusters: (if $results == null then null else ($results | length) end),
            hsms: (if $results == null then null else ([$results[].hsms | length] | add // 0) end),
            clusters_with_hsms_in_multiple_azs: (if $results == null then null
                else ([$results[] | select((.hsm_availability_zones | length) >= 2)] | length) end)
        },
        results: $results
    }' > "$_WORK/out.json"; then
    aws_report_render_failed "could not build $OUTPUT_JSON from the CloudHSM answers"
    exit 1
fi
mv "$_WORK/out.json" "$OUTPUT_JSON"

aws_finish
