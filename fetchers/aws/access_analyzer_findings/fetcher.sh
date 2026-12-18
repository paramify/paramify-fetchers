#!/bin/bash
# KSI-IAM-ELP: IAM Access Analyzer analyzers and their active findings.
# Lists every analyzer, whatever its type. For each ACTIVE external-access
# analyzer it reads the active external-access findings, and for each ACTIVE
# unused-access analyzer the active unused-access findings (roles, access keys,
# passwords, permissions) and the configured unused-access age.
# No analyzers or no active findings is valid evidence (not a failure).
# Output: $EVIDENCE_DIR/aws_access_analyzer_findings_<target>.json
# Optional env (else the CLI's ambient identity/region): AWS_PROFILE, AWS_DEFAULT_REGION
# Required tools: aws, jq

set -o pipefail

[ -f .env ] && { set -a; . .env; set +a; }

OUTPUT_DIR="${EVIDENCE_DIR:-./evidence}"
mkdir -p "$OUTPUT_DIR"

# Identity/region come from the AWS CLI credential chain. A manifest target may
# set AWS_PROFILE/AWS_DEFAULT_REGION (multi-account / multi-region fanout); when
# unset, the CLI uses the ambient identity/region. The helper sets PROFILE/REGION
# (for metadata) and provides aws_target_id (for the output filename).
source "$(dirname "$0")/../_shared/aws.sh"

# Per-target output filename (profile+region) so multi-target runs don't overwrite.
_TARGET_ID="$(aws_target_id "$REGION")"
OUTPUT_JSON="$OUTPUT_DIR/aws_access_analyzer_findings_${_TARGET_ID}.json"
_FETCHER_TMP_JSON="$(mktemp -t aws_access_analyzer_findings.XXXXXX.json)"
_FAILURE_LOG="$(mktemp -t aws_access_analyzer_findings_fail.XXXXXX)"
_ANALYZER_STREAM="$(mktemp -t aws_access_analyzer_findings_stream.XXXXXX.json)"
trap 'rm -f "$_FETCHER_TMP_JSON" "$_FAILURE_LOG" "$_AWS_ERR_LOG" "$_ANALYZER_STREAM"' EXIT

log_info() { printf '%s INFO aws_access_analyzer_findings %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }
log_error() { printf '%s ERROR aws_access_analyzer_findings %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }

CALLER_IDENTITY=$(aws sts get-caller-identity --output json 2>/dev/null)
if [ $? -ne 0 ]; then
    echo "aws sts get-caller-identity failed" >> "$_FAILURE_LOG"
    CALLER_IDENTITY='{"Account":"unknown","Arn":"unknown"}'
fi
ACCOUNT_ID=$(echo "$CALLER_IDENTITY" | jq -r '.Account // "unknown"')
ARN=$(echo "$CALLER_IDENTITY" | jq -r '.Arn // "unknown"')
DATETIME=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

jq -n \
  --arg profile "$PROFILE" --arg region "$REGION" --arg datetime "$DATETIME" \
  --arg account_id "$ACCOUNT_ID" --arg arn "$ARN" \
  '{"metadata": {"profile": $profile, "region": $region, "datetime": $datetime, "account_id": $account_id, "arn": $arn}, "results": []}' \
  > "$OUTPUT_JSON"

# --- per-script data collection (ported from upstream accessanalyzer_service) ---

# List analyzers. No analyzers is valid evidence (Access Analyzer not enabled in
# this region), not a failure.
analyzers=$(aws accessanalyzer list-analyzers \
    --query 'analyzers[*].{arn:arn,name:name,status:status,type:type}' \
    --output json 2>/dev/null)
list_exit=$?
if [ $list_exit -ne 0 ]; then
    echo "aws accessanalyzer list-analyzers failed (exit=$list_exit)" >> "$_FAILURE_LOG"
    analyzers='[]'
fi
# Tells "no unused-access analyzer" from "the analyzers could not be listed".
analyzers_read=false
[ $list_exit -eq 0 ] && echo "$analyzers" | jq -e 'type == "array"' >/dev/null 2>&1 && analyzers_read=true
if [ -z "$analyzers" ] || ! echo "$analyzers" | jq . >/dev/null 2>&1; then
    analyzers='[]'
fi

if [ "$(echo "$analyzers" | jq 'length')" -eq 0 ]; then
    log_info "No Access Analyzer analyzers found in ${REGION:-ambient region}"
fi

# unused_access_json <analyzer-name> <analyzer-arn> <status> -- the unused-access
# fields of one analyzer. A field that could not be read is null.
unused_access_json() {
    local name="$1" arn="$2" status="$3" config findings ec

    # list-analyzers leaves the configuration out; only get-analyzer returns it.
    config=$(aws accessanalyzer get-analyzer --analyzer-name "$name" \
        --query 'analyzer.configuration.unusedAccess' --output json 2>/dev/null)
    ec=$?
    if [ $ec -ne 0 ] || ! printf '%s' "$config" | jq -e 'type == "object"' >/dev/null 2>&1; then
        echo "aws accessanalyzer get-analyzer ($arn) failed (exit=$ec)" >> "$_FAILURE_LOG"
        config='null'
    fi

    findings='null'
    if [ "$status" = "ACTIVE" ]; then
        findings=$(aws accessanalyzer list-findings-v2 \
            --analyzer-arn "$arn" \
            --filter '{"status":{"eq":["ACTIVE"]}}' \
            --query 'findings[*].{id:id,findingType:findingType,status:status,resource:resource,resourceType:resourceType,resourceOwnerAccount:resourceOwnerAccount,createdAt:createdAt,updatedAt:updatedAt,analyzedAt:analyzedAt,error:error}' \
            --output json 2>/dev/null)
        ec=$?
        if [ $ec -ne 0 ] || ! printf '%s' "$findings" | jq -e 'type == "array"' >/dev/null 2>&1; then
            echo "aws accessanalyzer list-findings-v2 ($arn) failed (exit=$ec)" >> "$_FAILURE_LOG"
            findings='null'
        fi
    fi

    printf '%s\n%s\n' "$config" "$findings" | jq -sc '
        .[0] as $config | .[1] as $findings
        | {
            unused_access_age_days: $config.unusedAccessAge,
            unused_access_exclusions: (if $config == null then null else ($config.analysisRule.exclusions // []) end),
            unused_access_finding_counts: (if $findings == null then null else
                reduce $findings[] as $f (
                    {UnusedIAMRole: 0, UnusedIAMUserAccessKey: 0, UnusedIAMUserPassword: 0, UnusedPermission: 0};
                    .[$f.findingType // "unknown"] += 1)
            end),
            unused_access_findings: $findings
        }'
}

# For each analyzer, attach its active findings (only ACTIVE analyzers can be
# queried for findings; upstream skips non-ACTIVE analyzers). Each analyzer and
# its findings are appended to a stream and merged once below: as --argjson, an
# org analyzer's findings overflowed Linux's 128 KiB argv limit past a few
# hundred, and that analyzer silently fell out of the evidence.
#
# `findings` holds external-access findings only, so it is [] for every other
# analyzer. findings_status says whether the analyzer's findings were read.
while read -r analyzer; do
    [ -z "$analyzer" ] && continue
    analyzer_arn=$(echo "$analyzer" | jq -r '.arn')
    analyzer_status=$(echo "$analyzer" | jq -r '.status')

    # list-findings supports external-access analyzers only. Any other type needs
    # list-findings-v2, which this fetcher calls for unused-access analyzers.
    case "$(echo "$analyzer" | jq -r '.type')" in
        ACCOUNT|ORGANIZATION) access_type=external_access ;;
        ACCOUNT_UNUSED_ACCESS|ORGANIZATION_UNUSED_ACCESS) access_type=unused_access ;;
        ACCOUNT_INTERNAL_ACCESS|ORGANIZATION_INTERNAL_ACCESS) access_type=internal_access ;;
        *) access_type=unknown ;;
    esac

    findings='[]'
    findings_status=not_collected
    unused='{}'
    if [ "$access_type" = unused_access ]; then
        unused=$(unused_access_json "$(echo "$analyzer" | jq -r '.name')" "$analyzer_arn" "$analyzer_status")
        findings_status=analyzer_not_active
        if [ "$analyzer_status" = "ACTIVE" ]; then
            findings_status=read
            printf '%s' "$unused" | jq -e '.unused_access_findings == null' >/dev/null && findings_status=read_failed
        fi
    elif [ "$access_type" = external_access ] && [ "$analyzer_status" != "ACTIVE" ]; then
        findings_status=analyzer_not_active
    elif [ "$access_type" = external_access ]; then
        findings_status=read
        findings=$(aws accessanalyzer list-findings \
            --analyzer-arn "$analyzer_arn" \
            --filter '{"status":{"eq":["ACTIVE"]}}' \
            --query 'findings[*].{id:id,status:status,resource:resource,resourceType:resourceType,principal:principal,isPublic:isPublic}' \
            --output json 2>/dev/null)
        findings_exit=$?
        if [ $findings_exit -ne 0 ]; then
            echo "aws accessanalyzer list-findings ($analyzer_arn) failed (exit=$findings_exit)" >> "$_FAILURE_LOG"
            findings='[]'
            findings_status=read_failed
        fi
        if [ -z "$findings" ] || ! echo "$findings" | jq . >/dev/null 2>&1; then
            findings='[]'
            findings_status=read_failed
        fi
    fi

    printf '%s\n%s\n{"access_type":"%s","findings_status":"%s"}\n%s\n' \
        "$analyzer" "$findings" "$access_type" "$findings_status" "$unused" >> "$_ANALYZER_STREAM"
done < <(echo "$analyzers" | jq -c '.[]')

jq --slurpfile stream "$_ANALYZER_STREAM" --argjson analyzers_read "$analyzers_read" '
    .results += [range(0; ($stream | length) / 4) as $i
        | $stream[4 * $i] + {"findings": $stream[4 * $i + 1]} + $stream[4 * $i + 2] + $stream[4 * $i + 3]]
    | [.results[] | select(.access_type == "unused_access")] as $unused
    | .unused_access = {
        analyzer_status: (if $analyzers_read | not then "unknown"
                          elif ($unused | length) == 0 then "not_configured"
                          else "configured" end),
        analyzers: (if $analyzers_read then ($unused | length) else null end),
        active_analyzers: (if $analyzers_read then ([$unused[] | select(.status == "ACTIVE")] | length) else null end)
    }
' "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" || {
    log_error "Failed to render the evidence JSON"
    aws_report_render_failed "could not render $OUTPUT_JSON from the collected Access Analyzer responses"
    exit 1
}
mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON"

aws_finish
