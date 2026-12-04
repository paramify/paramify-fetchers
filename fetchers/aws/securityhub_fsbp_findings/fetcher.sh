#!/bin/bash
# Aggregates AWS Security Hub FSBP (Foundational Security Best Practices) findings
# filtered to CRITICAL and HIGH severity, counting PASSED/FAILED compliance status
# per severity and surfacing the top failing controls.
# Output: $EVIDENCE_DIR/aws_securityhub_fsbp_findings_<target>.json
# Optional env (else the AWS CLI ambient identity/region): AWS_PROFILE, AWS_DEFAULT_REGION
# Required tools: aws, jq

set -o pipefail

[ -f .env ] && { set -a; . .env; set +a; }

OUTPUT_DIR="${EVIDENCE_DIR:-./evidence}"
mkdir -p "$OUTPUT_DIR"

source "$(dirname "$0")/../_shared/aws.sh"

_TARGET_ID="$(aws_target_id "$REGION")"
OUTPUT_JSON="$OUTPUT_DIR/aws_securityhub_fsbp_findings_${_TARGET_ID}.json"
_FETCHER_TMP_JSON="$(mktemp -t aws_securityhub_fsbp_findings.XXXXXX.json)"
_FAILURE_LOG="$(mktemp -t aws_securityhub_fsbp_findings_fail.XXXXXX)"
trap 'rm -f "$_FETCHER_TMP_JSON" "$_FAILURE_LOG" "$_AWS_ERR_LOG"' EXIT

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
  '{"metadata":{"profile":$profile,"region":$region,"datetime":$datetime,"account_id":$account_id,"arn":$arn},"results":{}}' \
  > "$OUTPUT_JSON"

# FSBP findings are produced by the Security Hub service itself (ProductName=Security Hub).
# Filter to ACTIVE, non-suppressed/resolved, CRITICAL and HIGH severity only.
# WorkflowStatus NEW+NOTIFIED excludes SUPPRESSED and RESOLVED — suppressed findings
# are intentional risk acceptances and resolved findings are fixed; neither belongs
# in a pass/fail count of open controls.
FILTERS='{"ProductName":[{"Value":"Security Hub","Comparison":"EQUALS"}],"SeverityLabel":[{"Value":"CRITICAL","Comparison":"EQUALS"},{"Value":"HIGH","Comparison":"EQUALS"}],"RecordState":[{"Value":"ACTIVE","Comparison":"EQUALS"}],"WorkflowStatus":[{"Value":"NEW","Comparison":"EQUALS"},{"Value":"NOTIFIED","Comparison":"EQUALS"}]}'

_FINDINGS_ERR="$(mktemp -t aws_securityhub_fsbp_findings_err.XXXXXX)"
findings=$(aws securityhub get-findings \
    --filters "$FILTERS" \
    --page-size 100 \
    --query 'Findings[*].{Severity:Severity.Label,Compliance:Compliance.Status,Generator:GeneratorId}' \
    --output json 2>"$_FINDINGS_ERR")
findings_ec=$?

if [ $findings_ec -ne 0 ]; then
    if aws_service_unavailable "$_FINDINGS_ERR"; then
        findings='[]'
        hub_enabled=false
    else
        cat "$_FINDINGS_ERR" >> "$_FAILURE_LOG"
        echo "aws securityhub get-findings failed" >> "$_FAILURE_LOG"
        findings='[]'
    fi
else
    hub_enabled=true
fi
rm -f "$_FINDINGS_ERR"

# Aggregate findings by severity and compliance status, and collect top failing controls.
jq -n \
  --argjson findings "$findings" \
  --argjson hub_enabled "$hub_enabled" \
  '{
    hub_enabled: $hub_enabled,
    summary: {
      critical_failed:  ($findings | map(select(.Severity=="CRITICAL" and .Compliance=="FAILED")) | length),
      critical_passed:  ($findings | map(select(.Severity=="CRITICAL" and .Compliance=="PASSED")) | length),
      critical_other:   ($findings | map(select(.Severity=="CRITICAL" and .Compliance!="FAILED" and .Compliance!="PASSED")) | length),
      high_failed:      ($findings | map(select(.Severity=="HIGH"     and .Compliance=="FAILED")) | length),
      high_passed:      ($findings | map(select(.Severity=="HIGH"     and .Compliance=="PASSED")) | length),
      high_other:       ($findings | map(select(.Severity=="HIGH"     and .Compliance!="FAILED" and .Compliance!="PASSED")) | length),
      total_failed:     ($findings | map(select(.Compliance=="FAILED")) | length),
      total_passed:     ($findings | map(select(.Compliance=="PASSED")) | length),
      total_findings:   ($findings | length)
    },
    top_failing_controls: (
      $findings
      | map(select(.Compliance=="FAILED"))
      | group_by(.Generator)
      | map({
          control_id: (.[0].Generator | split("/") | last),
          generator_id: .[0].Generator,
          severity: .[0].Severity,
          failed_count: length
        })
      | sort_by(-.failed_count)
      | .[0:20]
    )
  }' > "$_FETCHER_TMP_JSON"

jq --slurpfile results "$_FETCHER_TMP_JSON" '.results = $results[0]' "$OUTPUT_JSON" \
  > "${OUTPUT_JSON}.tmp" && mv "${OUTPUT_JSON}.tmp" "$OUTPUT_JSON"

aws_finish
