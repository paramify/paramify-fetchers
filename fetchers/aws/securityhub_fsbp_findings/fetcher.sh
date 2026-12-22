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
# Filter to ACTIVE findings at CRITICAL and HIGH severity, in every workflow status.
# Security Hub sets a passing control finding to RESOLVED, so filtering on WorkflowStatus
# would drop most PASSED findings. Each finding is counted by its ComplianceStatus;
# SUPPRESSED findings (accepted risks) are counted on their own, not as failed or passed.
FILTERS='{"ProductName":[{"Value":"Security Hub","Comparison":"EQUALS"}],"SeverityLabel":[{"Value":"CRITICAL","Comparison":"EQUALS"},{"Value":"HIGH","Comparison":"EQUALS"}],"RecordState":[{"Value":"ACTIVE","Comparison":"EQUALS"}]}'

_FINDINGS_ERR="$(mktemp -t aws_securityhub_fsbp_findings_err.XXXXXX)"
findings=$(aws securityhub get-findings \
    --filters "$FILTERS" \
    --page-size 100 \
    --query 'Findings[*].{Severity:Severity.Label,Compliance:Compliance.Status,Generator:GeneratorId,Workflow:Workflow.Status}' \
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
# Every finding lands in exactly one bucket: suppressed, or else failed, passed or other.
jq -n \
  --argjson findings "$findings" \
  --argjson hub_enabled "$hub_enabled" \
  'def suppressed: .Workflow == "SUPPRESSED";
   def count(f): $findings | map(select(f)) | length;
   {
    hub_enabled: $hub_enabled,
    summary: {
      critical_failed:     count(.Severity=="CRITICAL" and (suppressed|not) and .Compliance=="FAILED"),
      critical_passed:     count(.Severity=="CRITICAL" and (suppressed|not) and .Compliance=="PASSED"),
      critical_other:      count(.Severity=="CRITICAL" and (suppressed|not) and .Compliance!="FAILED" and .Compliance!="PASSED"),
      critical_suppressed: count(.Severity=="CRITICAL" and suppressed),
      high_failed:         count(.Severity=="HIGH"     and (suppressed|not) and .Compliance=="FAILED"),
      high_passed:         count(.Severity=="HIGH"     and (suppressed|not) and .Compliance=="PASSED"),
      high_other:          count(.Severity=="HIGH"     and (suppressed|not) and .Compliance!="FAILED" and .Compliance!="PASSED"),
      high_suppressed:     count(.Severity=="HIGH"     and suppressed),
      total_failed:        count((suppressed|not) and .Compliance=="FAILED"),
      total_passed:        count((suppressed|not) and .Compliance=="PASSED"),
      total_suppressed:    count(suppressed),
      total_findings:      ($findings | length)
    },
    top_failing_controls: (
      $findings
      | map(select(.Compliance=="FAILED"))
      | group_by(.Generator)
      | map({
          control_id: (.[0].Generator | split("/") | last),
          generator_id: .[0].Generator,
          severity: .[0].Severity,
          failed_count: (map(select(suppressed|not)) | length),
          suppressed_count: (map(select(suppressed)) | length)
        })
      | map(select(.failed_count > 0))
      | sort_by(-.failed_count)
      | .[0:20]
    )
  }' > "$_FETCHER_TMP_JSON"

jq --slurpfile results "$_FETCHER_TMP_JSON" '.results = $results[0]' "$OUTPUT_JSON" \
  > "${OUTPUT_JSON}.tmp" && mv "${OUTPUT_JSON}.tmp" "$OUTPUT_JSON"

aws_finish
