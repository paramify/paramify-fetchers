#!/bin/bash
# Proves a scheduled Lambda-based inactive-user cleanup job exists and is wired
# to an EventBridge rule. Collects the rule schedule/state, its Lambda targets,
# and the function configuration.
# Output: $EVIDENCE_DIR/aws_lambda_scheduled_cleanup_<target>.json
# Optional env (else the AWS CLI ambient identity/region): AWS_PROFILE, AWS_DEFAULT_REGION
# Optional env: LAMBDA_CLEANUP_RULE_NAME (default TTGS-DisableAccount60Days)
# Optional env: LAMBDA_CLEANUP_FUNCTION_NAME (default TTGS-DisableAccount60Day)
# Required tools: aws, jq

set -o pipefail

[ -f .env ] && { set -a; . .env; set +a; }

OUTPUT_DIR="${EVIDENCE_DIR:-./evidence}"
mkdir -p "$OUTPUT_DIR"

source "$(dirname "$0")/../_shared/aws.sh"

RULE_NAME="${LAMBDA_CLEANUP_RULE_NAME}"
FUNCTION_NAME="${LAMBDA_CLEANUP_FUNCTION_NAME}"

_TARGET_ID="$(aws_target_id "$REGION")"
OUTPUT_JSON="$OUTPUT_DIR/aws_lambda_scheduled_cleanup_${_TARGET_ID}.json"
_FETCHER_TMP_JSON="$(mktemp -t aws_lambda_scheduled_cleanup.XXXXXX.json)"
_FAILURE_LOG="$(mktemp -t aws_lambda_scheduled_cleanup_fail.XXXXXX)"
trap 'rm -f "$_FETCHER_TMP_JSON" "$_FAILURE_LOG" "$_AWS_ERR_LOG"' EXIT

if [ -z "$RULE_NAME" ] || [ -z "$FUNCTION_NAME" ]; then
    echo "LAMBDA_CLEANUP_RULE_NAME and LAMBDA_CLEANUP_FUNCTION_NAME must be set" >> "$_FAILURE_LOG"
    aws_finish
fi

log_info()  { printf '%s INFO  aws_lambda_scheduled_cleanup %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }
log_error() { printf '%s ERROR aws_lambda_scheduled_cleanup %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }

CALLER_IDENTITY=$(aws sts get-caller-identity --output json 2>/dev/null)
if [ $? -ne 0 ]; then
    echo "aws sts get-caller-identity failed" >> "$_FAILURE_LOG"
    CALLER_IDENTITY='{"Account":"unknown","Arn":"unknown"}'
fi
ACCOUNT_ID=$(echo "$CALLER_IDENTITY" | jq -r '.Account // "unknown"')
ARN=$(echo "$CALLER_IDENTITY" | jq -r '.Arn // "unknown"')
DATETIME=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

jq -n \
  --arg profile       "$PROFILE" \
  --arg region        "$REGION" \
  --arg datetime      "$DATETIME" \
  --arg account_id    "$ACCOUNT_ID" \
  --arg arn           "$ARN" \
  --arg rule_name     "$RULE_NAME" \
  --arg function_name "$FUNCTION_NAME" \
  '{
    "metadata": {
      "profile": $profile,
      "region": $region,
      "datetime": $datetime,
      "account_id": $account_id,
      "arn": $arn,
      "rule_name": $rule_name,
      "function_name": $function_name
    },
    "results": {
      "eventbridge_rule": {},
      "rule_targets": [],
      "lambda_function": {}
    }
  }' > "$OUTPUT_JSON"

log_info "Collecting EventBridge rule: $RULE_NAME"

# EventBridge rule — schedule, state, and description.
_RULE_ERR="$(mktemp -t aws_lambda_cleanup_rule.XXXXXX)"
rule=$(aws events describe-rule --name "$RULE_NAME" --output json 2>"$_RULE_ERR")
ec=$?
rm -f "$_RULE_ERR"
if [ $ec -ne 0 ]; then
    echo "aws events describe-rule --name $RULE_NAME failed (exit=$ec)" >> "$_FAILURE_LOG"
    log_error "Failed to describe EventBridge rule: $RULE_NAME"
else
    printf '%s' "$rule" | jq --slurpfile r /dev/stdin \
        '.results.eventbridge_rule = ($r[0] // {})' \
        "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON"
    log_info "EventBridge rule state: $(echo "$rule" | jq -r '.State // "unknown"'), schedule: $(echo "$rule" | jq -r '.ScheduleExpression // "unknown"')"
fi

# Lambda targets wired to the rule.
log_info "Collecting targets for rule: $RULE_NAME"
targets=$(aws events list-targets-by-rule --rule "$RULE_NAME" \
    --query 'Targets[*].{Id:Id,Arn:Arn,Input:Input,InputPath:InputPath}' \
    --output json 2>/dev/null)
ec=$?
if [ $ec -ne 0 ]; then
    echo "aws events list-targets-by-rule --rule $RULE_NAME failed (exit=$ec)" >> "$_FAILURE_LOG"
    log_error "Failed to list targets for rule: $RULE_NAME"
else
    printf '%s' "$targets" | jq --slurpfile t /dev/stdin \
        '.results.rule_targets = ($t[0] // [])' \
        "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON"
    log_info "Rule targets found: $(echo "$targets" | jq 'length')"
fi

# Lambda function configuration — runtime, handler, last-modified, state.
log_info "Collecting Lambda function configuration: $FUNCTION_NAME"
function_config=$(aws lambda get-function-configuration \
    --function-name "$FUNCTION_NAME" \
    --query '{FunctionName:FunctionName,FunctionArn:FunctionArn,Runtime:Runtime,Handler:Handler,LastModified:LastModified,State:State,StateReason:StateReason,Timeout:Timeout,MemorySize:MemorySize,Description:Description}' \
    --output json 2>/dev/null)
ec=$?
if [ $ec -ne 0 ]; then
    echo "aws lambda get-function-configuration --function-name $FUNCTION_NAME failed (exit=$ec)" >> "$_FAILURE_LOG"
    log_error "Failed to get Lambda function configuration: $FUNCTION_NAME"
else
    printf '%s' "$function_config" | jq --slurpfile f /dev/stdin \
        '.results.lambda_function = ($f[0] // {})' \
        "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON"
    log_info "Lambda state: $(echo "$function_config" | jq -r '.State // "unknown"'), runtime: $(echo "$function_config" | jq -r '.Runtime // "unknown"')"
fi

aws_finish
