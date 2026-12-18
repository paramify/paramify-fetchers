#!/bin/bash
# Reports AWS Shield Advanced subscription status, the list of protected resources and the
# attack history for a look-back window.
# No active subscription is valid evidence that Shield Advanced is not enabled (not a failure).
# Output: $EVIDENCE_DIR/aws_shield_dos_protection.json
# Optional env (else the CLI's ambient identity): AWS_PROFILE, AWS_DEFAULT_REGION
# Optional env: SHIELD_ATTACK_LOOKBACK_DAYS (1-3650, default 365)
# Required tools: aws, jq

set -o pipefail

[ -f .env ] && { set -a; . .env; set +a; }

OUTPUT_DIR="${EVIDENCE_DIR:-./evidence}"
mkdir -p "$OUTPUT_DIR"

# Shield Advanced is a GLOBAL service whose API endpoint lives in us-east-1. Pin the
# region for the CLI (via env, not a --region flag) when the target/ambient env left it
# unset, so the call reaches the correct endpoint regardless of where this runs.
export AWS_DEFAULT_REGION="${AWS_DEFAULT_REGION:-us-east-1}"

# Identity/region come from the AWS CLI credential chain. A manifest target may
# set AWS_PROFILE/AWS_DEFAULT_REGION (multi-account fanout); when unset, the CLI
# uses the ambient identity. The helper sets PROFILE/REGION (for metadata) and
# provides aws_target_id (for the output filename).
source "$(dirname "$0")/../_shared/aws.sh"

# Per-target output filename. Shield is global, so the id is profile-scoped only
# (no region appended) and fanout runs across accounts don't overwrite.
_TARGET_ID="$(aws_target_id)"
OUTPUT_JSON="$OUTPUT_DIR/aws_shield_dos_protection_${_TARGET_ID}.json"
_FETCHER_TMP_JSON="$(mktemp -t aws_shield_dos_protection.XXXXXX.json)"
_FAILURE_LOG="$(mktemp -t aws_shield_dos_protection_fail.XXXXXX)"
_ERR="$(mktemp -t aws_shield_dos_protection_err.XXXXXX)"
_ATTACK_PAGES="$(mktemp -t aws_shield_dos_protection_attacks.XXXXXX)"
_ATTACKS_JSON="$(mktemp -t aws_shield_dos_protection_attacklist.XXXXXX.json)"
trap 'rm -f "$_FETCHER_TMP_JSON" "$_FAILURE_LOG" "$_ERR" "$_ATTACK_PAGES" "$_ATTACKS_JSON" "$_AWS_ERR_LOG"' EXIT

log_info() { printf '%s INFO aws_shield_dos_protection %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }
log_error() { printf '%s ERROR aws_shield_dos_protection %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }

CALLER_IDENTITY=$(aws sts get-caller-identity --output json 2>/dev/null)
if [ $? -ne 0 ]; then
    echo "aws sts get-caller-identity failed" >> "$_FAILURE_LOG"
    CALLER_IDENTITY='{"Account":"unknown","Arn":"unknown"}'
fi
ACCOUNT_ID=$(echo "$CALLER_IDENTITY" | jq -r '.Account // "unknown"')
ARN=$(echo "$CALLER_IDENTITY" | jq -r '.Arn // "unknown"')
DATETIME=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

# Attack history window. The setting is checked before any evidence is written, so a
# bad value stops the run as bad_config rather than as a partial collection.
LOOKBACK_DAYS="${SHIELD_ATTACK_LOOKBACK_DAYS:-365}"
case "$LOOKBACK_DAYS" in
    ''|*[!0-9]*) aws_report_target_misconfigured "SHIELD_ATTACK_LOOKBACK_DAYS must be a whole number, got '$LOOKBACK_DAYS'"; exit 1 ;;
esac
# More than 4 digits cannot be in range, and a very long value overflows bash arithmetic.
if [ "${#LOOKBACK_DAYS}" -gt 4 ]; then
    aws_report_target_misconfigured "SHIELD_ATTACK_LOOKBACK_DAYS must be 1 to 3650, got '$LOOKBACK_DAYS'"
    exit 1
fi
# Read the value as base 10: bash reads a leading zero as octal ("08" fails, "0365" is 245).
LOOKBACK_DAYS=$((10#$LOOKBACK_DAYS))
if [ "$LOOKBACK_DAYS" -lt 1 ] || [ "$LOOKBACK_DAYS" -gt 3650 ]; then
    aws_report_target_misconfigured "SHIELD_ATTACK_LOOKBACK_DAYS must be 1 to 3650, got '$LOOKBACK_DAYS'"
    exit 1
fi
# `date +%s` with no -d/-v flag works on GNU and BSD date alike.
WINDOW_END_S=$(date -u +%s)
WINDOW_START_S=$(( WINDOW_END_S - LOOKBACK_DAYS * 86400 ))

# attack_history.status: "ok" (read), "not_subscribed" (Shield Advanced is not active,
# so there is no attack history to read; not a failure), "not_read" (the subscription
# state could not be read, so list-attacks was not called) or "failed" (list-attacks
# failed). attacks and the counts are null unless the status is "ok".
jq -n \
  --arg profile "$PROFILE" --arg region "$REGION" --arg datetime "$DATETIME" \
  --arg account_id "$ACCOUNT_ID" --arg arn "$ARN" \
  --argjson lookback "$LOOKBACK_DAYS" --argjson ws "$WINDOW_START_S" --argjson we "$WINDOW_END_S" \
  '{"metadata": {"profile": $profile, "region": $region, "datetime": $datetime, "account_id": $account_id, "arn": $arn}, "results": {"subscription_state": null, "subscription_active": false, "protections": [],
    "attack_history": {"status": "not_read", "lookback_days": $lookback, "window_start": ($ws | todateiso8601), "window_end": ($we | todateiso8601), "attacks": null, "attack_count": null, "ongoing_attack_count": null}}}' \
  > "$OUTPUT_JSON"

set_attack_status() {
    jq --arg s "$1" '.results.attack_history.status = $s' "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" \
        && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON"
}

# --- per-script data collection (ported from upstream shield_service.py) ---

# Subscription state. Shield Advanced not subscribed is valid evidence, not a failure.
# An account that never opted in returns SubscriptionRequiredException (a non-zero exit),
# while an opted-in-then-cancelled account returns "INACTIVE" (exit 0); both mean "not
# enabled". Capture stderr so aws_service_unavailable can tell the not-in-use case (record
# not enabled, skip list-protections, exit 0) apart from a genuine failure (AccessDenied,
# throttling, … — logged to the failure log for a real exit 1).
subscription_state=$(aws shield get-subscription-state --query 'SubscriptionState' --output text 2>"$_ERR")
ec=$?
if [ $ec -ne 0 ]; then
    if aws_service_unavailable "$_ERR"; then
        log_info "Shield Advanced not subscribed for this account — recording as not enabled"
        subscription_state="INACTIVE"
        subscription_active=false
        jq --arg state "$subscription_state" --argjson active "$subscription_active" \
           '.results.subscription_state = $state | .results.subscription_active = $active' \
           "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON"
        set_attack_status not_subscribed
        log_info "Evidence saved to $OUTPUT_JSON"
        exit 0
    fi
    echo "aws shield get-subscription-state failed (exit=$ec)" >> "$_FAILURE_LOG"
    subscription_state="UNKNOWN"
fi
[ -z "$subscription_state" ] && subscription_state="UNKNOWN"

if [ "$subscription_state" = "ACTIVE" ]; then subscription_active=true; else subscription_active=false; fi

jq --arg state "$subscription_state" --argjson active "$subscription_active" \
   '.results.subscription_state = $state | .results.subscription_active = $active' \
   "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON"

# List protected resources only when the subscription is active (mirrors upstream, which
# only lists protections when enabled). list-protections paginates; --output json returns
# the full Protections array.
if [ "$subscription_active" = true ]; then
    protections=$(aws shield list-protections --query 'Protections[*]' --output json 2>/dev/null)
    ec=$?
    if [ $ec -ne 0 ] || [ -z "$protections" ] || ! echo "$protections" | jq . >/dev/null 2>&1; then
        echo "aws shield list-protections failed (exit=$ec)" >> "$_FAILURE_LOG"
        protections='[]'
    fi

    # One pass, fed on stdin: two jq processes and a file rewrite per
    # protection before.
    printf '%s' "$protections" | jq --slurpfile p /dev/stdin '
        .results.protections += [$p[0][]? | {
            id: .Id,
            name: .Name,
            resource_arn: .ResourceArn,
            protection_arn: .ProtectionArn
        }]' "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON"

    # Attack history. list-attacks pages; it is paged by hand (--max-items plus
    # --starting-token) so each page is checked, and a failed page fails the whole
    # history rather than leaving a short list that looks complete. Pages go to a file,
    # not argv, so a long history cannot hit ARG_MAX.
    token=""
    attacks_ok=true
    : > "$_ATTACK_PAGES"
    while :; do
        if [ -n "$token" ]; then
            resp=$(aws shield list-attacks \
                --start-time "FromInclusive=$WINDOW_START_S,ToExclusive=$WINDOW_END_S" \
                --max-items 100 --starting-token "$token" --output json 2>/dev/null)
        else
            resp=$(aws shield list-attacks \
                --start-time "FromInclusive=$WINDOW_START_S,ToExclusive=$WINDOW_END_S" \
                --max-items 100 --output json 2>/dev/null)
        fi
        ec=$?
        if [ $ec -ne 0 ] || [ -z "$resp" ] || ! printf '%s' "$resp" | jq -e 'type == "object"' >/dev/null 2>&1; then
            echo "aws shield list-attacks failed (exit=$ec)" >> "$_FAILURE_LOG"
            attacks_ok=false
            break
        fi
        printf '%s\n' "$resp" >> "$_ATTACK_PAGES"
        next=$(printf '%s' "$resp" | jq -r '.NextToken // empty')
        if [ -n "$next" ] && [ "$next" = "$token" ]; then
            echo "aws shield list-attacks returned the same page token twice" >> "$_FAILURE_LOG"
            attacks_ok=false
            break
        fi
        token="$next"
        [ -z "$token" ] && break
    done

    if [ "$attacks_ok" = true ]; then
        # An attack with no end time is still ongoing. Each step is checked: if the
        # answer cannot be rendered (for example an entry that is not an object), the
        # history is failed and the run fails, rather than reading as "not_read".
        if jq -s '[.[].AttackSummaries[]? | {
                    attack_id: .AttackId,
                    resource_arn: .ResourceArn,
                    start_time: .StartTime,
                    end_time: .EndTime,
                    attack_vectors: [.AttackVectors[]?.VectorType]
                }]' "$_ATTACK_PAGES" > "$_ATTACKS_JSON" 2>/dev/null \
            && jq --slurpfile a "$_ATTACKS_JSON" '
                .results.attack_history.status = "ok"
                | .results.attack_history.attacks = $a[0]
                | .results.attack_history.attack_count = ($a[0] | length)
                | .results.attack_history.ongoing_attack_count = ([$a[0][] | select(.end_time == null)] | length)' \
                "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" 2>/dev/null \
            && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON"; then
            :
        else
            echo "aws shield list-attacks answer could not be rendered" >> "$_FAILURE_LOG"
            set_attack_status failed
        fi
    else
        set_attack_status failed
    fi
elif [ "$subscription_state" = "UNKNOWN" ]; then
    log_error "Shield subscription state could not be read — attack history not read"
else
    set_attack_status not_subscribed
    log_info "Shield Advanced not active (subscription_state=$subscription_state) — recording as not enabled"
fi

aws_finish
