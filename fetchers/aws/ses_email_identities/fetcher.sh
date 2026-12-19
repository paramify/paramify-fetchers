#!/bin/bash
# SES identity verification, DKIM, custom MAIL FROM, and account sending posture.

set -o pipefail

[ -f .env ] && { set -a; . .env; set +a; }

OUTPUT_DIR="${EVIDENCE_DIR:-./evidence}"
mkdir -p "$OUTPUT_DIR"

source "$(dirname "$0")/../_shared/aws.sh"

_TARGET_ID="$(aws_target_id "$REGION")"
OUTPUT_JSON="$OUTPUT_DIR/aws_ses_email_identities_${_TARGET_ID}.json"
_FAILURE_LOG="$(mktemp -t aws_ses_email_fail.XXXXXX)"
_API_FAILURES="$(mktemp -t aws_ses_email_apifail.XXXXXX)"
_ERR="$(mktemp -t aws_ses_email_err.XXXXXX)"
_IDENTITIES="$(mktemp -t aws_ses_email_ids.XXXXXX)"
_RENDER="$(mktemp -t aws_ses_email_render.XXXXXX)"
trap 'rm -f "$_FAILURE_LOG" "$_API_FAILURES" "$_ERR" "$_IDENTITIES" "$_RENDER" "$_AWS_ERR_LOG"' EXIT

log_info() { printf '%s INFO aws_ses_email_identities %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }
log_error() { printf '%s ERROR aws_ses_email_identities %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }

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

ACCOUNT_JSON='null'
account_raw=$(aws sesv2 get-account --output json 2>"$_ERR")
if [ $? -ne 0 ]; then
    record_failure "ses:GetAccount" "aws sesv2 get-account failed"
else
    ACCOUNT_JSON="$account_raw"
fi

: > "$_IDENTITIES"
LIST_OK=1
NEXT_TOKEN=""
while :; do
    if [ -n "$NEXT_TOKEN" ]; then
        page=$(aws sesv2 list-email-identities --page-size 100 --next-token "$NEXT_TOKEN" --output json 2>"$_ERR")
    else
        page=$(aws sesv2 list-email-identities --page-size 100 --output json 2>"$_ERR")
    fi
    if [ $? -ne 0 ]; then
        record_failure "ses:ListEmailIdentities" "aws sesv2 list-email-identities failed"
        LIST_OK=0
        break
    fi
    echo "$page" | jq -c '.EmailIdentities[]?' >> "$_IDENTITIES"
    NEXT_TOKEN=$(echo "$page" | jq -r '.NextToken // empty')
    [ -n "$NEXT_TOKEN" ] || break
done

if [ "$LIST_OK" -eq 1 ]; then
    while IFS= read -r listed; do
        [ -n "$listed" ] || continue
        name=$(echo "$listed" | jq -r '.IdentityName')
        detail=$(aws sesv2 get-email-identity --email-identity "$name" --output json 2>"$_ERR")
        if [ $? -ne 0 ]; then
            record_failure "ses:GetEmailIdentity" "aws sesv2 get-email-identity failed for $name"
            jq -cn --argjson listed "$listed" \
                '{identity_name: $listed.IdentityName, identity_type: $listed.IdentityType, readable: false}' \
                >> "$_IDENTITIES.detail"
            continue
        fi
        jq -cn --argjson listed "$listed" --argjson detail "$detail" '
            {
                identity_name: $listed.IdentityName,
                identity_type: ($detail.IdentityType // $listed.IdentityType),
                readable: true,
                verification_status: ($detail.VerificationStatus // null),
                verified_for_sending: (if $detail.VerifiedForSendingStatus == null then null else $detail.VerifiedForSendingStatus end),
                sending_enabled: (if $listed.SendingEnabled == null then null else $listed.SendingEnabled end),
                feedback_forwarding: (if $detail.FeedbackForwardingStatus == null then null else $detail.FeedbackForwardingStatus end),
                dkim_signing_enabled: (if $detail.DkimAttributes.SigningEnabled == null then null else $detail.DkimAttributes.SigningEnabled end),
                dkim_status: ($detail.DkimAttributes.Status // null),
                dkim_signing_origin: ($detail.DkimAttributes.SigningAttributesOrigin // null),
                dkim_current_key_length: ($detail.DkimAttributes.CurrentSigningKeyLength // null),
                dkim_next_key_length: ($detail.DkimAttributes.NextSigningKeyLength // null),
                dkim_tokens: ($detail.DkimAttributes.Tokens // []),
                mail_from_domain: ($detail.MailFromAttributes.MailFromDomain // null),
                mail_from_domain_status: ($detail.MailFromAttributes.MailFromDomainStatus // null),
                mail_from_behavior_on_mx_failure: ($detail.MailFromAttributes.BehaviorOnMxFailure // null)
            }' >> "$_IDENTITIES.detail"
    done < "$_IDENTITIES"
fi

if [ -f "$_IDENTITIES.detail" ]; then
    IDENTITIES_JSON=$(jq -s 'sort_by(.identity_name)' "$_IDENTITIES.detail")
    rm -f "$_IDENTITIES.detail"
else
    IDENTITIES_JSON='[]'
fi

jq -n \
  --arg profile "$PROFILE" --arg region "$REGION" --arg datetime "$DATETIME" \
  --arg account_id "$ACCOUNT_ID" --arg arn "$ARN" \
  --argjson account "$ACCOUNT_JSON" --argjson identities "$IDENTITIES_JSON" \
  --slurpfile failures "$_API_FAILURES" '
    def suppression_has($reason):
        (($account.SuppressionAttributes.SuppressedReasons // []) | index($reason)) != null;
    {
        metadata: {
            profile: $profile, region: $region, datetime: $datetime,
            account_id: $account_id, arn: $arn,
            partial_failure: ($failures | length > 0), api_failures: $failures
        },
        account: (if $account == null then null else {
            sending_enabled: $account.SendingEnabled,
            production_access_enabled: $account.ProductionAccessEnabled,
            enforcement_status: $account.EnforcementStatus,
            suppressed_reasons: ($account.SuppressionAttributes.SuppressedReasons // []),
            max_24_hour_send: $account.SendQuota.Max24HourSend,
            max_send_rate: $account.SendQuota.MaxSendRate,
            sent_last_24_hours: $account.SendQuota.SentLast24Hours
        } end),
        results: $identities,
        summary: {
            identities: ($identities | length),
            identities_readable: ($identities | map(select(.readable == true)) | length),
            identities_unreadable: ($identities | map(select(.readable != true)) | length),
            verified_for_sending: ($identities | map(select(.verified_for_sending == true)) | length),
            sending_enabled: ($identities | map(select(.sending_enabled == true)) | length),
            dkim_signing_enabled: ($identities | map(select(.dkim_signing_enabled == true)) | length),
            dkim_status_success: ($identities | map(select(.dkim_status == "SUCCESS")) | length),
            dkim_rsa_2048: ($identities | map(select(.dkim_current_key_length == "RSA_2048_BIT")) | length),
            domain_identities: ($identities | map(select(.identity_type == "DOMAIN")) | length),
            domain_identities_custom_mail_from: ($identities | map(select(.identity_type == "DOMAIN" and .mail_from_domain != null and .mail_from_domain_status == "SUCCESS")) | length),
            account_sending_enabled: (if $account == null then null else $account.SendingEnabled end),
            production_access_enabled: (if $account == null then null else $account.ProductionAccessEnabled end),
            enforcement_status: (if $account == null then null else $account.EnforcementStatus end),
            suppression_bounce: (if $account == null then null else suppression_has("BOUNCE") end),
            suppression_complaint: (if $account == null then null else suppression_has("COMPLAINT") end)
        }
    }' > "$_RENDER" || {
    log_error "Failed to render the evidence JSON"
    aws_report_render_failed "could not render $OUTPUT_JSON from the collected SES responses"
    exit 1
}
mv "$_RENDER" "$OUTPUT_JSON"

aws_finish
