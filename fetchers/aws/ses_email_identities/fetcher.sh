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
_DETAIL="$(mktemp -t aws_ses_email_detail.XXXXXX)"
_RENDER="$(mktemp -t aws_ses_email_render.XXXXXX)"
trap 'rm -f "$_FAILURE_LOG" "$_API_FAILURES" "$_ERR" "$_IDENTITIES" "$_DETAIL" "$_RENDER" "$_AWS_ERR_LOG"' EXIT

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
    if ! printf '%s\n' "$page" | jq -c '(.EmailIdentities // [])[]' >> "$_IDENTITIES" 2>"$_ERR" \
        || ! NEXT_TOKEN=$(printf '%s\n' "$page" | jq -r '.NextToken // empty' 2>"$_ERR"); then
        record_failure "ses:ListEmailIdentities" "could not read the list-email-identities response"
        LIST_OK=0
        break
    fi
    [ -n "$NEXT_TOKEN" ] || break
done

if [ "$LIST_OK" -eq 1 ]; then
    while IFS= read -r listed; do
        [ -n "$listed" ] || continue
        name=$(printf '%s\n' "$listed" | jq -r '.IdentityName')
        detail=$(aws sesv2 get-email-identity --email-identity "$name" --output json 2>"$_ERR")
        if [ $? -ne 0 ]; then
            record_failure "ses:GetEmailIdentity" "aws sesv2 get-email-identity failed for $name"
            jq -cn --argjson listed "$listed" \
                '{identity_name: $listed.IdentityName, identity_type: $listed.IdentityType, readable: false}' \
                >> "$_DETAIL"
            continue
        fi
        if ! jq -cn --argjson listed "$listed" --argjson detail "$detail" '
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
            }' >> "$_DETAIL" 2>"$_ERR"; then
            record_failure "ses:GetEmailIdentity" "could not read the get-email-identity response for $name"
            jq -cn --argjson listed "$listed" \
                '{identity_name: $listed.IdentityName, identity_type: $listed.IdentityType, readable: false}' \
                >> "$_DETAIL"
        fi
    done < "$_IDENTITIES"
fi

# The rows go to jq as a file: Linux caps one argument at 128 KB, about 180 identities.
jq -n \
  --arg profile "$PROFILE" --arg region "$REGION" --arg datetime "$DATETIME" \
  --arg account_id "$ACCOUNT_ID" --arg arn "$ARN" \
  --argjson account "$ACCOUNT_JSON" --argjson list_ok "$LIST_OK" --slurpfile rows "$_DETAIL" \
  --slurpfile failures "$_API_FAILURES" '
    # Null, not empty, when the list was not read: an unread region is not one with no identities.
    (if $list_ok == 1 then ($rows | sort_by(.identity_name)) else null end) as $identities
    | def count(f): if $identities == null then null else ($identities | map(select(f)) | length) end;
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
            identities: count(true),
            identities_readable: count(.readable == true),
            identities_unreadable: count(.readable != true),
            verified_for_sending: count(.verified_for_sending == true),
            sending_enabled: count(.sending_enabled == true),
            dkim_signing_enabled: count(.dkim_signing_enabled == true),
            dkim_status_success: count(.dkim_status == "SUCCESS"),
            dkim_rsa_2048: count(.dkim_current_key_length == "RSA_2048_BIT"),
            domain_identities: count(.identity_type == "DOMAIN"),
            domain_identities_custom_mail_from: count(.identity_type == "DOMAIN" and .mail_from_domain != null and .mail_from_domain_status == "SUCCESS"),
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
