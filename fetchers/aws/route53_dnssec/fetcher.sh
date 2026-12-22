#!/bin/bash
# DNSSEC signing status and key-signing keys of every public Route 53 hosted zone.

set -o pipefail

[ -f .env ] && { set -a; . .env; set +a; }

OUTPUT_DIR="${EVIDENCE_DIR:-./evidence}"
mkdir -p "$OUTPUT_DIR"

source "$(dirname "$0")/../_shared/aws.sh"

# Route 53 is global, but the CLI still needs a region to pick the partition's
# endpoint (GovCloud: us-gov-west-1). Keep a region from the target or the env,
# and with a profile let the profile's own region apply; only when there is
# neither fall back to us-east-1.
REGION="${AWS_DEFAULT_REGION:-${AWS_REGION:-}}"
if [ -z "$REGION" ] && [ -z "${AWS_PROFILE:-}" ]; then
    REGION=us-east-1
    export AWS_DEFAULT_REGION="$REGION"
fi

# No region in the id: hosted zones are global, so one file per profile.
_TARGET_ID="$(aws_target_id)"
OUTPUT_JSON="$OUTPUT_DIR/aws_route53_dnssec_${_TARGET_ID}.json"
_TMP="$(mktemp -d -t aws_route53_dnssec.XXXXXX)"
_FAILURE_LOG="$_TMP/failures"
_API_FAILURES="$_TMP/api_failures"
_ERR="$_TMP/err"
_PAGES="$_TMP/pages"
_ZONES="$_TMP/zones"
_RENDER="$_TMP/render"
_ZONE_IDS="$_TMP/zone_ids"
: > "$_FAILURE_LOG"; : > "$_API_FAILURES"; : > "$_PAGES"; : > "$_ZONES"
trap 'rm -rf "$_TMP" "$_AWS_ERR_LOG"' EXIT

log_info() { printf '%s INFO aws_route53_dnssec %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }
log_error() { printf '%s ERROR aws_route53_dnssec %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }

record_failure() {
    local msg
    echo "$2" >> "$_FAILURE_LOG"
    msg="$(tr '\n\r\t' '   ' < "$_ERR" 2>/dev/null | tr -s ' ' | cut -c1-500)"
    jq -cn --arg op "$1" --arg type "$(aws_classify_code "$_ERR")" --arg msg "${msg:-$2}" \
        '{operation: $op, type: $type, message: $msg}' >> "$_API_FAILURES"
    log_error "$2"
}

if ! CALLER_IDENTITY=$(aws sts get-caller-identity --output json 2>"$_ERR"); then
    record_failure "sts:GetCallerIdentity" "aws sts get-caller-identity failed"
    CALLER_IDENTITY='{"Account":"unknown","Arn":"unknown"}'
fi
ACCOUNT_ID=$(echo "$CALLER_IDENTITY" | jq -r '.Account // "unknown"')
ARN=$(echo "$CALLER_IDENTITY" | jq -r '.Arn // "unknown"')
DATETIME=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

# Paged by hand so a failed page fails the whole zone list instead of leaving a
# short list that looks complete. Pages go to a file, not argv.
zones_ok=true
token=""
while :; do
    if [ -n "$token" ]; then
        resp=$(aws route53 list-hosted-zones --max-items 100 --starting-token "$token" --output json 2>"$_ERR")
    else
        resp=$(aws route53 list-hosted-zones --max-items 100 --output json 2>"$_ERR")
    fi
    ec=$?
    if [ $ec -ne 0 ] || ! printf '%s' "$resp" | jq -e 'type == "object"' >/dev/null 2>&1; then
        record_failure "route53:ListHostedZones" "aws route53 list-hosted-zones failed (exit=$ec)"
        zones_ok=false
        break
    fi
    printf '%s\n' "$resp" >> "$_PAGES"
    next=$(printf '%s' "$resp" | jq -r '.NextToken // empty')
    if [ -n "$next" ] && [ "$next" = "$token" ]; then
        : > "$_ERR"
        record_failure "route53:ListHostedZones" "aws route53 list-hosted-zones returned the same page token twice"
        zones_ok=false
        break
    fi
    token="$next"
    [ -z "$token" ] && break
done

if [ "$zones_ok" = true ]; then
    jq -r '.HostedZones[]? | select((.Config.PrivateZone // false) | not)
           | .Id | sub("^/hostedzone/"; "")' "$_PAGES" > "$_ZONE_IDS"
    while read -r zone_id; do
        [ -z "$zone_id" ] && continue
        resp=$(aws route53 get-dnssec --hosted-zone-id "$zone_id" --output json 2>"$_ERR")
        if [ $? -ne 0 ] || ! printf '%s' "$resp" | jq -e 'type == "object"' >/dev/null 2>&1; then
            record_failure "route53:GetDNSSEC" "aws route53 get-dnssec ($zone_id) failed"
            resp='null'
        fi
        # The public key and DNSKEY record are left out; the DS record is kept
        # because it is what the parent zone must publish.
        printf '%s' "$resp" | jq -c --arg id "$zone_id" '{
            id: $id,
            dnssec_readable: (. != null),
            serve_signature: (if . == null then null else (.Status.ServeSignature // null) end),
            status_message: (if . == null then null else (.Status.StatusMessage // null) end),
            key_signing_keys: (if . == null then null else [(.KeySigningKeys // [])[] | {
                name: .Name,
                status: .Status,
                status_message: .StatusMessage,
                flag: .Flag,
                signing_algorithm: .SigningAlgorithmMnemonic,
                signing_algorithm_type: .SigningAlgorithmType,
                digest_algorithm: .DigestAlgorithmMnemonic,
                digest_algorithm_type: .DigestAlgorithmType,
                key_tag: .KeyTag,
                ds_record: .DSRecord,
                kms_arn: .KmsArn,
                created_date: .CreatedDate,
                last_modified_date: .LastModifiedDate}] end)}' >> "$_ZONES"
    done < "$_ZONE_IDS"
fi

jq -n \
  --arg profile "$PROFILE" --arg region "$REGION" --arg datetime "$DATETIME" \
  --arg account_id "$ACCOUNT_ID" --arg arn "$ARN" --argjson zones_ok "$zones_ok" \
  --slurpfile pages "$_PAGES" --slurpfile zones "$_ZONES" --slurpfile failures "$_API_FAILURES" '
    ([$pages[].HostedZones[]?]) as $listed
    | (reduce $zones[] as $z ({}; .[$z.id] = $z)) as $dnssec
    | (if $zones_ok then
        [$listed[] | select((.Config.PrivateZone // false) | not)
         | (.Id | sub("^/hostedzone/"; "")) as $id
         | {id: $id, name: .Name, record_count: .ResourceRecordSetCount} + ($dnssec[$id] // {})]
        | sort_by(.name, .id)
       else null end) as $results
    | (if $zones_ok then [$listed[] | select(.Config.PrivateZone == true)] | length
       else null end) as $private
    | def names(f): if $results == null then null else [$results[] | select(f) | .name] end;
      def count(f): if $results == null then null else [$results[] | select(f)] | length end;
    {
        metadata: {
            profile: $profile, region: $region, datetime: $datetime,
            account_id: $account_id, arn: $arn,
            partial_failure: ($failures | length > 0), api_failures: $failures
        },
        summary: {
            public_zones: (if $results == null then null else ($results | length) end),
            private_zones_skipped: $private,
            zones_signing: count(.serve_signature == "SIGNING"),
            zones_not_signing: count(.dnssec_readable and .serve_signature != "SIGNING"),
            zones_not_signing_names: names(.dnssec_readable and .serve_signature != "SIGNING"),
            zones_unreadable: count(.dnssec_readable | not),
            zones_unreadable_names: names(.dnssec_readable | not)
        },
        results: $results
    }' > "$_RENDER" || {
    log_error "Failed to render the evidence JSON"
    aws_report_render_failed "could not render $OUTPUT_JSON from the collected Route 53 responses"
    exit 1
}
mv "$_RENDER" "$OUTPUT_JSON"

aws_finish
