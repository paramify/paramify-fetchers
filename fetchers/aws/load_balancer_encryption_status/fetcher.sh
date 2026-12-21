#!/bin/bash
# AWS — Load Balancer Encryption Status
# Inspects ELBv2 application and network load balancers and their listener SSL
# policies to report which enforce in-transit encryption.
# Output: $EVIDENCE_DIR/aws_load_balancer_encryption_status.json
# Optional env (else the AWS CLI ambient identity/region): AWS_PROFILE, AWS_DEFAULT_REGION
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
OUTPUT_JSON="$OUTPUT_DIR/aws_load_balancer_encryption_status_${_TARGET_ID}.json"
_FETCHER_TMP_JSON="$(mktemp -t aws_load_balancer_encryption_status.XXXXXX.json)"
_FAILURE_LOG="$(mktemp -t aws_load_balancer_encryption_status_fail.XXXXXX)"
trap 'rm -f "$_FETCHER_TMP_JSON" "$_FAILURE_LOG" "$_AWS_ERR_LOG"' EXIT

log_info() { printf '%s INFO aws_load_balancer_encryption_status %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }
log_error() { printf '%s ERROR aws_load_balancer_encryption_status %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }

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
  '{"metadata": {"profile": $profile, "region": $region, "datetime": $datetime, "account_id": $account_id, "arn": $arn},
    "results": {"load_balancers": {"alb": {"total": 0, "encrypted": 0, "details": []}, "nlb": {"total": 0, "encrypted": 0, "details": []}}},
    "summary": {}}' \
  > "$OUTPUT_JSON"

# --- per-script data collection (ported from upstream) ---

log_info "Checking load balancer encryption"

# Get all load balancers
load_balancers=$(aws elbv2 describe-load-balancers 2>/dev/null)
ec=$?
if [ $ec -ne 0 ]; then
    echo "aws elbv2 describe-load-balancers failed (exit=$ec)" >> "$_FAILURE_LOG"
    load_balancers='{"LoadBalancers":[]}'
elif ! printf '%s' "$load_balancers" | jq -e '.LoadBalancers | type == "array" and all(.[]; type == "object")' >/dev/null 2>&1; then
    echo "aws elbv2 describe-load-balancers returned no load balancer list (exit=0)" >> "$_FAILURE_LOG"
    load_balancers='{"LoadBalancers":[]}'
fi

# One describe-listeners per ALB/NLB (there is no bulk form), read for both the
# encryption check and the reported ssl_policy -- it used to be called twice per
# load balancer. Each response is streamed to a file after a small header
# ({arn, type}). A call that fails, or exits 0 without a list of listeners (the
# CLI can print null), is a recorded failure and is streamed as null: that load
# balancer is unread. One jq pass then applies the rules the per-LB shell code did:
#   encrypted  -- some HTTPS/TLS listener's SslPolicy contains FIPS, TLS13 or
#                 TLS-1-2 (null when unread);
#   ssl_policy -- the port-443 HTTPS/TLS listener's SslPolicy, else the first
#                 HTTPS/TLS listener's, "none" when that listener has none, and
#                 null when unread. An HTTP listener listed first used to
#                 be reported here, which read "none" on a load balancer that
#                 also terminates TLS.
#   listeners, all_tls_policies, plaintext_listeners_not_redirecting are
#                 appended after ssl_policy. null when the call failed.
#                 Plaintext is HTTP, TCP, UDP, TCP_UDP and TCP_QUIC (its TCP half is
#                 pass-through TCP). QUIC is left out: it has TLS 1.3 built in.
#   Each listener also has certificate_arn (the listener's default
#                 certificate; describe-listeners returns only the default one,
#                 null when the listener has none) and default_actions (the
#                 types of its default actions in the order they run, for
#                 example ["authenticate-oidc", "forward"]).
#   alb/nlb encrypted counts are null when any load balancer of that type is
#                 unread: its encryption is unknown, not false.
_LISTENERS_JSON="$(mktemp -t aws_load_balancer_encryption_status_listeners.XXXXXX.json)"
trap 'rm -f "$_FETCHER_TMP_JSON" "$_FAILURE_LOG" "$_AWS_ERR_LOG" "$_LISTENERS_JSON"' EXIT
while IFS=$'\t' read -r arn type; do
    [[ "$type" == "application" || "$type" == "network" ]] || continue
    listeners=$(aws elbv2 describe-listeners --load-balancer-arn "$arn" \
        --query "Listeners[*].{Port:Port,Protocol:Protocol,SslPolicy:SslPolicy,Action:DefaultActions[0].Type,RedirectProto:DefaultActions[0].RedirectConfig.Protocol,CertificateArn:Certificates[0].CertificateArn,Actions:DefaultActions[*].{Type:Type,Order:Order}}" \
        --output json 2>/dev/null)
    ec=$?
    if [ $ec -ne 0 ]; then
        echo "aws elbv2 describe-listeners ($arn) failed (exit=$ec)" >> "$_FAILURE_LOG"
        listeners='null'
    elif ! printf '%s' "$listeners" | jq -se 'length == 1 and (.[0] | type == "array" and all(.[]; type == "object"))' >/dev/null 2>&1; then
        echo "aws elbv2 describe-listeners ($arn) returned no listener list (exit=0)" >> "$_FAILURE_LOG"
        listeners='null'
    fi
    printf '{"arn":"%s","type":"%s"}\n%s\n' "$arn" "$type" "$listeners" >> "$_LISTENERS_JSON"
done < <(echo "$load_balancers" | jq -r '.LoadBalancers[] | [.LoadBalancerArn, .Type] | @tsv')

jq --slurpfile stream "$_LISTENERS_JSON" '
    [range(0; $stream | length; 2) as $i | $stream[$i] + {listeners: $stream[$i + 1]}] as $lbs
    | def tls_listeners: if .listeners == null then [] else
          [.listeners[] | select(.Protocol == "HTTPS" or .Protocol == "TLS")] end;
      def chosen_tls: (tls_listeners | map(select(.Port == 443)) | .[0]) // (tls_listeners | .[0]);
      def details($t): [$lbs[] | select(.type == $t) | {
        arn: .arn,
        encrypted: (if .listeners == null then null else
            any(.listeners[] | select(.Protocol == "HTTPS" or .Protocol == "TLS") | (.SslPolicy | tostring);
                test("FIPS|TLS13|TLS-1-2")) end),
        ssl_policy: (if .listeners == null then null else (chosen_tls.SslPolicy // "none") end),
        listeners: (if .listeners == null then null else
            [.listeners[] | {port: .Port, protocol: .Protocol, ssl_policy: (.SslPolicy // "none"),
              redirects_to_https: ((.Action == "redirect") and (.RedirectProto == "HTTPS")),
              certificate_arn: (.CertificateArn // null),
              default_actions: (if .Actions == null then null else
                  [.Actions | sort_by(.Order // 0)[] | .Type] end)}] end),
        all_tls_policies: (if .listeners == null then null else
            [tls_listeners[].SslPolicy | select(. != null)] | unique end),
        plaintext_listeners_not_redirecting: (if .listeners == null then null else
            [.listeners[] | select(.Protocol | IN("HTTP", "TCP", "UDP", "TCP_UDP", "TCP_QUIC"))
              | select(.Action != "redirect" or .RedirectProto != "HTTPS") | .Port] end)
      }];
      def unread($d): [$d[] | select(.listeners == null)] | length;
      def encrypted_count($d): if unread($d) > 0 then null else [$d[] | select(.encrypted)] | length end;
      def line($label; $n; $total; $u):
          "\($label): \($n // "unknown")/\($total)" + (if $u > 0 then " (\($u) unread)" else "" end);
      details("application") as $alb | details("network") as $nlb
    | ($alb | length) as $alb_count | encrypted_count($alb) as $alb_encrypted
    | ($nlb | length) as $nlb_count | encrypted_count($nlb) as $nlb_encrypted
    | .results.load_balancers.alb.total = $alb_count
    | .results.load_balancers.alb.encrypted = $alb_encrypted
    | .results.load_balancers.alb.details = $alb
    | .results.load_balancers.nlb.total = $nlb_count
    | .results.load_balancers.nlb.encrypted = $nlb_encrypted
    | .results.load_balancers.nlb.details = $nlb
    | .summary = {
        alb_total: $alb_count,
        alb_encrypted: $alb_encrypted,
        nlb_total: $nlb_count,
        nlb_encrypted: $nlb_encrypted,
        formatted_summary: (line("ALB"; $alb_encrypted; $alb_count; unread($alb)) + ", "
            + line("NLB"; $nlb_encrypted; $nlb_count; unread($nlb)))
      }
' "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" || {
    aws_report_render_failed "could not render $OUTPUT_JSON from the collected load balancer responses"
    exit 1
}
mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON"

log_info "$(jq -r '.summary.formatted_summary' "$OUTPUT_JSON")"

aws_finish
