#!/bin/bash
# AWS — which Application Load Balancers have a WAFv2 Web ACL, and each such Web ACL's default action and rules.
# Output: $EVIDENCE_DIR/aws_alb_waf_coverage_<target>.json

set -o pipefail

[ -f .env ] && { set -a; . .env; set +a; }

OUTPUT_DIR="${EVIDENCE_DIR:-./evidence}"
mkdir -p "$OUTPUT_DIR"

source "$(dirname "$0")/../_shared/aws.sh"

_TARGET_ID="$(aws_target_id "$REGION")"
OUTPUT_JSON="$OUTPUT_DIR/aws_alb_waf_coverage_${_TARGET_ID}.json"
_TMP="$(mktemp -d -t aws_alb_waf_coverage.XXXXXX)"
_FAILURE_LOG="$_TMP/failures"
: > "$_FAILURE_LOG"
trap 'rm -rf "$_TMP" "$_AWS_ERR_LOG"' EXIT

log_info()  { printf '%s INFO  aws_alb_waf_coverage %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }
log_error() { printf '%s ERROR aws_alb_waf_coverage %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }

fail() {
    echo "$1" >> "$_FAILURE_LOG"
    log_error "$1"
}

if ! CALLER_IDENTITY=$(aws sts get-caller-identity --output json 2>/dev/null); then
    fail "aws sts get-caller-identity failed"
    CALLER_IDENTITY='{"Account":"unknown","Arn":"unknown"}'
fi
ACCOUNT_ID=$(echo "$CALLER_IDENTITY" | jq -r '.Account // "unknown"')
ARN=$(echo "$CALLER_IDENTITY" | jq -r '.Arn // "unknown"')
DATETIME=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

ALBS_OK=true
if ! aws elbv2 describe-load-balancers --query "LoadBalancers[?Type=='application'].{
      LoadBalancerArn:LoadBalancerArn,
      Name:LoadBalancerName,
      Scheme:Scheme,
      State:State.Code,
      VpcId:VpcId,
      DNSName:DNSName
    }" --output json > "$_TMP/albs.json" 2>/dev/null; then
    fail "aws elbv2 describe-load-balancers failed"
    ALBS_OK=false
    echo '[]' > "$_TMP/albs.json"
fi

# ALB ARN -> {Name, Id, ARN} of its Web ACL, or null when it has none.
# A failed read leaves the ARN out, so HasWebAcl reads null.
echo '{}' > "$_TMP/assoc.json"
for alb in $(jq -r '.[].LoadBalancerArn' "$_TMP/albs.json"); do
    if aws wafv2 get-web-acl-for-resource --resource-arn "$alb" \
         --query 'WebACL.{Name:Name,Id:Id,ARN:ARN}' --output json > "$_TMP/one.json" 2>/dev/null \
       && jq --arg alb "$alb" --slurpfile r "$_TMP/one.json" '.[$alb] = $r[0]' "$_TMP/assoc.json" > "$_TMP/new"; then
        mv "$_TMP/new" "$_TMP/assoc.json"
    else
        fail "aws wafv2 get-web-acl-for-resource ($alb) failed"
    fi
done

# What a rule group reference changes about the group: the rules it excludes (they only
# count) and the rules whose action it overrides (RuleActionOverrides; Count turns a block off).
_GROUP_CHANGES='ExcludedRules:(ExcludedRules || `[]`)[*].Name,
  RuleActionOverrides:(RuleActionOverrides || `[]`)[*].{Name:Name,Action:keys(ActionToUse)[0]}'
_MANAGED_GROUP='{VendorName:VendorName,Name:Name,Version:Version,'"$_GROUP_CHANGES"'}'
_RULE_GROUP='{ARN:ARN,'"$_GROUP_CHANGES"'}'
# Firewall Manager rule groups run before (pre) and after (post) the Web ACL's own rules.
_FMS_GROUPS='[*].{
  Name:Name,
  Priority:Priority,
  OverrideAction:keys(OverrideAction || `{}`)[0],
  ManagedRuleGroup:FirewallManagerStatement.ManagedRuleGroupStatement.'"$_MANAGED_GROUP"',
  RuleGroup:FirewallManagerStatement.RuleGroupReferenceStatement.'"$_RULE_GROUP"'
}'
_WEB_ACL_QUERY='WebACL.{
  Name:Name,
  Id:Id,
  ARN:ARN,
  Description:Description,
  DefaultAction:keys(DefaultAction)[0],
  ManagedByFirewallManager:ManagedByFirewallManager,
  Capacity:Capacity,
  CloudWatchMetricsEnabled:VisibilityConfig.CloudWatchMetricsEnabled,
  SampledRequestsEnabled:VisibilityConfig.SampledRequestsEnabled,
  PreProcessFirewallManagerRuleGroups:(PreProcessFirewallManagerRuleGroups || `[]`)'"$_FMS_GROUPS"',
  Rules:Rules[*].{
    Name:Name,
    Priority:Priority,
    Action:keys(Action || `{}`)[0],
    OverrideAction:keys(OverrideAction || `{}`)[0],
    ManagedRuleGroup:Statement.ManagedRuleGroupStatement.'"$_MANAGED_GROUP"',
    RuleGroup:Statement.RuleGroupReferenceStatement.'"$_RULE_GROUP"',
    RateLimit:Statement.RateBasedStatement.Limit
  },
  PostProcessFirewallManagerRuleGroups:(PostProcessFirewallManagerRuleGroups || `[]`)'"$_FMS_GROUPS"'
}'

# One get-web-acl per distinct Web ACL; a failed read keeps the ACL with null details.
echo '[]' > "$_TMP/acls.json"
while IFS=$'\t' read -r acl_name acl_id acl_arn; do
    [ -n "$acl_arn" ] || continue
    if aws wafv2 get-web-acl --name "$acl_name" --scope REGIONAL --id "$acl_id" \
         --query "$_WEB_ACL_QUERY" --output json > "$_TMP/one.json" 2>/dev/null \
       && jq --slurpfile r "$_TMP/one.json" '. + [$r[0]]' "$_TMP/acls.json" > "$_TMP/new"; then
        mv "$_TMP/new" "$_TMP/acls.json"
    else
        fail "aws wafv2 get-web-acl ($acl_name) failed"
        jq --arg n "$acl_name" --arg i "$acl_id" --arg a "$acl_arn" \
            '. + [{Name: $n, Id: $i, ARN: $a, Description: null, DefaultAction: null,
                   ManagedByFirewallManager: null, Capacity: null, CloudWatchMetricsEnabled: null,
                   SampledRequestsEnabled: null, PreProcessFirewallManagerRuleGroups: null, Rules: null,
                   PostProcessFirewallManagerRuleGroups: null}]' "$_TMP/acls.json" > "$_TMP/new" \
            && mv "$_TMP/new" "$_TMP/acls.json"
    fi
done < <(jq -r '[.[] | select(. != null)] | unique_by(.ARN) | .[] | [.Name, .Id, .ARN] | @tsv' "$_TMP/assoc.json")

if ! jq -n \
  --arg profile "$PROFILE" --arg region "$REGION" --arg datetime "$DATETIME" \
  --arg account_id "$ACCOUNT_ID" --arg arn "$ARN" \
  --argjson albs_ok "$ALBS_OK" \
  --slurpfile albs "$_TMP/albs.json" \
  --slurpfile assoc "$_TMP/assoc.json" \
  --slurpfile acls "$_TMP/acls.json" '
  ($assoc[0]) as $assoc
  # count <records> <filter>: null when any record it covers has an unread HasWebAcl.
  | def count(rs; f): if any(rs[]; .HasWebAcl == null) then null else [rs[] | select(f)] | length end;
  (if $albs_ok then [$albs[0][] | .LoadBalancerArn as $lb | . + (
      if $assoc | has($lb)
      then $assoc[$lb] as $w | {HasWebAcl: ($w != null), WebAclArn: $w.ARN, WebAclName: $w.Name}
      else {HasWebAcl: null, WebAclArn: null, WebAclName: null} end
    )] else null end) as $lbs
  | ([$lbs[]? | select(.Scheme == "internet-facing")]) as $public
  | {
      metadata: {profile: $profile, region: $region, datetime: $datetime, account_id: $account_id, arn: $arn},
      results: {
        load_balancers: $lbs,
        web_acls: (if $albs_ok then $acls[0] else null end),
        summary: (if $lbs == null then {
            total_albs: null, internet_facing_albs: null,
            albs_with_web_acl: null, albs_without_web_acl: null,
            internet_facing_albs_without_web_acl: null,
            albs_unread: null, total_web_acls: null
          } else {
            total_albs: ($lbs | length),
            internet_facing_albs: ($public | length),
            albs_with_web_acl: count($lbs; .HasWebAcl == true),
            albs_without_web_acl: count($lbs; .HasWebAcl == false),
            internet_facing_albs_without_web_acl: count($public; .HasWebAcl == false),
            albs_unread: ([$lbs[] | select(.HasWebAcl == null)] | length),
            total_web_acls: ($acls[0] | length)
          } end)
      }
    }' > "$_TMP/out.json"; then
    jq -n --arg profile "$PROFILE" --arg region "$REGION" --arg datetime "$DATETIME" \
        --arg account_id "$ACCOUNT_ID" --arg arn "$ARN" \
        '{metadata: {profile: $profile, region: $region, datetime: $datetime, account_id: $account_id, arn: $arn},
          results: {load_balancers: null, web_acls: null, summary: null}}' > "$_TMP/out.json"
    mv "$_TMP/out.json" "$OUTPUT_JSON"
    aws_report_render_failed "building the evidence JSON failed"
    exit 1
fi
mv "$_TMP/out.json" "$OUTPUT_JSON"

aws_finish
