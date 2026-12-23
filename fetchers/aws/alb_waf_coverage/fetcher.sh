#!/bin/bash
# AWS — which Application Load Balancers have a WAFv2 Web ACL, checked from both sides, and each such Web ACL's rules.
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
jq -r '[.[] | select(. != null)] | unique_by(.ARN) | .[] | [.Name, .Id, .ARN] | @tsv' "$_TMP/assoc.json" > "$_TMP/web_acls.tsv"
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
done < "$_TMP/web_acls.tsv"

# The other side: Web ACL ARN -> the ALB ARNs it lists. A failed read leaves the ARN out.
echo '{}' > "$_TMP/listed.json"
while IFS=$'\t' read -r acl_name _ acl_arn; do
    [ -n "$acl_arn" ] || continue
    if aws wafv2 list-resources-for-web-acl --web-acl-arn "$acl_arn" \
         --resource-type APPLICATION_LOAD_BALANCER --query 'ResourceArns' --output json > "$_TMP/one.json" 2>/dev/null \
       && jq --arg acl "$acl_arn" --slurpfile r "$_TMP/one.json" '.[$acl] = ($r[0] // [])' "$_TMP/listed.json" > "$_TMP/new"; then
        mv "$_TMP/new" "$_TMP/listed.json"
    else
        fail "aws wafv2 list-resources-for-web-acl ($acl_name) failed"
    fi
done < "$_TMP/web_acls.tsv"

if ! jq -n \
  --arg profile "$PROFILE" --arg region "$REGION" --arg datetime "$DATETIME" \
  --arg account_id "$ACCOUNT_ID" --arg arn "$ARN" \
  --argjson albs_ok "$ALBS_OK" \
  --slurpfile albs "$_TMP/albs.json" \
  --slurpfile assoc "$_TMP/assoc.json" \
  --slurpfile acls "$_TMP/acls.json" \
  --slurpfile listed "$_TMP/listed.json" '
  ($assoc[0]) as $assoc
  | ($listed[0]) as $listed
  # count <records> <filter>: null when any record it covers has an unread HasWebAcl.
  | def count(rs; f): if any(rs[]; .HasWebAcl == null) then null else [rs[] | select(f)] | length end;
  (if $albs_ok then [$albs[0][] | .LoadBalancerArn as $lb | . + (
      if $assoc | has($lb)
      then $assoc[$lb] as $w | {HasWebAcl: ($w != null), WebAclArn: $w.ARN, WebAclName: $w.Name,
        # Does the attached Web ACL list this ALB too? null without a Web ACL or when its list was unread.
        ListedByWebAcl: (if $w != null and ($listed | has($w.ARN)) then ($listed[$w.ARN] | index($lb) != null) else null end)}
      else {HasWebAcl: null, WebAclArn: null, WebAclName: null, ListedByWebAcl: null} end
    )] else null end) as $lbs
  | ([$lbs[]? | select(.Scheme == "internet-facing")]) as $public
  | ([$lbs[]? | {key: .LoadBalancerArn, value: .}] | from_entries) as $by_arn
  # Pairs a Web ACL lists whose ALB does not name that Web ACL back.
  | ([$listed | to_entries[] | .key as $acl | .value[] | select($by_arn[.].WebAclArn != $acl)]) as $one_sided
  # count2 <records>: ALBs confirmed from both sides; null when any it covers is unread from either side.
  | def count2(rs): if any(rs[]; .HasWebAcl == null or (.HasWebAcl and .ListedByWebAcl == null)) then null
      else [rs[] | select(.ListedByWebAcl == true)] | length end;
  {
      metadata: {profile: $profile, region: $region, datetime: $datetime, account_id: $account_id, arn: $arn},
      results: {
        load_balancers: $lbs,
        web_acls: (if $albs_ok then [$acls[0][] | .ARN as $acl | . + {LoadBalancers: (
            if $listed | has($acl)
            then [$listed[$acl][] | {LoadBalancerArn: ., Name: $by_arn[.].Name, Scheme: $by_arn[.].Scheme}]
            else null end)}] else null end),
        summary: (if $lbs == null then {
            total_albs: null, internet_facing_albs: null,
            albs_with_web_acl: null, albs_without_web_acl: null,
            internet_facing_albs_without_web_acl: null,
            albs_unread: null, total_web_acls: null,
            albs_confirmed_both_ways: null, internet_facing_albs_confirmed_both_ways: null,
            all_internet_facing_albs_confirmed_both_ways: null,
            albs_not_listed_by_their_web_acl: null, web_acl_listings_not_matched: null,
            web_acl_listings_unread: null
          } else {
            total_albs: ($lbs | length),
            internet_facing_albs: ($public | length),
            albs_with_web_acl: count($lbs; .HasWebAcl == true),
            albs_without_web_acl: count($lbs; .HasWebAcl == false),
            internet_facing_albs_without_web_acl: count($public; .HasWebAcl == false),
            albs_unread: ([$lbs[] | select(.HasWebAcl == null)] | length),
            total_web_acls: ($acls[0] | length),
            albs_confirmed_both_ways: count2($lbs),
            internet_facing_albs_confirmed_both_ways: count2($public),
            # null, not true, when there is no internet-facing ALB to confirm.
            all_internet_facing_albs_confirmed_both_ways:
              (count2($public) as $n | if $n == null or ($public | length) == 0 then null else $n == ($public | length) end),
            # Both null when any ALB is unread from either side: an unread list is not an empty one.
            albs_not_listed_by_their_web_acl:
              (if count2($lbs) == null then null else [$lbs[] | select(.ListedByWebAcl == false)] | length end),
            web_acl_listings_not_matched: (if count2($lbs) == null then null else $one_sided | length end),
            web_acl_listings_unread: ([$acls[0][] | select(.ARN as $acl | $listed | has($acl) | not)] | length)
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
