#!/bin/bash
# AWS — Client VPN destination CIDR segmentation: per endpoint, its authorization rules and routes.
# Output: $EVIDENCE_DIR/aws_client_vpn_destination_cidr_segmentation_<target>.json

set -o pipefail

[ -f .env ] && { set -a; . .env; set +a; }

OUTPUT_DIR="${EVIDENCE_DIR:-./evidence}"
mkdir -p "$OUTPUT_DIR"

source "$(dirname "$0")/../_shared/aws.sh"

_TARGET_ID="$(aws_target_id "$REGION")"
OUTPUT_JSON="$OUTPUT_DIR/aws_client_vpn_destination_cidr_segmentation_${_TARGET_ID}.json"
_TMP="$(mktemp -d -t aws_client_vpn_cidr.XXXXXX)"
_FAILURE_LOG="$_TMP/failures"
: > "$_FAILURE_LOG"
trap 'rm -rf "$_TMP" "$_AWS_ERR_LOG"' EXIT

log_info()  { printf '%s INFO  aws_client_vpn_destination_cidr_segmentation %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }
log_error() { printf '%s ERROR aws_client_vpn_destination_cidr_segmentation %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }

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

ENDPOINTS_OK=true
if ! aws ec2 describe-client-vpn-endpoints --query "ClientVpnEndpoints[*].{
      Id:ClientVpnEndpointId,
      Name:Tags[?Key=='Name']|[0].Value,
      Status:Status.Code,
      VpcId:VpcId,
      ClientCidrBlock:ClientCidrBlock,
      SplitTunnel:SplitTunnel,
      SecurityGroupIds:SecurityGroupIds
    }" --output json > "$_TMP/endpoints.json" 2>/dev/null; then
    fail "aws ec2 describe-client-vpn-endpoints failed"
    ENDPOINTS_OK=false
    echo '[]' > "$_TMP/endpoints.json"
fi

# Keyed by endpoint id; a failed call leaves its key out, so that list reads null.
echo '{}' > "$_TMP/rules.json"
echo '{}' > "$_TMP/routes.json"

# per_endpoint <store> <label> <aws args...> — adds the call's output under $id.
per_endpoint() {
    local store="$1" label="$2"; shift 2
    if aws "$@" --client-vpn-endpoint-id "$id" --output json > "$_TMP/one.json" 2>/dev/null \
       && jq --arg id "$id" --slurpfile r "$_TMP/one.json" '.[$id] = ($r[0] // [])' "$_TMP/$store.json" > "$_TMP/new"; then
        mv "$_TMP/new" "$_TMP/$store.json"
    else
        fail "aws ec2 $label ($id) failed"
    fi
}

for id in $(jq -r '.[].Id' "$_TMP/endpoints.json"); do
    per_endpoint rules describe-client-vpn-authorization-rules \
        ec2 describe-client-vpn-authorization-rules \
        --query "AuthorizationRules[*].{DestinationCidr:DestinationCidr,AuthorizeAllGroups:AccessAll,AccessGroupId:GroupId,Description:Description,Status:Status.Code}"
    per_endpoint routes describe-client-vpn-routes \
        ec2 describe-client-vpn-routes \
        --query "Routes[*].{DestinationCidr:DestinationCidr,TargetSubnet:TargetSubnet,Origin:Origin,Type:Type,Description:Description,Status:Status.Code}"
done

if ! jq -n \
  --arg profile "$PROFILE" --arg region "$REGION" --arg datetime "$DATETIME" \
  --arg account_id "$ACCOUNT_ID" --arg arn "$ARN" \
  --argjson endpoints_ok "$ENDPOINTS_OK" \
  --slurpfile endpoints "$_TMP/endpoints.json" \
  --slurpfile rules "$_TMP/rules.json" \
  --slurpfile routes "$_TMP/routes.json" '
  def any_destination: . == "0.0.0.0/0" or . == "::/0";
  # count <lists> <filter>: null when any list is unread, else the matches across all.
  def count(lists; f): if any(lists[]; . == null) then null else [lists[][] | select(f)] | length end;
  ($rules[0]) as $rules | ($routes[0]) as $routes
  | (if $endpoints_ok then [$endpoints[0][] | . + {
        Name: (.Name // ""),
        AuthorizationRules: $rules[.Id],
        Routes: $routes[.Id]
      }] else null end) as $eps
  | {
      metadata: {profile: $profile, region: $region, datetime: $datetime, account_id: $account_id, arn: $arn},
      results: {
        client_vpn_endpoints: $eps,
        summary: (if $eps == null then {
            total_endpoints: null, split_tunnel_endpoints: null,
            total_authorization_rules: null, rules_to_any_destination: null,
            rules_authorizing_all_groups: null, endpoints_without_authorization_rules: null,
            total_routes: null, routes_to_any_destination: null,
            endpoints_with_unread_lists: null
          } else
            ([$eps[].AuthorizationRules]) as $r | ([$eps[].Routes]) as $t
            | {
                total_endpoints: ($eps | length),
                split_tunnel_endpoints: ([$eps[] | select(.SplitTunnel == true)] | length),
                total_authorization_rules: count($r; true),
                rules_to_any_destination: count($r; .DestinationCidr | any_destination),
                rules_authorizing_all_groups: count($r; .AuthorizeAllGroups == true),
                endpoints_without_authorization_rules: ([$eps[] | select(.AuthorizationRules == [])] | length),
                total_routes: count($t; true),
                routes_to_any_destination: count($t; .DestinationCidr | any_destination),
                endpoints_with_unread_lists: ([$eps[] | select(.AuthorizationRules == null or .Routes == null)] | length)
              }
          end)
      }
    }' > "$_TMP/out.json"; then
    fail "building the evidence JSON failed"
    jq -n --arg profile "$PROFILE" --arg region "$REGION" --arg datetime "$DATETIME" \
        --arg account_id "$ACCOUNT_ID" --arg arn "$ARN" \
        '{metadata: {profile: $profile, region: $region, datetime: $datetime, account_id: $account_id, arn: $arn},
          results: {client_vpn_endpoints: null, summary: null}}' > "$_TMP/out.json"
    mv "$_TMP/out.json" "$OUTPUT_JSON"
    aws_report_render_failed "building the evidence JSON failed"
    exit 1
fi
mv "$_TMP/out.json" "$OUTPUT_JSON"

aws_finish
