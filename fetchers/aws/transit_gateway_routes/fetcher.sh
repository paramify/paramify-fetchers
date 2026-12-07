#!/bin/bash
# Lists Transit Gateways, their route tables, and per-table routes (active and
# blackhole) as evidence of network segmentation and routing configuration.
# Output: $EVIDENCE_DIR/aws_transit_gateway_routes.json
# Optional env (else the AWS CLI ambient identity/region): AWS_PROFILE, AWS_DEFAULT_REGION
# Required tools: aws, jq

set -o pipefail

[ -f .env ] && { set -a; . .env; set +a; }

OUTPUT_DIR="${EVIDENCE_DIR:-./evidence}"
mkdir -p "$OUTPUT_DIR"

source "$(dirname "$0")/../_shared/aws.sh"

_TARGET_ID="$(aws_target_id "$REGION")"
OUTPUT_JSON="$OUTPUT_DIR/aws_transit_gateway_routes_${_TARGET_ID}.json"
_FETCHER_TMP_JSON="$(mktemp -t aws_transit_gateway_routes.XXXXXX.json)"
_FAILURE_LOG="$(mktemp -t aws_transit_gateway_routes_fail.XXXXXX)"
_TGW_JSON="$(mktemp -t aws_transit_gateways.XXXXXX.json)"
trap 'rm -f "$_FETCHER_TMP_JSON" "$_FAILURE_LOG" "$_AWS_ERR_LOG" "$_TGW_JSON"' EXIT

log_info()  { printf '%s INFO  aws_transit_gateway_routes %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }
log_error() { printf '%s ERROR aws_transit_gateway_routes %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }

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
  '{"metadata":{"profile":$profile,"region":$region,"datetime":$datetime,"account_id":$account_id,"arn":$arn},"results":{"transit_gateways":[],"summary":{}}}' \
  > "$OUTPUT_JSON"

log_info "Collecting Transit Gateway route tables and routes"

gateways=$(aws ec2 describe-transit-gateways \
    --query 'TransitGateways[*].{TransitGatewayId:TransitGatewayId,TransitGatewayArn:TransitGatewayArn,Description:Description,State:State,OwnerId:OwnerId}' \
    --output json 2>/dev/null)
if [ $? -ne 0 ]; then
    echo "aws ec2 describe-transit-gateways failed" >> "$_FAILURE_LOG"
    gateways='[]'
fi

tgw_count=$(echo "$gateways" | jq 'length')
total_route_tables=0
total_routes=0
total_blackhole=0
total_static=0
total_propagated=0

printf '[]' > "$_TGW_JSON"

while IFS= read -r tgw_id; do
    route_tables=$(aws ec2 describe-transit-gateway-route-tables \
        --filters "Name=transit-gateway-id,Values=$tgw_id" \
        --query 'TransitGatewayRouteTables[*].{TransitGatewayRouteTableId:TransitGatewayRouteTableId,State:State,DefaultAssociationRouteTable:DefaultAssociationRouteTable,DefaultPropagationRouteTable:DefaultPropagationRouteTable}' \
        --output json 2>/dev/null)
    if [ $? -ne 0 ]; then
        echo "aws ec2 describe-transit-gateway-route-tables ($tgw_id) failed" >> "$_FAILURE_LOG"
        route_tables='[]'
    fi

    rt_results='[]'
    while IFS= read -r rt_id; do
        # search-transit-gateway-routes requires --filters; fetch active and blackhole
        # routes. AdditionalRoutesAvailable=true means results are truncated at 1000.
        routes_resp=$(aws ec2 search-transit-gateway-routes \
            --transit-gateway-route-table-id "$rt_id" \
            --filters 'Name=state,Values=active,blackhole' \
            --output json 2>/dev/null)
        if [ $? -ne 0 ]; then
            echo "aws ec2 search-transit-gateway-routes ($rt_id) failed" >> "$_FAILURE_LOG"
            routes_resp='{"Routes":[],"AdditionalRoutesAvailable":false}'
        fi

        routes=$(echo "$routes_resp" | jq '.Routes // []')
        routes_truncated=false
        if [ "$(echo "$routes_resp" | jq '.AdditionalRoutesAvailable // false')" = "true" ]; then
            log_error "Route table $rt_id has more than 1000 routes; results are partial"
            echo "search-transit-gateway-routes ($rt_id) truncated at 1000 routes; AdditionalRoutesAvailable=true" >> "$_FAILURE_LOG"
            routes_truncated=true
        fi

        rt_total=$(echo "$routes" | jq 'length')
        rt_blackhole=$(echo "$routes" | jq '[.[] | select(.State == "blackhole")] | length')
        rt_static=$(echo "$routes" | jq '[.[] | select(.Type == "static")] | length')
        rt_propagated=$(echo "$routes" | jq '[.[] | select(.Type == "propagated")] | length')

        total_route_tables=$((total_route_tables + 1))
        total_routes=$((total_routes + rt_total))
        total_blackhole=$((total_blackhole + rt_blackhole))
        total_static=$((total_static + rt_static))
        total_propagated=$((total_propagated + rt_propagated))

        rt_meta=$(echo "$route_tables" | jq --arg id "$rt_id" '.[] | select(.TransitGatewayRouteTableId == $id)')
        rt_obj=$(echo "$rt_meta" | jq \
            --argjson routes "$routes" \
            --arg total "$rt_total" \
            --arg blackhole "$rt_blackhole" \
            --arg static "$rt_static" \
            --arg propagated "$rt_propagated" \
            --argjson truncated "$routes_truncated" \
            '. + {
                "routes_truncated": $truncated,
                "routes": $routes,
                "summary": {
                    "total_routes":      ($total      | tonumber),
                    "static_routes":     ($static     | tonumber),
                    "propagated_routes": ($propagated | tonumber),
                    "blackhole_routes":  ($blackhole  | tonumber)
                }
            }')

        rt_results=$(echo "$rt_results" | jq --argjson rt "$rt_obj" '. + [$rt]')
    done < <(echo "$route_tables" | jq -r '.[].TransitGatewayRouteTableId')

    tgw_meta=$(echo "$gateways" | jq --arg id "$tgw_id" '.[] | select(.TransitGatewayId == $id)')
    tgw_obj=$(echo "$tgw_meta" | jq --argjson rts "$rt_results" '. + {"route_tables": $rts}')
    jq --argjson tgw "$tgw_obj" '. + [$tgw]' "$_TGW_JSON" > "$_FETCHER_TMP_JSON" && mv "$_FETCHER_TMP_JSON" "$_TGW_JSON"
done < <(echo "$gateways" | jq -r '.[].TransitGatewayId')

jq --slurpfile tgws "$_TGW_JSON" \
   --arg tgw_count   "$tgw_count" \
   --arg rt_count    "$total_route_tables" \
   --arg route_count "$total_routes" \
   --arg blackhole   "$total_blackhole" \
   --arg static      "$total_static" \
   --arg propagated  "$total_propagated" \
   '.results = {
       "transit_gateways": ($tgws[0] // []),
       "summary": {
         "total_gateways":     ($tgw_count   | tonumber),
         "total_route_tables": ($rt_count    | tonumber),
         "total_routes":       ($route_count | tonumber),
         "static_routes":      ($static      | tonumber),
         "propagated_routes":  ($propagated  | tonumber),
         "blackhole_routes":   ($blackhole   | tonumber)
       }
   }' "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON"

log_info "Evidence saved to $OUTPUT_JSON (gateways: $tgw_count, route tables: $total_route_tables, routes: $total_routes, blackhole: $total_blackhole)"

aws_finish
