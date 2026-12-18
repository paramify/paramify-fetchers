#!/bin/bash
#
# AWS — VPC Network Segmentation
#
# Lists VPCs, subnets, peering connections, endpoints, route tables, internet
# gateways and NAT gateways, and the route table each subnet uses, to document
# network topology, segmentation and the path that traffic takes.
#
# Output: $EVIDENCE_DIR/aws_vpc_network_segmentation_<target>.json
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
OUTPUT_JSON="$OUTPUT_DIR/aws_vpc_network_segmentation_${_TARGET_ID}.json"
_FETCHER_TMP_JSON="$(mktemp -t aws_vpc_network_segmentation.XXXXXX.json)"
_FAILURE_LOG="$(mktemp -t aws_vpc_network_segmentation_fail.XXXXXX)"
trap 'rm -f "$_FETCHER_TMP_JSON" "$_FAILURE_LOG" "$_AWS_ERR_LOG"' EXIT

log_info() { printf '%s INFO aws_vpc_network_segmentation %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }
log_error() { printf '%s ERROR aws_vpc_network_segmentation %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }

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
  '{"metadata": {"profile": $profile, "region": $region, "datetime": $datetime, "account_id": $account_id, "arn": $arn}, "results": []}' \
  > "$OUTPUT_JSON"

# Each list reaches jq on stdin, not --argjson: in a Landing Zone Accelerator
# network account, hundreds of shared subnets or endpoints with their tags run
# past Linux's 128 KiB argv limit, and the merge would silently not happen.

# VPCs — top-level network boundaries (id, CIDR, default flag).
vpcs=$(aws ec2 describe-vpcs \
    --query 'Vpcs[*].{VpcId:VpcId,CidrBlock:CidrBlock,IsDefault:IsDefault,State:State,Tags:Tags}' \
    --output json 2>/dev/null)
if [ $? -ne 0 ]; then
    echo "aws ec2 describe-vpcs failed" >> "$_FAILURE_LOG"
    log_error "Failed to describe VPCs"
else
    printf '%s' "$vpcs" | jq --slurpfile data /dev/stdin '.results += [{"ResourceType":"Vpcs","Items":$data[0]}]' "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON"
fi

# Subnets — segmentation within a VPC (CIDR, AZ, public-IP-on-launch).
subnets=$(aws ec2 describe-subnets \
    --query 'Subnets[*].{SubnetId:SubnetId,VpcId:VpcId,CidrBlock:CidrBlock,AvailabilityZone:AvailabilityZone,DefaultForAz:DefaultForAz,MapPublicIpOnLaunch:MapPublicIpOnLaunch,Tags:Tags}' \
    --output json 2>/dev/null)
if [ $? -ne 0 ]; then
    echo "aws ec2 describe-subnets failed" >> "$_FAILURE_LOG"
    log_error "Failed to describe subnets"
else
    printf '%s' "$subnets" | jq --slurpfile data /dev/stdin '.results += [{"ResourceType":"Subnets","Items":$data[0]}]' "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON"
fi

# Peering connections — cross-VPC reachability that crosses segmentation boundaries.
peerings=$(aws ec2 describe-vpc-peering-connections \
    --query 'VpcPeeringConnections[*].{VpcPeeringConnectionId:VpcPeeringConnectionId,Status:Status.Code,RequesterVpc:RequesterVpcInfo.VpcId,RequesterCidr:RequesterVpcInfo.CidrBlock,AccepterVpc:AccepterVpcInfo.VpcId,AccepterCidr:AccepterVpcInfo.CidrBlock,Tags:Tags}' \
    --output json 2>/dev/null)
if [ $? -ne 0 ]; then
    echo "aws ec2 describe-vpc-peering-connections failed" >> "$_FAILURE_LOG"
    log_error "Failed to describe VPC peering connections"
else
    printf '%s' "$peerings" | jq --slurpfile data /dev/stdin '.results += [{"ResourceType":"VpcPeeringConnections","Items":$data[0]}]' "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON"
fi

# Endpoints — private service access paths into the VPC.
endpoints=$(aws ec2 describe-vpc-endpoints \
    --query 'VpcEndpoints[*].{VpcEndpointId:VpcEndpointId,VpcId:VpcId,ServiceName:ServiceName,VpcEndpointType:VpcEndpointType,State:State,SubnetIds:SubnetIds,OwnerId:OwnerId,Tags:Tags}' \
    --output json 2>/dev/null)
if [ $? -ne 0 ]; then
    echo "aws ec2 describe-vpc-endpoints failed" >> "$_FAILURE_LOG"
    log_error "Failed to describe VPC endpoints"
else
    printf '%s' "$endpoints" | jq --slurpfile data /dev/stdin '.results += [{"ResourceType":"VpcEndpoints","Items":$data[0]}]' "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON"
fi

# add_results <resource-type> <jq-filter> — adds one entry to the evidence. Call
# it with the response on a here-string, never at the end of a pipe: in a pipe it
# runs in a subshell, and its exit 1 would not stop the run. The
# filter reads the AWS response on stdin as $data[0] and the evidence so far as
# `.`, so it can join to the entries above. A failed call passes no response:
# the entry is still written, with Items null, so "could not read" never looks
# like "none".
add_results() {
    jq --arg type "$1" --slurpfile data /dev/stdin '
        def items($t): [.results[] | select(.ResourceType == $t) | .Items][0];
        (if ($data | length) == 0 then null else ('"$2"') end) as $items
        | .results += [{"ResourceType": $type, "Items": $items}]' \
        "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON" || {
        aws_report_render_failed "could not add $1 to $OUTPUT_JSON"
        exit 1
    }
}

# Route tables — where each subnet, and each gateway (an edge association),
# sends its traffic. A route names its target in one of a dozen fields; they
# become one TargetType and TargetId. A target field this script does not know
# gives TargetType "other", with the AWS field name in TargetField. A firewall
# endpoint and an S3 gateway endpoint are both "vpce-" targets, so TargetEndpointType says which kind it is
# (null when the endpoint is not in the VpcEndpoints entry above).
route_tables=$(aws ec2 describe-route-tables --output json 2>/dev/null)
if [ $? -ne 0 ]; then
    echo "aws ec2 describe-route-tables failed" >> "$_FAILURE_LOG"
    log_error "Failed to describe route tables"
    route_tables=""
fi
add_results RouteTables '
    (reduce (items("VpcEndpoints") // [])[] as $e ({}; .[$e.VpcEndpointId] = $e.VpcEndpointType)) as $endpoint_types
    | [$data[0].RouteTables[]? | {
        RouteTableId, VpcId, OwnerId,
        Associations: [.Associations[]? | {RouteTableAssociationId, Main, SubnetId, GatewayId, State: .AssociationState.State}],
        Routes: [.Routes[]?
            | (if .GatewayId == "local" then ["local", .GatewayId]
               elif .GatewayId != null then
                   [({"igw": "internet-gateway", "vgw": "virtual-private-gateway", "vpce": "vpc-endpoint"}
                     [.GatewayId | split("-")[0]] // "other-gateway"), .GatewayId]
               elif .NatGatewayId != null then ["nat-gateway", .NatGatewayId]
               elif .EgressOnlyInternetGatewayId != null then ["egress-only-internet-gateway", .EgressOnlyInternetGatewayId]
               elif .TransitGatewayId != null then ["transit-gateway", .TransitGatewayId]
               elif .VpcPeeringConnectionId != null then ["vpc-peering-connection", .VpcPeeringConnectionId]
               elif .InstanceId != null then ["instance", .InstanceId]
               elif .NetworkInterfaceId != null then ["network-interface", .NetworkInterfaceId]
               elif .LocalGatewayId != null then ["local-gateway", .LocalGatewayId]
               elif .CarrierGatewayId != null then ["carrier-gateway", .CarrierGatewayId]
               elif .CoreNetworkArn != null then ["core-network", .CoreNetworkArn]
               elif .OdbNetworkArn != null then ["odb-network", .OdbNetworkArn]
               else ([to_entries[] | select(.value != null and (.key | test("(Id|Arn)$"))
                      and (.key | IN("DestinationPrefixListId", "InstanceOwnerId") | not))][0]
                     | if . == null then [null, null, null] else ["other", .value, .key] end) end) as $target
            | {
                Destination: (.DestinationCidrBlock // .DestinationIpv6CidrBlock // .DestinationPrefixListId),
                TargetType: $target[0],
                TargetId: $target[1],
                TargetEndpointType: (if $target[0] == "vpc-endpoint" then $endpoint_types[$target[1]] else null end),
                TargetField: (if $target[0] == "other" then $target[2] else null end),
                State, Origin}],
        Tags}]' <<<"$route_tables"

# Internet gateways — where a VPC meets the internet. EdgeRouteTableIds is the
# route table that steers traffic arriving from the internet, for example to a
# firewall endpoint: [] means that there is none, null that the route tables
# could not be read.
internet_gateways=$(aws ec2 describe-internet-gateways --output json 2>/dev/null)
if [ $? -ne 0 ]; then
    echo "aws ec2 describe-internet-gateways failed" >> "$_FAILURE_LOG"
    log_error "Failed to describe internet gateways"
    internet_gateways=""
fi
add_results InternetGateways '
    items("RouteTables") as $tables
    | [$data[0].InternetGateways[]? | .InternetGatewayId as $id | {
        InternetGatewayId, OwnerId,
        Attachments: [.Attachments[]? | {VpcId, State}],
        EdgeRouteTableIds: (if $tables == null then null
            else [$tables[] | select(any(.Associations[]; .GatewayId == $id
                and (.State == null or .State == "associated" or .State == "associating"))) | .RouteTableId] end),
        Tags}]' <<<"$internet_gateways"

# NAT gateways — a private subnet often reaches the internet through one, so its
# path continues at the subnet that holds the NAT gateway.
nat_gateways=$(aws ec2 describe-nat-gateways --output json 2>/dev/null)
if [ $? -ne 0 ]; then
    echo "aws ec2 describe-nat-gateways failed" >> "$_FAILURE_LOG"
    log_error "Failed to describe NAT gateways"
    nat_gateways=""
fi
add_results NatGateways '
    [$data[0].NatGateways[]? | {NatGatewayId, VpcId, SubnetId, ConnectivityType, AvailabilityMode, RouteTableId, State, Tags}]' <<<"$nat_gateways"

# The route table that each subnet uses. AWS returns an association only when it
# is explicit; a subnet without one uses the main route table of its VPC, so the
# join is made here, from the entries above. RouteTableSource is null when
# neither table was returned.
add_results SubnetRouteTables '
    items("Subnets") as $subnets | items("RouteTables") as $tables
    | if $subnets == null or $tables == null then null else
        (reduce ($tables[] | . as $t | .Associations[]
                 | select(.SubnetId != null and (.State == null or .State == "associated" or .State == "associating"))
                 | [.SubnetId, $t]) as [$id, $t] ({}; .[$id] = $t)) as $explicit
        | (reduce ($tables[] | select(any(.Associations[]; .Main == true))) as $t ({}; .[$t.VpcId] = $t)) as $main
        | [$subnets[] | ($explicit[.SubnetId] // $main[.VpcId]) as $table | {
            SubnetId, VpcId,
            RouteTableId: $table.RouteTableId,
            RouteTableSource: (if $explicit[.SubnetId] != null then "explicit" elif $table != null then "main" else null end),
            DirectInternetGatewayRoute: (if $table == null then null
                else any($table.Routes[]; .TargetType == "internet-gateway" and .State == "active") end),
            InternetGatewayRoutes: (if $table == null then null
                else [$table.Routes[] | select(.TargetType == "internet-gateway")] end),
            DefaultRoutes: (if $table == null then null
                else [$table.Routes[] | select(.Destination == "0.0.0.0/0" or .Destination == "::/0")] end)}]
      end' <<<'{}'

aws_finish
