#!/bin/bash
# Direct Connect connections, LAGs, virtual interfaces and gateways, and site-to-site VPN connections and customer gateways.

set -o pipefail

[ -f .env ] && { set -a; . .env; set +a; }

OUTPUT_DIR="${EVIDENCE_DIR:-./evidence}"
mkdir -p "$OUTPUT_DIR"

source "$(dirname "$0")/../_shared/aws.sh"

_TARGET_ID="$(aws_target_id "$REGION")"
OUTPUT_JSON="$OUTPUT_DIR/aws_direct_connect_vpn_${_TARGET_ID}.json"
_TMP="$(mktemp -d -t aws_dx_vpn.XXXXXX)"
_FAILURE_LOG="$_TMP/failures"
_API_FAILURES="$_TMP/api_failures"
_ERR="$_TMP/err"
: > "$_FAILURE_LOG"
: > "$_API_FAILURES"
trap 'rm -rf "$_TMP" "$_AWS_ERR_LOG"' EXIT

log_info() { printf '%s INFO aws_direct_connect_vpn %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }
log_error() { printf '%s ERROR aws_direct_connect_vpn %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }

# record_failure <operation> <label> — reads the AWS error text from $_ERR.
record_failure() {
    local msg
    echo "$2" >> "$_FAILURE_LOG"
    msg="$(tr '\n\r\t' '   ' < "$_ERR" | tr -s ' ' | cut -c1-500)"
    jq -cn --arg op "$1" --arg type "$(aws_classify_code "$_ERR")" --arg msg "${msg:-$2}" \
        '{operation: $op, type: $type, message: $msg}' >> "$_API_FAILURES"
    log_error "$2"
}

# collect_pages <out-file> <result-key> <aws args...> — follows nextToken until
# the last page and writes the merged list to <out-file>. Returns non-zero, with
# the reason in $_ERR, when any page fails; nothing is written then.
collect_pages() {
    local out="$1" key="$2" token="" next pages="$_TMP/pages" page="$_TMP/page"
    shift 2
    : > "$pages"
    while :; do
        if [ -n "$token" ]; then
            aws "$@" --next-token "$token" --output json > "$page" 2>"$_ERR" || return 1
        else
            aws "$@" --output json > "$page" 2>"$_ERR" || return 1
        fi
        if ! jq -e 'type == "object"' "$page" >/dev/null 2>&1; then
            echo "the response was not a JSON object" > "$_ERR"
            return 1
        fi
        cat "$page" >> "$pages"
        next=$(jq -r '.nextToken // empty' "$page")
        [ -z "$next" ] && break
        if [ "$next" = "$token" ]; then
            echo "the same page token came back twice" > "$_ERR"
            return 1
        fi
        token="$next"
    done
    jq -s --arg k "$key" '[.[] | (.[$k] // [])[]]' "$pages" > "$out"
}

# The Direct Connect endpoint could not be reached, or AWS says it has none here.
# A proxy or DNS rule that blocks only this endpoint gives the same text, so
# this alone is not "unsupported": dx_not_offered must confirm it.
dx_no_endpoint() {
    grep -qiE 'Could not connect to the endpoint URL: "?https?://directconnect\.|not (currently )?(supported|available) in (this|the) region|UnsupportedOperation|UnknownEndpoint' "$1"
}

# dx_not_offered <region> -- true only when the public SSM list of the regions
# that offer Direct Connect was read, is not empty, and does not name <region>.
dx_not_offered() {
    local regions
    [ -n "$1" ] || return 1
    regions=$(aws ssm get-parameters-by-path \
        --path /aws/service/global-infrastructure/services/directconnect/regions \
        --output json 2>/dev/null) || return 1
    printf '%s' "$regions" | jq -e '[.Parameters[]?.Value] | length > 0' >/dev/null 2>&1 || return 1
    ! printf '%s' "$regions" | jq -e --arg r "$1" '[.Parameters[]?.Value] | index($r) != null' >/dev/null 2>&1
}

CALLER_IDENTITY=$(aws sts get-caller-identity --output json 2>"$_ERR")
if [ $? -ne 0 ]; then
    record_failure "sts:GetCallerIdentity" "aws sts get-caller-identity failed"
    CALLER_IDENTITY='{"Account":"unknown","Arn":"unknown"}'
fi
ACCOUNT_ID=$(echo "$CALLER_IDENTITY" | jq -r '.Account // "unknown"')
ARN=$(echo "$CALLER_IDENTITY" | jq -r '.Arn // "unknown"')
DATETIME=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

# The query keeps the response's own shape but leaves out PreSharedKey and
# CustomerGatewayConfiguration (which repeats the key), so they never leave the CLI.
VPN_QUERY='{VpnConnections: VpnConnections[].{
  VpnConnectionId: VpnConnectionId, State: State, Type: Type, Category: Category,
  CustomerGatewayId: CustomerGatewayId, VpnGatewayId: VpnGatewayId,
  TransitGatewayId: TransitGatewayId, VpnConcentratorId: VpnConcentratorId, CoreNetworkArn: CoreNetworkArn,
  GatewayAssociationState: GatewayAssociationState, PreSharedKeyArn: PreSharedKeyArn,
  Tags: Tags, Routes: Routes, VgwTelemetry: VgwTelemetry,
  Options: Options.{
    StaticRoutesOnly: StaticRoutesOnly, EnableAcceleration: EnableAcceleration,
    LocalIpv4NetworkCidr: LocalIpv4NetworkCidr, RemoteIpv4NetworkCidr: RemoteIpv4NetworkCidr,
    LocalIpv6NetworkCidr: LocalIpv6NetworkCidr, RemoteIpv6NetworkCidr: RemoteIpv6NetworkCidr,
    OutsideIpAddressType: OutsideIpAddressType, TunnelInsideIpVersion: TunnelInsideIpVersion,
    TunnelOptions: TunnelOptions[].{
      OutsideIpAddress: OutsideIpAddress, TunnelInsideCidr: TunnelInsideCidr,
      TunnelInsideIpv6Cidr: TunnelInsideIpv6Cidr,
      IkeVersions: IkeVersions,
      Phase1EncryptionAlgorithms: Phase1EncryptionAlgorithms,
      Phase2EncryptionAlgorithms: Phase2EncryptionAlgorithms,
      Phase1IntegrityAlgorithms: Phase1IntegrityAlgorithms,
      Phase2IntegrityAlgorithms: Phase2IntegrityAlgorithms,
      Phase1DHGroupNumbers: Phase1DHGroupNumbers, Phase2DHGroupNumbers: Phase2DHGroupNumbers,
      Phase1LifetimeSeconds: Phase1LifetimeSeconds, Phase2LifetimeSeconds: Phase2LifetimeSeconds,
      RekeyMarginTimeSeconds: RekeyMarginTimeSeconds, RekeyFuzzPercentage: RekeyFuzzPercentage,
      ReplayWindowSize: ReplayWindowSize,
      DpdTimeoutSeconds: DpdTimeoutSeconds, DpdTimeoutAction: DpdTimeoutAction,
      StartupAction: StartupAction, LogOptions: LogOptions,
      EnableTunnelLifecycleControl: EnableTunnelLifecycleControl}}}}'

# The same for a virtual interface: authKey and customerRouterConfig carry the BGP key.
VIF_QUERY='{nextToken: nextToken, virtualInterfaces: virtualInterfaces[].{
  virtualInterfaceId: virtualInterfaceId, virtualInterfaceName: virtualInterfaceName,
  virtualInterfaceType: virtualInterfaceType, virtualInterfaceState: virtualInterfaceState,
  vlan: vlan, connectionId: connectionId, virtualGatewayId: virtualGatewayId,
  directConnectGatewayId: directConnectGatewayId, addressFamily: addressFamily,
  asn: asn, asnLong: asnLong, amazonSideAsn: amazonSideAsn, mtu: mtu,
  jumboFrameCapable: jumboFrameCapable, siteLinkEnabled: siteLinkEnabled,
  region: region, location: location, ownerAccount: ownerAccount,
  routeFilterPrefixes: routeFilterPrefixes,
  bgpPeers: bgpPeers[].{bgpPeerId: bgpPeerId, addressFamily: addressFamily, asn: asn,
    asnLong: asnLong, bgpPeerState: bgpPeerState, bgpStatus: bgpStatus}}}'

# Site-to-site VPN. Both lists are one call each; EC2 does not page them.
if aws ec2 describe-vpn-connections --query "$VPN_QUERY" --output json > "$_TMP/vpn_raw.json" 2>"$_ERR" \
   && jq -e 'type == "object"' "$_TMP/vpn_raw.json" >/dev/null 2>&1; then
    jq '.VpnConnections // []' "$_TMP/vpn_raw.json" > "$_TMP/vpn.json"
else
    [ -s "$_ERR" ] || echo "the response was not a JSON object" > "$_ERR"
    record_failure "ec2:DescribeVpnConnections" "aws ec2 describe-vpn-connections failed"
    echo null > "$_TMP/vpn.json"
fi
rm -f "$_TMP/vpn_raw.json"

if aws ec2 describe-customer-gateways --output json > "$_TMP/cgw_raw.json" 2>"$_ERR" \
   && jq -e 'type == "object"' "$_TMP/cgw_raw.json" >/dev/null 2>&1; then
    jq '.CustomerGateways // []' "$_TMP/cgw_raw.json" > "$_TMP/cgw.json"
else
    [ -s "$_ERR" ] || echo "the response was not a JSON object" > "$_ERR"
    record_failure "ec2:DescribeCustomerGateways" "aws ec2 describe-customer-gateways failed"
    echo null > "$_TMP/cgw.json"
fi

# Direct Connect. Every list starts as null (not read) and becomes a list only
# when all of its pages were read.
DX_STATUS=collected
for f in connections lags vifs gateways; do echo null > "$_TMP/dx_$f.json"; done
: > "$_TMP/dx_assoc.jsonl"

cp "$_AWS_ERR_LOG" "$_TMP/err_log"
if ! collect_pages "$_TMP/dx_connections.json" connections directconnect describe-connections; then
    cp "$_AWS_ERR_LOG" "$_TMP/err_log_after"
    cp "$_ERR" "$_TMP/dx_err"
    # The endpoint URL names the region the CLI used, also for an ambient region.
    endpoint_region=$(sed -n 's#.*https://directconnect\(-fips\)\{0,1\}\.\([a-z0-9-]*\)\.amazonaws.*#\2#p' "$_TMP/dx_err" | head -1)
    if dx_no_endpoint "$_TMP/dx_err" && dx_not_offered "${endpoint_region:-$REGION}"; then
        # AWS's published region list confirms it: Direct Connect is not offered
        # here. That is a fact about the region, not a failure.
        DX_STATUS=unsupported
        # Out of the shared error log too, or it would name the cause of another failure.
        cp "$_TMP/err_log" "$_AWS_ERR_LOG"
        log_info "Direct Connect is not offered in region ${endpoint_region:-$REGION}; its lists are not read"
    else
        DX_STATUS=failed
        # The region list lookup is not the cause, so its errors leave the shared log.
        cp "$_TMP/err_log_after" "$_AWS_ERR_LOG"
        cp "$_TMP/dx_err" "$_ERR"
        record_failure "directconnect:DescribeConnections" "aws directconnect describe-connections failed"
    fi
fi

if [ "$DX_STATUS" != unsupported ]; then
    if ! collect_pages "$_TMP/dx_lags.json" lags directconnect describe-lags; then
        DX_STATUS=failed
        record_failure "directconnect:DescribeLags" "aws directconnect describe-lags failed"
    fi
    if ! collect_pages "$_TMP/dx_vifs.json" virtualInterfaces \
            directconnect describe-virtual-interfaces --query "$VIF_QUERY"; then
        DX_STATUS=failed
        record_failure "directconnect:DescribeVirtualInterfaces" "aws directconnect describe-virtual-interfaces failed"
    fi
    if collect_pages "$_TMP/dx_gateways.json" directConnectGateways \
            directconnect describe-direct-connect-gateways; then
        # The associations call needs a gateway id, so it is one call per gateway.
        for gw in $(jq -r '.[].directConnectGatewayId // empty' "$_TMP/dx_gateways.json"); do
            if collect_pages "$_TMP/one_assoc.json" directConnectGatewayAssociations \
                    directconnect describe-direct-connect-gateway-associations --direct-connect-gateway-id "$gw"; then
                jq -c --arg id "$gw" '{id: $id, associations: .}' "$_TMP/one_assoc.json" >> "$_TMP/dx_assoc.jsonl"
            else
                DX_STATUS=failed
                record_failure "directconnect:DescribeDirectConnectGatewayAssociations" \
                    "aws directconnect describe-direct-connect-gateway-associations ($gw) failed"
            fi
        done
    else
        echo null > "$_TMP/dx_gateways.json"
        DX_STATUS=failed
        record_failure "directconnect:DescribeDirectConnectGateways" "aws directconnect describe-direct-connect-gateways failed"
    fi
fi

jq -n \
  --arg profile "$PROFILE" --arg region "$REGION" --arg datetime "$DATETIME" \
  --arg account_id "$ACCOUNT_ID" --arg arn "$ARN" --arg dx_status "$DX_STATUS" \
  --slurpfile vpn "$_TMP/vpn.json" --slurpfile cgw "$_TMP/cgw.json" \
  --slurpfile connections "$_TMP/dx_connections.json" --slurpfile lags "$_TMP/dx_lags.json" \
  --slurpfile vifs "$_TMP/dx_vifs.json" --slurpfile gateways "$_TMP/dx_gateways.json" \
  --slurpfile assoc "$_TMP/dx_assoc.jsonl" --slurpfile failures "$_API_FAILURES" '
    def values_of: if . == null then null else map(.Value) end;
    def tag_name: ((.Tags // []) | map(select(.Key == "Name")) | .[0].Value) // null;
    def keys_state: if . == null then [] else map({ckn: .ckn, state: .state, start_on: .startOn}) end;
    def maybe(f): if . == null then null else f end;
    def count: if . == null then null else length end;

    ($connections[0] | maybe(map({
        connection_id: .connectionId, name: .connectionName, state: .connectionState,
        location: .location, region: .region, bandwidth: .bandwidth, lag_id: .lagId,
        partner_name: .partnerName, provider_name: .providerName, owner_account: .ownerAccount,
        has_logical_redundancy: .hasLogicalRedundancy,
        encryption_mode: .encryptionMode, macsec_capable: .macSecCapable,
        port_encryption_status: .portEncryptionStatus,
        macsec_keys: (.macSecKeys | keys_state)}))) as $connections
    | ($lags[0] | maybe(map({
        lag_id: .lagId, name: .lagName, state: .lagState, location: .location, region: .region,
        connections_bandwidth: .connectionsBandwidth, number_of_connections: .numberOfConnections,
        minimum_links: .minimumLinks, owner_account: .ownerAccount,
        has_logical_redundancy: .hasLogicalRedundancy,
        connection_ids: [(.connections // [])[].connectionId],
        encryption_mode: .encryptionMode, macsec_capable: .macSecCapable,
        macsec_keys: (.macSecKeys | keys_state)}))) as $lags
    | ($vifs[0] | maybe(map({
        virtual_interface_id: .virtualInterfaceId, name: .virtualInterfaceName,
        type: .virtualInterfaceType, state: .virtualInterfaceState, vlan: .vlan,
        connection_id: .connectionId, virtual_gateway_id: .virtualGatewayId,
        direct_connect_gateway_id: .directConnectGatewayId, address_family: .addressFamily,
        asn: (.asnLong // .asn), amazon_side_asn: .amazonSideAsn, mtu: .mtu,
        jumbo_frame_capable: .jumboFrameCapable, site_link_enabled: .siteLinkEnabled,
        region: .region, location: .location, owner_account: .ownerAccount,
        route_filter_prefixes: [(.routeFilterPrefixes // [])[].cidr],
        bgp_peers: [(.bgpPeers // [])[] | {
            bgp_peer_id: .bgpPeerId, address_family: .addressFamily, asn: (.asnLong // .asn),
            bgp_peer_state: .bgpPeerState, bgp_status: .bgpStatus}]}))) as $vifs
    | ($assoc | map({key: .id, value: .associations}) | from_entries) as $assoc_by_gw
    | ($gateways[0] | maybe(map(.directConnectGatewayId as $id | {
        direct_connect_gateway_id: $id, name: .directConnectGatewayName,
        state: .directConnectGatewayState, amazon_side_asn: .amazonSideAsn,
        owner_account: .ownerAccount,
        associations: ($assoc_by_gw[$id] | maybe(map({
            association_id: .associationId, association_state: .associationState,
            associated_gateway_id: (.associatedGateway.id // .virtualGatewayId),
            associated_gateway_type: .associatedGateway.type,
            associated_gateway_region: (.associatedGateway.region // .virtualGatewayRegion),
            associated_gateway_owner_account: (.associatedGateway.ownerAccount // .virtualGatewayOwnerAccount),
            associated_core_network_id: .associatedCoreNetwork.id,
            associated_core_network_owner_account: .associatedCoreNetwork.ownerAccount,
            allowed_prefixes: [(.allowedPrefixesToDirectConnectGateway // [])[].cidr]})))}))) as $gateways
    | ($vpn[0] | maybe(map(.Options as $o | {
        vpn_connection_id: .VpnConnectionId, name: tag_name, state: .State, type: .Type,
        category: .Category, customer_gateway_id: .CustomerGatewayId,
        vpn_gateway_id: .VpnGatewayId, transit_gateway_id: .TransitGatewayId,
        vpn_concentrator_id: .VpnConcentratorId,
        core_network_arn: .CoreNetworkArn, gateway_association_state: .GatewayAssociationState,
        pre_shared_key_in_secrets_manager: (.PreSharedKeyArn != null),
        static_routes_only: $o.StaticRoutesOnly, enable_acceleration: $o.EnableAcceleration,
        local_ipv4_network_cidr: $o.LocalIpv4NetworkCidr, remote_ipv4_network_cidr: $o.RemoteIpv4NetworkCidr,
        local_ipv6_network_cidr: $o.LocalIpv6NetworkCidr, remote_ipv6_network_cidr: $o.RemoteIpv6NetworkCidr,
        outside_ip_address_type: $o.OutsideIpAddressType, tunnel_inside_ip_version: $o.TunnelInsideIpVersion,
        routes: [(.Routes // [])[] | {destination_cidr_block: .DestinationCidrBlock, source: .Source, state: .State}],
        tunnels: [($o.TunnelOptions // [])[] | {
            outside_ip_address: .OutsideIpAddress, tunnel_inside_cidr: .TunnelInsideCidr,
            tunnel_inside_ipv6_cidr: .TunnelInsideIpv6Cidr,
            ike_versions: (.IkeVersions | values_of),
            phase1_encryption_algorithms: (.Phase1EncryptionAlgorithms | values_of),
            phase2_encryption_algorithms: (.Phase2EncryptionAlgorithms | values_of),
            phase1_integrity_algorithms: (.Phase1IntegrityAlgorithms | values_of),
            phase2_integrity_algorithms: (.Phase2IntegrityAlgorithms | values_of),
            phase1_dh_group_numbers: (.Phase1DHGroupNumbers | values_of),
            phase2_dh_group_numbers: (.Phase2DHGroupNumbers | values_of),
            phase1_lifetime_seconds: .Phase1LifetimeSeconds, phase2_lifetime_seconds: .Phase2LifetimeSeconds,
            rekey_margin_time_seconds: .RekeyMarginTimeSeconds, rekey_fuzz_percentage: .RekeyFuzzPercentage,
            replay_window_size: .ReplayWindowSize,
            dpd_timeout_seconds: .DpdTimeoutSeconds, dpd_timeout_action: .DpdTimeoutAction,
            startup_action: .StartupAction,
            log_enabled: (.LogOptions.CloudWatchLogOptions.LogEnabled // false),
            log_group_arn: .LogOptions.CloudWatchLogOptions.LogGroupArn,
            log_output_format: .LogOptions.CloudWatchLogOptions.LogOutputFormat,
            enable_tunnel_lifecycle_control: .EnableTunnelLifecycleControl}],
        telemetry: [(.VgwTelemetry // [])[] | {
            outside_ip_address: .OutsideIpAddress, status: .Status, status_message: .StatusMessage,
            last_status_change: .LastStatusChange, accepted_route_count: .AcceptedRouteCount}]}))) as $vpns
    | ($cgw[0] | maybe(map({
        customer_gateway_id: .CustomerGatewayId, name: tag_name, state: .State, type: .Type,
        bgp_asn: (.BgpAsnExtended // .BgpAsn), ip_address: .IpAddress,
        device_name: .DeviceName, certificate_arn: .CertificateArn}))) as $cgws
    | {
        metadata: {
            profile: $profile, region: $region, datetime: $datetime,
            account_id: $account_id, arn: $arn,
            partial_failure: ($failures | length > 0), api_failures: $failures
        },
        summary: {
            direct_connect_status: $dx_status,
            connections: ($connections | count),
            lags: ($lags | count),
            virtual_interfaces: ($vifs | count),
            direct_connect_gateways: ($gateways | count),
            direct_connect_gateway_associations: (if $gateways == null or any($gateways[]; .associations == null)
                then null else ([$gateways[].associations[]] | length) end),
            vpn_connections: ($vpns | count),
            vpn_tunnels: (if $vpns == null then null else ([$vpns[].tunnels[]] | length) end),
            customer_gateways: ($cgws | count)
        },
        direct_connect: {
            status: $dx_status,
            connections: $connections, lags: $lags,
            virtual_interfaces: $vifs, gateways: $gateways
        },
        site_to_site_vpn: {vpn_connections: $vpns, customer_gateways: $cgws}
    }' > "$_TMP/render.json" || {
    log_error "Failed to render the evidence JSON"
    aws_report_render_failed "could not render $OUTPUT_JSON from the collected Direct Connect and VPN responses"
    exit 1
}
mv "$_TMP/render.json" "$OUTPUT_JSON"

aws_finish
