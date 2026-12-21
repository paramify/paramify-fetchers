#!/bin/bash
#
# AWS — Amazon WorkSpaces
#
# Per region: WorkSpaces directories (network placement, device access, creation
# defaults, self-service, SAML / certificate authentication, client and
# streaming settings), IP access control groups and their rules, and every
# WorkSpace with its volume encryption and running mode.
#
# Output: $EVIDENCE_DIR/aws_workspaces_<target>.json
# Optional env (else the AWS CLI ambient identity/region): AWS_PROFILE, AWS_DEFAULT_REGION
# Required tools: aws, jq

set -o pipefail

[ -f .env ] && { set -a; . .env; set +a; }

OUTPUT_DIR="${EVIDENCE_DIR:-./evidence}"
mkdir -p "$OUTPUT_DIR"

source "$(dirname "$0")/../_shared/aws.sh"

_TARGET_ID="$(aws_target_id "$REGION")"
OUTPUT_JSON="$OUTPUT_DIR/aws_workspaces_${_TARGET_ID}.json"
_TMP="$(mktemp -d -t aws_workspaces.XXXXXX)"
_FAILURE_LOG="$_TMP/failures"
_API_FAILURES="$_TMP/api_failures.jsonl"
_CALL_ERR="$_TMP/call.err"
: > "$_FAILURE_LOG"
: > "$_API_FAILURES"
trap 'rm -rf "$_TMP" "$_AWS_ERR_LOG"' EXIT

# Items for each CLI page. The CLI reads the API pages below this size itself.
PAGE_SIZE=100
# describe-client-properties takes at most 25 resource IDs in one call.
CLIENT_PROPERTIES_BATCH=25

log_info() { printf '%s INFO aws_workspaces %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }
log_error() { printf '%s ERROR aws_workspaces %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }

# record_failure <operation> <label> -- log a failed call for aws_finish, and add
# it to metadata.api_failures with the error text the call left in $_CALL_ERR.
record_failure() {
    local msg
    echo "$2" >> "$_FAILURE_LOG"
    log_error "$2"
    msg="$(tr '\n\r\t' '   ' < "$_CALL_ERR" 2>/dev/null | tr -s ' ' | cut -c1-500)"
    jq -cn --arg op "$1" --arg type "$(aws_classify_code "$_CALL_ERR")" --arg msg "${msg:-$2}" \
        '{operation: $op, type: $type, message: $msg}' >> "$_API_FAILURES"
}

# paged <name> <result-key> <aws args...> -- reads every page of a list call into
# $_TMP/<name>.json (one array of the items under <result-key>). Each page is
# checked, so a failed page fails the whole list rather than leaving a short list
# that looks complete. Returns 1 on failure, with the reason in $_CALL_ERR.
paged() {
    local name="$1" key="$2" token="" next
    shift 2
    : > "$_TMP/$name.pages"
    while :; do
        if [ -n "$token" ]; then
            aws "$@" --max-items "$PAGE_SIZE" --starting-token "$token" --output json > "$_TMP/page.json" 2>"$_CALL_ERR" || return 1
        else
            aws "$@" --max-items "$PAGE_SIZE" --output json > "$_TMP/page.json" 2>"$_CALL_ERR" || return 1
        fi
        if ! jq -e 'type == "object"' "$_TMP/page.json" >/dev/null 2>&1; then
            echo "the answer was not a JSON object" > "$_CALL_ERR"
            return 1
        fi
        cat "$_TMP/page.json" >> "$_TMP/$name.pages"
        next=$(jq -r '.NextToken // empty' "$_TMP/page.json")
        if [ -n "$next" ] && [ "$next" = "$token" ]; then
            echo "the same page token came back twice" > "$_CALL_ERR"
            return 1
        fi
        token="$next"
        [ -z "$token" ] && break
    done
    jq -s --arg k "$key" '[.[][$k][]?]' "$_TMP/$name.pages" > "$_TMP/$name.json"
}

# region_not_offered <region> -- true when AWS's published service list says
# WorkSpaces is not offered in <region>. An endpoint that cannot be reached is
# either a network failure or a region without the service, and the error text
# is the same for both. Only a confirmed "not offered" is "unsupported".
region_not_offered() {
    local offered
    [ -n "$1" ] || return 1
    offered=$(aws ssm get-parameters-by-path \
        --path /aws/service/global-infrastructure/services/workspaces/regions \
        --query 'Parameters[].Value' --output text 2>/dev/null) || return 1
    [ -n "$offered" ] || return 1
    ! printf '%s\n' $offered | grep -qx "$1"
}

if ! CALLER_IDENTITY=$(aws sts get-caller-identity --output json 2>"$_CALL_ERR"); then
    record_failure "sts:GetCallerIdentity" "aws sts get-caller-identity failed"
    CALLER_IDENTITY='{"Account":"unknown","Arn":"unknown"}'
fi
ACCOUNT_ID=$(echo "$CALLER_IDENTITY" | jq -r '.Account // "unknown"')
ARN=$(echo "$CALLER_IDENTITY" | jq -r '.Arn // "unknown"')
DATETIME=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

# A list whose call failed has a <name>.failed marker; its fields read null.
read_ok() { [ -e "$_TMP/$1.failed" ] && echo false || echo true; }

REGION_STATUS=available
cp "$_AWS_ERR_LOG" "$_TMP/err_log"
if ! paged directories Directories workspaces describe-workspace-directories; then
    # The endpoint URL names the region the CLI used, also for an ambient region.
    endpoint_region=$(sed -n 's#.*https://workspaces\(-fips\)\{0,1\}\.\([a-z0-9-]*\)\.amazonaws.*#\2#p' "$_CALL_ERR" | head -1)
    if grep -q 'Could not connect to the endpoint URL' "$_CALL_ERR" \
       && region_not_offered "${endpoint_region:-$REGION}"; then
        REGION_STATUS=unsupported
        # Out of the shared error log too, or it would name the cause of another failure.
        cp "$_TMP/err_log" "$_AWS_ERR_LOG"
        log_info "Amazon WorkSpaces is not offered in ${endpoint_region:-$REGION}; recording the region as unsupported"
        echo '[]' > "$_TMP/directories.json"
    else
        record_failure "workspaces:DescribeWorkspaceDirectories" "aws workspaces describe-workspace-directories failed"
        echo '[]' > "$_TMP/directories.json"
        : > "$_TMP/directories.failed"
    fi
fi

echo '[]' > "$_TMP/ip_groups.json"
echo '[]' > "$_TMP/workspaces.json"
echo '[]' > "$_TMP/client_properties.json"
echo '[]' > "$_TMP/subnets.json"
if [ "$REGION_STATUS" = available ]; then
    if ! paged ip_groups Result workspaces describe-ip-groups; then
        record_failure "workspaces:DescribeIpGroups" "aws workspaces describe-ip-groups failed"
        echo '[]' > "$_TMP/ip_groups.json"
        : > "$_TMP/ip_groups.failed"
    fi

    if ! paged workspaces Workspaces workspaces describe-workspaces; then
        record_failure "workspaces:DescribeWorkspaces" "aws workspaces describe-workspaces failed"
        echo '[]' > "$_TMP/workspaces.json"
        : > "$_TMP/workspaces.failed"
    fi

    if [ "$(read_ok directories)" = true ]; then
        # Client properties of each registered directory, 25 IDs to a call.
        # A directory in another state has none to read.
        jq -r '.[] | select(.State == "REGISTERED") | .DirectoryId' "$_TMP/directories.json" > "$_TMP/registered"
        : > "$_TMP/client_properties.pages"
        while read -r first; do
            batch="$first"
            n=1
            while [ "$n" -lt "$CLIENT_PROPERTIES_BATCH" ] && read -r id; do
                batch="$batch $id"
                n=$((n + 1))
            done
            # shellcheck disable=SC2086 # one argument for each directory ID
            if aws workspaces describe-client-properties --resource-ids $batch --output json \
                 < /dev/null > "$_TMP/one.json" 2>"$_CALL_ERR" \
               && jq -e 'type == "object"' "$_TMP/one.json" >/dev/null 2>&1; then
                cat "$_TMP/one.json" >> "$_TMP/client_properties.pages"
            else
                record_failure "workspaces:DescribeClientProperties" "aws workspaces describe-client-properties ($batch) failed"
                : > "$_TMP/client_properties.failed"
            fi
        done < "$_TMP/registered"
        if [ "$(read_ok client_properties)" = true ]; then
            jq -s '[.[].ClientPropertiesList[]?]' "$_TMP/client_properties.pages" > "$_TMP/client_properties.json"
        fi

        # The VPC of each directory, from its subnets. A filter, not --subnet-ids,
        # so a subnet that no longer exists is left out rather than failing the call.
        subnet_ids=$(jq -r '[.[].SubnetIds[]?] | unique | join(",")' "$_TMP/directories.json")
        if [ -n "$subnet_ids" ]; then
            if ! aws ec2 describe-subnets --filters "Name=subnet-id,Values=$subnet_ids" \
                   --query 'Subnets[*].{SubnetId:SubnetId,VpcId:VpcId}' --output json \
                   > "$_TMP/subnets.json" 2>"$_CALL_ERR"; then
                record_failure "ec2:DescribeSubnets" "aws ec2 describe-subnets (directory subnets) failed"
                echo '[]' > "$_TMP/subnets.json"
                : > "$_TMP/subnets.failed"
            fi
        fi
    fi
fi

# DataTransferSettings: WorkSpaces Personal sets clipboard, file transfer and
# printer redirection in Group Policy (Windows) or in the agent configuration of
# the WorkSpace (Linux). The API does not return them. Only a directory with
# StreamingProperties.UserSettings (WorkSpaces Pools) has them in the API.
if ! jq -n \
  --arg profile "$PROFILE" --arg region "$REGION" --arg datetime "$DATETIME" \
  --arg account_id "$ACCOUNT_ID" --arg arn "$ARN" --arg region_status "$REGION_STATUS" \
  --argjson directories_ok "$(read_ok directories)" --argjson ip_groups_ok "$(read_ok ip_groups)" \
  --argjson workspaces_ok "$(read_ok workspaces)" --argjson client_ok "$(read_ok client_properties)" \
  --argjson subnets_ok "$(read_ok subnets)" \
  --slurpfile directories "$_TMP/directories.json" --slurpfile ip_groups "$_TMP/ip_groups.json" \
  --slurpfile workspaces "$_TMP/workspaces.json" --slurpfile client "$_TMP/client_properties.json" \
  --slurpfile subnets "$_TMP/subnets.json" --slurpfile failures "$_API_FAILURES" '
  ($directories[0] // []) as $dirs
  | ($ip_groups[0] // []) as $groups
  | ($workspaces[0] // []) as $ws
  | (($client[0] // []) | map({(.ResourceId): .ClientProperties}) | add // {}) as $client_by_id
  | (($subnets[0] // []) | map({(.SubnetId): .VpcId}) | add // {}) as $vpc_by_subnet
  | def user_setting($settings; $action):
      ([$settings[]? | select(.Action == $action) | .Permission][0]);
    ([$dirs[] | {
        DirectoryId, Alias, DirectoryName, DirectoryType, WorkspaceType, State,
        ErrorMessage, UserIdentityType, Tenancy,
        SubnetIds: (.SubnetIds // []),
        VpcIds: (if $subnets_ok then [(.SubnetIds // [])[] | $vpc_by_subnet[.] | select(. != null)] | unique
                 else null end),
        WorkspaceSecurityGroupId,
        DnsIpAddresses: (.DnsIpAddresses // []),
        DnsIpv6Addresses: (.DnsIpv6Addresses // []),
        CustomerUserName, IamRoleId,
        IpGroupIds: (.ipGroupIds // []),
        WorkspaceAccessProperties, WorkspaceCreationProperties, SelfservicePermissions,
        SamlProperties, CertificateBasedAuthProperties, EndpointEncryptionMode,
        MicrosoftEntraConfig, IDCConfig, ActiveDirectoryConfig, StreamingProperties,
        ClientPropertiesStatus: (if .State != "REGISTERED" then "not-registered"
                                 elif ($client_ok | not) then "not-read"
                                 elif $client_by_id[.DirectoryId] == null then "not-returned"
                                 else "read" end),
        ClientProperties: (if $client_ok then $client_by_id[.DirectoryId] else null end),
        DataTransferSettings: (
          (.StreamingProperties.UserSettings // []) as $us
          | if ($us | length) > 0 then {
              Source: "streaming-properties",
              ClipboardCopyFromLocalDevice: user_setting($us; "CLIPBOARD_COPY_FROM_LOCAL_DEVICE"),
              ClipboardCopyToLocalDevice: user_setting($us; "CLIPBOARD_COPY_TO_LOCAL_DEVICE"),
              PrintingToLocalDevice: user_setting($us; "PRINTING_TO_LOCAL_DEVICE"),
              FileTransfer: null
            } else {
              Source: "not-available-through-api",
              ClipboardCopyFromLocalDevice: null,
              ClipboardCopyToLocalDevice: null,
              PrintingToLocalDevice: null,
              FileTransfer: null
            } end)
      }]) as $dir_records
  | ([$groups[] | . as $g | {
        groupId, groupName, groupDesc,
        userRules: (.userRules // []),
        DirectoryIds: (if $directories_ok
                       then [$dirs[] | select((.ipGroupIds // []) | index($g.groupId)) | .DirectoryId]
                       else null end)
      }]) as $group_records
  | ([$ws[] | {
        WorkspaceId, DirectoryId, UserName, WorkspaceName, ComputerName, State, BundleId, SubnetId,
        RootVolumeEncryptionEnabled, UserVolumeEncryptionEnabled, VolumeEncryptionKey,
        RunningMode: .WorkspaceProperties.RunningMode,
        RunningModeAutoStopTimeoutInMinutes: .WorkspaceProperties.RunningModeAutoStopTimeoutInMinutes,
        Protocols: .WorkspaceProperties.Protocols,
        ComputeTypeName: .WorkspaceProperties.ComputeTypeName,
        OperatingSystemName: .WorkspaceProperties.OperatingSystemName
      }]) as $ws_records
  | {
      metadata: {
        profile: $profile, region: $region, datetime: $datetime, account_id: $account_id, arn: $arn,
        partial_failure: ($failures | length > 0), api_failures: $failures
      },
      region_status: $region_status,
      summary: {
        directories: (if $directories_ok then ($dir_records | length) else null end),
        directories_registered: (if $directories_ok
                                 then ($dir_records | map(select(.State == "REGISTERED")) | length) else null end),
        directories_data_transfer_not_in_api: (if $directories_ok
            then ($dir_records | map(select(.DataTransferSettings.Source == "not-available-through-api")) | length)
            else null end),
        ip_groups: (if $ip_groups_ok then ($group_records | length) else null end),
        workspaces: (if $workspaces_ok then ($ws_records | length) else null end),
        workspaces_by_state: (if $workspaces_ok
            then (reduce $ws_records[] as $w ({}; .[$w.State // "UNKNOWN"] += 1)) else null end),
        workspaces_root_volume_encrypted: (if $workspaces_ok
            then ($ws_records | map(select(.RootVolumeEncryptionEnabled == true)) | length) else null end),
        workspaces_user_volume_encrypted: (if $workspaces_ok
            then ($ws_records | map(select(.UserVolumeEncryptionEnabled == true)) | length) else null end)
      },
      directories: (if $directories_ok then $dir_records else null end),
      ip_groups: (if $ip_groups_ok then $group_records else null end),
      workspaces: (if $workspaces_ok then $ws_records else null end)
    }' > "$_TMP/out.json"; then
    aws_report_render_failed "could not build $OUTPUT_JSON from the WorkSpaces responses"
    exit 1
fi
mv "$_TMP/out.json" "$OUTPUT_JSON"

aws_finish
