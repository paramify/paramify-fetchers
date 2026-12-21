#!/bin/bash
# Inventories IAM users (groups, access keys, MFA devices, login profile, and the
# policies and permissions boundary set on the user itself) and IAM groups
# (attached and inline policies) for access-review evidence.
# Output: $EVIDENCE_DIR/aws_iam_users_groups.json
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
REGION="${REGION:-us-east-1}"
export AWS_DEFAULT_REGION="$REGION"

# Per-account output filename (profile) — global service, region not part of identity.
_TARGET_ID="$(aws_target_id)"
OUTPUT_JSON="$OUTPUT_DIR/aws_iam_users_groups_${_TARGET_ID}.json"
_FETCHER_TMP_JSON="$(mktemp -t aws_iam_users_groups.XXXXXX.json)"
_FAILURE_LOG="$(mktemp -t aws_iam_users_groups_fail.XXXXXX)"
trap 'rm -f "$_FETCHER_TMP_JSON" "$_FAILURE_LOG" "$_AWS_ERR_LOG"' EXIT

log_info() { printf '%s INFO aws_iam_users_groups %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }
log_error() { printf '%s ERROR aws_iam_users_groups %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }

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
  '{"metadata": {"profile": $profile, "region": $region, "datetime": $datetime, "account_id": $account_id, "arn": $arn}, "results": {"users": [], "groups": []}}' \
  > "$OUTPUT_JSON"

# --- per-script data collection (ported from upstream) ---

_USERS_JSON="$(mktemp -t aws_iam_users_groups_users.XXXXXX.json)"
_GROUPS_JSON="$(mktemp -t aws_iam_users_groups_groups.XXXXXX.json)"
_GAAD_JSON="$(mktemp -t aws_iam_users_groups_gaad.XXXXXX.json)"
_PER_USER_JSON="$(mktemp -t aws_iam_users_groups_per_user.XXXXXX.json)"
trap 'rm -f "$_FETCHER_TMP_JSON" "$_FAILURE_LOG" "$_AWS_ERR_LOG" "$_USERS_JSON" "$_GROUPS_JSON" "$_GAAD_JSON" "$_PER_USER_JSON"' EXIT

# Get all IAM users. list-users carries every field get-user was read for.
log_info "Retrieving IAM users"
aws iam list-users --query 'Users[*].{UserName:UserName,CreateDate:CreateDate,PasswordLastUsed:PasswordLastUsed}' --output json > "$_USERS_JSON" 2>/dev/null
users_ec=$?
if [ $users_ec -ne 0 ]; then
    echo "aws iam list-users failed (exit=$users_ec)" >> "$_FAILURE_LOG"
    log_error "Failed to list IAM users"
    echo '[]' > "$_USERS_JSON"
fi

# Get all IAM groups
log_info "Retrieving IAM groups"
aws iam list-groups --query 'Groups[*].{GroupName:GroupName,CreateDate:CreateDate}' --output json > "$_GROUPS_JSON" 2>/dev/null
groups_ec=$?
if [ $groups_ec -ne 0 ]; then
    echo "aws iam list-groups failed (exit=$groups_ec)" >> "$_FAILURE_LOG"
    log_error "Failed to list IAM groups"
    echo '[]' > "$_GROUPS_JSON"
fi

# Each user's group memberships, own policies and permissions boundary, and each
# group's policies, in one paginated call instead of several per user
# and per group. The CLI returns each policy document decoded, as a JSON object.
# Needs iam:GetAccountAuthorizationDetails
# (in ReadOnlyAccess and SecurityAudit). On failure the memberships and the
# group's attached policies fall back to [], the default the per-item calls used.
# The user's own policies and the group's inline policies are null instead: []
# means there are none.
if [ "$(jq 'length' "$_USERS_JSON")" -gt 0 ] || [ "$(jq 'length' "$_GROUPS_JSON")" -gt 0 ]; then
    if ! aws iam get-account-authorization-details --filter User Group \
            --query '{Users:UserDetailList[*].{UserName:UserName,GroupList:GroupList,AttachedManagedPolicies:AttachedManagedPolicies,UserPolicyList:UserPolicyList,PermissionsBoundary:PermissionsBoundary},Groups:GroupDetailList[*].{GroupName:GroupName,AttachedManagedPolicies:AttachedManagedPolicies,GroupPolicyList:GroupPolicyList}}' \
            --output json > "$_GAAD_JSON" 2>/dev/null; then
        echo "aws iam get-account-authorization-details (users, groups) failed" >> "$_FAILURE_LOG"
        echo '{}' > "$_GAAD_JSON"
    fi
else
    echo '{}' > "$_GAAD_JSON"
fi

# Access keys, MFA devices and the login profile have no bulk source that is
# current (the credential report can be four hours old), so they stay one call
# each per user. Their raw responses are appended in a fixed order and joined
# in one jq pass below -- no jq process or output rewrite per user.
while read -r username; do
    [ -z "$username" ] && continue

    access_keys=$(aws iam list-access-keys --user-name "$username" --query 'AccessKeyMetadata[*].[AccessKeyId,Status,CreateDate]' --output json 2>/dev/null)
    if [ $? -ne 0 ] || [ -z "$access_keys" ]; then
        echo "aws iam list-access-keys ($username) failed" >> "$_FAILURE_LOG"
        access_keys='[]'
    fi

    mfa_devices=$(aws iam list-mfa-devices --user-name "$username" --query 'MFADevices[*].[SerialNumber,EnableDate]' --output json 2>/dev/null)
    if [ $? -ne 0 ] || [ -z "$mfa_devices" ]; then
        echo "aws iam list-mfa-devices ($username) failed" >> "$_FAILURE_LOG"
        mfa_devices='[]'
    fi

    # Check for login profile. Absence (NoSuchEntity) is valid evidence
    # ("no console password"), not a collection failure -> not logged.
    has_login_profile=false
    if aws iam get-login-profile --user-name "$username" > /dev/null 2>&1; then
        has_login_profile=true
    fi

    printf '%s\n%s\n%s\n' "$access_keys" "$mfa_devices" "$has_login_profile" >> "$_PER_USER_JSON"
done < <(jq -r '.[].UserName' "$_USERS_JSON")

jq --slurpfile users "$_USERS_JSON" --slurpfile groups "$_GROUPS_JSON" --slurpfile gaad "$_GAAD_JSON" --slurpfile per_user "$_PER_USER_JSON" '
    (reduce ($gaad[0].Users // [])[] as $u ({}; .[$u.UserName] = $u)) as $user_details
    | (reduce ($gaad[0].Groups // [])[] as $g ({}; .[$g.GroupName] = $g)) as $group_details
    | .results.users += [range(0; $users[0] | length) as $i | $users[0][$i]
        | $user_details[.UserName] as $d
        | {
            "UserName": .UserName,
            "CreateDate": .CreateDate,
            "PasswordLastUsed": .PasswordLastUsed,
            "Groups": ($d.GroupList // []),
            "AccessKeys": $per_user[3 * $i],
            "MFADevices": $per_user[3 * $i + 1],
            "HasLoginProfile": $per_user[3 * $i + 2],
            "AttachedPolicies": (if $d == null then null
                else [($d.AttachedManagedPolicies // [])[] | [.PolicyName, .PolicyArn]] end),
            "InlinePolicies": (if $d == null then null
                else [($d.UserPolicyList // [])[] | {PolicyName, PolicyDocument}] end),
            "HasPermissionsBoundary": (if $d == null then null else $d.PermissionsBoundary != null end),
            "PermissionsBoundary": (if $d.PermissionsBoundary == null then null
                else {"PolicyArn": $d.PermissionsBoundary.PermissionsBoundaryArn} end)
        }]
    | .results.groups += [$groups[0][]
        | $group_details[.GroupName] as $d
        | {
            "GroupName": .GroupName,
            "CreateDate": .CreateDate,
            "Policies": [($d.AttachedManagedPolicies // [])[] | [.PolicyName, .PolicyArn]],
            "InlinePolicies": (if $d == null then null
                else [($d.GroupPolicyList // [])[] | {PolicyName, PolicyDocument}] end)
        }]
' "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON"

aws_finish
