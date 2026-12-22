#!/bin/bash
#
# AWS — IAM Role Detail
#
# One named IAM role in depth: creation date, last activity, ARN, maximum
# session duration, trust policy, attached and inline permission statements,
# permissions boundary, and tags.
#
# Required env (from the manifest target): IAM_ROLE — role name or role ARN.
#
# Output: $EVIDENCE_DIR/aws_iam_role_detail_<target>_<role>.json
# Optional env (else ambient identity; region defaults to us-east-1): AWS_PROFILE, AWS_DEFAULT_REGION
# Required tools: aws, jq

set -o pipefail

[ -f .env ] && { set -a; . .env; set +a; }

OUTPUT_DIR="${EVIDENCE_DIR:-./evidence}"
mkdir -p "$OUTPUT_DIR"

# Identity comes from the AWS CLI's own credential chain. A manifest target may
# set AWS_PROFILE (per-account fanout); when unset, the CLI uses the ambient
# identity. The helper sets PROFILE (for metadata) and provides aws_target_id.
source "$(dirname "$0")/../_shared/aws.sh"

# Global service: region only selects the API endpoint, never part of identity.
# IAM still needs *a* region resolvable, so default it and export for the CLI.
REGION="${REGION:-us-east-1}"
export AWS_DEFAULT_REGION="$REGION"

ROLE_INPUT="${IAM_ROLE:-}"
if [ -z "$ROLE_INPUT" ]; then
    aws_report_target_misconfigured "IAM_ROLE is not set; name the role in the manifest target (role name or role ARN)"
    rm -f "$_AWS_ERR_LOG"
    exit 1
fi
# A role ARN carries the path and name after the first '/'; the IAM API takes
# the bare name, so "arn:aws:iam::1:role/svc/app" and "app" both resolve here.
ROLE_NAME="${ROLE_INPUT##*/}"
if [ -z "$ROLE_NAME" ]; then
    aws_report_target_misconfigured "IAM_ROLE=$ROLE_INPUT names no role; give a role name or a role ARN ending in one"
    rm -f "$_AWS_ERR_LOG"
    exit 1
fi

# Per-role output filename: profile (or "ambient") plus the role — global
# service, no region. Two roles in one account must not overwrite each other.
_TARGET_ID="$(aws_target_id)"
_ROLE_SLUG="$(printf '%s' "$ROLE_NAME" | tr -c 'A-Za-z0-9._-' '_')"
OUTPUT_JSON="$OUTPUT_DIR/aws_iam_role_detail_${_TARGET_ID}_${_ROLE_SLUG}.json"

_FETCHER_TMP_JSON="$(mktemp -t aws_iam_role_detail.XXXXXX.json)"
_FAILURE_LOG="$(mktemp -t aws_iam_role_detail_fail.XXXXXX)"
_ROLE_ERR="$(mktemp -t aws_iam_role_detail_roleerr.XXXXXX)"
_ATTACHED_STREAM="$(mktemp -t aws_iam_role_detail_attached.XXXXXX.json)"
_INLINE_STREAM="$(mktemp -t aws_iam_role_detail_inline.XXXXXX.json)"
_NAME_LIST="$(mktemp -t aws_iam_role_detail_names.XXXXXX)"
_ATTACHED_ARNS="$(mktemp -t aws_iam_role_detail_attached_arns.XXXXXX)"
_INLINE_NAMES="$(mktemp -t aws_iam_role_detail_inline_names.XXXXXX)"
trap 'rm -f "$_FETCHER_TMP_JSON" "$_FAILURE_LOG" "$_AWS_ERR_LOG" "$_ROLE_ERR" \
      "$_ATTACHED_STREAM" "$_INLINE_STREAM" "$_NAME_LIST" "$_ATTACHED_ARNS" "$_INLINE_NAMES"' EXIT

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
  --arg role "$ROLE_NAME" --arg role_input "$ROLE_INPUT" \
  '{"metadata": {"profile": $profile, "region": $region, "datetime": $datetime,
                 "account_id": $account_id, "arn": $arn,
                 "role_requested": $role_input, "role_name": $role,
                 "partial_failure": false, "api_failures": []},
    "results": []}' \
  > "$OUTPUT_JSON"

# Both channels the contract asks for: the counter aws_finish turns into the
# runner's status, and the payload's own record of what did not answer.
record_failure() {
    echo "$1 failed" >> "$_FAILURE_LOG"
    jq --arg op "$1" --arg type "${2:-AwsCliError}" --arg msg "${3:-$1 failed}" \
       '.metadata.partial_failure = true
        | .metadata.api_failures += [{"operation": $op, "type": $type, "message": $msg}]' \
       "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON"
}

# managed_policy_json <policy-arn> — the policy with the statements of its
# default version resolved. Echoes a JSON object; Resolved says whether the
# document behind it was actually read.
managed_policy_json() {
    local arn="$1" meta version doc='null'
    if ! meta=$(aws iam get-policy --policy-arn "$arn" --query 'Policy' --output json 2>/dev/null); then
        record_failure "aws iam get-policy ($arn)" "AwsCliError" "could not read the policy attached as $arn"
        jq -n --arg arn "$arn" '{"PolicyArn": $arn, "PolicyDocument": null, "Resolved": false}'
        return
    fi
    [ -n "$meta" ] || meta='null'
    version=$(printf '%s' "$meta" | jq -r '.DefaultVersionId // empty')
    if [ -n "$version" ]; then
        if ! doc=$(aws iam get-policy-version --policy-arn "$arn" --version-id "$version" \
                       --query 'PolicyVersion.Document' --output json 2>/dev/null); then
            record_failure "aws iam get-policy-version ($arn)" "AwsCliError" "could not read version $version of $arn"
            doc='null'
        fi
        [ -n "$doc" ] || doc='null'
    fi
    jq -n --argjson meta "$meta" --argjson doc "$doc" '{
        "PolicyName": $meta.PolicyName,
        "PolicyArn": $meta.Arn,
        "PolicyId": $meta.PolicyId,
        "DefaultVersionId": $meta.DefaultVersionId,
        "AttachmentCount": $meta.AttachmentCount,
        "AwsManaged": (($meta.Arn // "") | test("^arn:[^:]*:iam::aws:policy/")),
        "CreateDate": $meta.CreateDate,
        "UpdateDate": $meta.UpdateDate,
        "Description": $meta.Description,
        "PolicyDocument": $doc,
        "Resolved": ($doc != null)
    }'
}

role_json=$(aws iam get-role --role-name "$ROLE_NAME" --query 'Role' --output json 2>"$_ROLE_ERR")
if [ $? -ne 0 ]; then
    # A named role that is absent is a manifest pointing at the wrong role, not
    # a flaky API — bad_config, so the operator fixes the target, not the run.
    if grep -qi 'NoSuchEntity' "$_ROLE_ERR"; then
        record_failure "aws iam get-role ($ROLE_NAME)" "NoSuchEntity" "no IAM role named $ROLE_NAME in account $ACCOUNT_ID"
        aws_report_target_misconfigured "IAM role $ROLE_NAME does not exist in account $ACCOUNT_ID"
    else
        record_failure "aws iam get-role ($ROLE_NAME)" "AwsCliError" "could not read the role $ROLE_NAME"
        report_failure "aws iam get-role failed for $ROLE_NAME" "$(aws_classify_code)"
    fi
    exit 1
fi
[ -n "$role_json" ] || role_json='{}'

# [] means the role carries none; null means the call did not answer. Collapsing
# the two would read as least privilege achieved by a read that simply failed.
attached_read=true
: > "$_ATTACHED_STREAM"
if aws iam list-attached-role-policies --role-name "$ROLE_NAME" \
       --query 'AttachedPolicies[*].PolicyArn' --output json > "$_NAME_LIST" 2>/dev/null; then
    jq -r '.[]?' "$_NAME_LIST" > "$_ATTACHED_ARNS"
    while IFS= read -r policy_arn; do
        [ -n "$policy_arn" ] || continue
        managed_policy_json "$policy_arn" >> "$_ATTACHED_STREAM"
    done < "$_ATTACHED_ARNS"
else
    attached_read=false
    record_failure "aws iam list-attached-role-policies ($ROLE_NAME)" "AwsCliError" "could not list the managed policies attached to $ROLE_NAME"
fi

inline_read=true
: > "$_INLINE_STREAM"
if aws iam list-role-policies --role-name "$ROLE_NAME" \
       --query 'PolicyNames' --output json > "$_NAME_LIST" 2>/dev/null; then
    jq -r '.[]?' "$_NAME_LIST" > "$_INLINE_NAMES"
    while IFS= read -r policy_name; do
        [ -n "$policy_name" ] || continue
        doc='null'
        if ! doc=$(aws iam get-role-policy --role-name "$ROLE_NAME" --policy-name "$policy_name" \
                       --query 'PolicyDocument' --output json 2>/dev/null); then
            record_failure "aws iam get-role-policy ($policy_name)" "AwsCliError" "could not read the inline policy $policy_name on $ROLE_NAME"
            doc='null'
        fi
        [ -n "$doc" ] || doc='null'
        jq -n --arg name "$policy_name" --argjson doc "$doc" \
           '{"PolicyName": $name, "PolicyDocument": $doc, "Resolved": ($doc != null)}' \
           >> "$_INLINE_STREAM"
    done < "$_INLINE_NAMES"
else
    inline_read=false
    record_failure "aws iam list-role-policies ($ROLE_NAME)" "AwsCliError" "could not list the inline policies on $ROLE_NAME"
fi

# A boundary caps every permission above it, so the statements it allows are
# part of what the role can actually do.
boundary_json='null'
boundary_arn=$(printf '%s' "$role_json" | jq -r '.PermissionsBoundary.PermissionsBoundaryArn // empty')
if [ -n "$boundary_arn" ]; then
    boundary_json=$(managed_policy_json "$boundary_arn")
    [ -n "$boundary_json" ] || boundary_json='null'
fi

jq --argjson role "$role_json" \
   --argjson boundary "$boundary_json" \
   --arg now "$DATETIME" \
   --argjson attached_read "$attached_read" \
   --argjson inline_read "$inline_read" \
   --slurpfile attached "$_ATTACHED_STREAM" \
   --slurpfile inline "$_INLINE_STREAM" '
    .results += [{
        "RoleName": $role.RoleName,
        "RoleId": $role.RoleId,
        "Arn": $role.Arn,
        "Path": $role.Path,
        "Description": $role.Description,
        "CreateDate": $role.CreateDate,
        "LastActivity": {
            "LastUsedDate": ($role.RoleLastUsed.LastUsedDate // null),
            "Region": ($role.RoleLastUsed.Region // null),
            # Computed here because a validator regex cannot: it has no "now".
            "DaysSinceLastUsed": (($role.RoleLastUsed.LastUsedDate // null) as $lu
                | if $lu == null then null
                  else (try ((($now | fromdateiso8601)
                              - ($lu | sub("[+-][0-9][0-9]:[0-9][0-9]$"; "Z") | fromdateiso8601))
                             / 86400 | floor | if . < 0 then 0 else . end)
                        catch null)
                  end)
        },
        "MaxSessionDuration": $role.MaxSessionDuration,
        "TrustPolicy": $role.AssumeRolePolicyDocument,
        "PermissionsBoundary": $boundary,
        "AttachedPolicies": (if $attached_read then $attached else null end),
        "InlinePolicies": (if $inline_read then $inline else null end),
        "Tags": ($role.Tags // [])
    }]
' "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON"

aws_finish
