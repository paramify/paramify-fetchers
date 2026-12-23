#!/bin/bash
# EKS managed node group AMI releases against the latest published release.

set -o pipefail

[ -f .env ] && { set -a; . .env; set +a; }

OUTPUT_DIR="${EVIDENCE_DIR:-./evidence}"
mkdir -p "$OUTPUT_DIR"

source "$(dirname "$0")/../_shared/aws.sh"

_TARGET_ID="$(aws_target_id "$REGION")"
OUTPUT_JSON="$OUTPUT_DIR/aws_eks_node_ami_currency_${_TARGET_ID}.json"
_FAILURE_LOG="$(mktemp -t aws_eks_node_ami_fail.XXXXXX)"
_API_FAILURES="$(mktemp -t aws_eks_node_ami_apifail.XXXXXX)"
_ERR="$(mktemp -t aws_eks_node_ami_err.XXXXXX)"
_NODEGROUPS="$(mktemp -t aws_eks_node_ami_ng.XXXXXX)"
_PARAMS="$(mktemp -t aws_eks_node_ami_params.XXXXXX)"
_RENDER="$(mktemp -t aws_eks_node_ami_render.XXXXXX)"
_CLUSTER_NAMES="$(mktemp -t aws_eks_node_ami_cluster_names.XXXXXX)"
_NODEGROUP_NAMES="$(mktemp -t aws_eks_node_ami_nodegroup_names.XXXXXX)"
_PARAMETER_NAMES="$(mktemp -t aws_eks_node_ami_parameter_names.XXXXXX)"
trap 'rm -f "$_FAILURE_LOG" "$_API_FAILURES" "$_ERR" "$_NODEGROUPS" "$_PARAMS" "$_RENDER" "$_AWS_ERR_LOG" "$_CLUSTER_NAMES" "$_NODEGROUP_NAMES" "$_PARAMETER_NAMES"' EXIT

record_failure() {
    local msg
    echo "$2" >> "$_FAILURE_LOG"
    msg="$(tr '\n\r\t' '   ' < "$_ERR" | tr -s ' ' | cut -c1-500)"
    jq -cn --arg op "$1" --arg type "$(aws_classify_code "$_ERR")" --arg msg "${msg:-$2}" \
        '{operation: $op, type: $type, message: $msg}' >> "$_API_FAILURES"
}

CALLER_IDENTITY=$(aws sts get-caller-identity --output json 2>"$_ERR")
if [ $? -ne 0 ]; then
    record_failure "sts:GetCallerIdentity" "aws sts get-caller-identity failed"
    CALLER_IDENTITY='{"Account":"unknown","Arn":"unknown"}'
fi
ACCOUNT_ID=$(echo "$CALLER_IDENTITY" | jq -r '.Account // "unknown"')
ARN=$(echo "$CALLER_IDENTITY" | jq -r '.Arn // "unknown"')
DATETIME=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

MAX_DAYS="${EKS_AMI_MAX_DAYS_BEHIND:-30}"
case "$MAX_DAYS" in
    ''|*[!0-9]*) aws_report_target_misconfigured "EKS_AMI_MAX_DAYS_BEHIND must be a whole number, got '$MAX_DAYS'"; exit 1 ;;
esac

# Public SSM parameters, by amiType. Overridable per partition because these
# paths are not guaranteed to exist everywhere, and a wrong path should be a
# config change rather than a code change.
DEFAULT_PATHS='{
  "BOTTLEROCKET_x86_64": "/aws/service/bottlerocket/aws-k8s-{kubernetes_version}/x86_64/latest/image_version",
  "BOTTLEROCKET_ARM_64": "/aws/service/bottlerocket/aws-k8s-{kubernetes_version}/arm64/latest/image_version",
  "BOTTLEROCKET_x86_64_FIPS": "/aws/service/bottlerocket/aws-k8s-{kubernetes_version}-fips/x86_64/latest/image_version",
  "BOTTLEROCKET_ARM_64_FIPS": "/aws/service/bottlerocket/aws-k8s-{kubernetes_version}-fips/arm64/latest/image_version",
  "BOTTLEROCKET_x86_64_NVIDIA": "/aws/service/bottlerocket/aws-k8s-{kubernetes_version}-nvidia/x86_64/latest/image_version",
  "BOTTLEROCKET_ARM_64_NVIDIA": "/aws/service/bottlerocket/aws-k8s-{kubernetes_version}-nvidia/arm64/latest/image_version",
  "AL2023_x86_64_STANDARD": "/aws/service/eks/optimized-ami/{kubernetes_version}/amazon-linux-2023/x86_64/standard/recommended/release_version",
  "AL2023_ARM_64_STANDARD": "/aws/service/eks/optimized-ami/{kubernetes_version}/amazon-linux-2023/arm64/standard/recommended/release_version",
  "AL2023_x86_64_NVIDIA": "/aws/service/eks/optimized-ami/{kubernetes_version}/amazon-linux-2023/x86_64/nvidia/recommended/release_version",
  "AL2023_x86_64_NEURON": "/aws/service/eks/optimized-ami/{kubernetes_version}/amazon-linux-2023/x86_64/neuron/recommended/release_version",
  "AL2_x86_64": "/aws/service/eks/optimized-ami/{kubernetes_version}/amazon-linux-2/recommended/release_version",
  "AL2_ARM_64": "/aws/service/eks/optimized-ami/{kubernetes_version}/amazon-linux-2-arm64/recommended/release_version",
  "AL2_x86_64_GPU": "/aws/service/eks/optimized-ami/{kubernetes_version}/amazon-linux-2-gpu/recommended/release_version"
}'
PATHS_OVERRIDE="${EKS_AMI_PARAMETER_PATHS:-{\}}"
if ! printf '%s' "$PATHS_OVERRIDE" | jq -e 'type == "object"' >/dev/null 2>&1; then
    aws_report_target_misconfigured "EKS_AMI_PARAMETER_PATHS must be a JSON object mapping an amiType to an SSM parameter path"
    exit 1
fi
PARAMETER_PATHS=$(jq -cn --argjson base "$DEFAULT_PATHS" --argjson over "$PATHS_OVERRIDE" '$base * $over')

cluster_names='[]'
resp=$(aws eks list-clusters --output json 2>"$_ERR")
if [ $? -ne 0 ]; then
    record_failure "eks:ListClusters" "aws eks list-clusters failed"
    log_error "Failed to list EKS clusters"
else
    cluster_names=$(printf '%s' "$resp" | jq -c '[.clusters[]? | select(. != null and . != "")]')
fi

printf '%s' "$cluster_names" | jq -r '.[]' > "$_CLUSTER_NAMES"
while read -r cluster; do
    [ -z "$cluster" ] && continue
    resp=$(aws eks list-nodegroups --cluster-name "$cluster" --output json 2>"$_ERR")
    if [ $? -ne 0 ]; then
        record_failure "eks:ListNodegroups" "aws eks list-nodegroups ($cluster) failed"
        log_error "Failed to list node groups on cluster $cluster"
        continue
    fi
    printf '%s' "$resp" | jq -r '.nodegroups[]? | select(. != null and . != "")' > "$_NODEGROUP_NAMES"
    while read -r nodegroup; do
        [ -z "$nodegroup" ] && continue
        detail=$(aws eks describe-nodegroup --cluster-name "$cluster" --nodegroup-name "$nodegroup" --output json 2>"$_ERR")
        if [ $? -ne 0 ]; then
            record_failure "eks:DescribeNodegroup" "aws eks describe-nodegroup ($cluster/$nodegroup) failed"
            log_error "Failed to describe node group $nodegroup on cluster $cluster"
            detail='{}'
        fi
        printf '%s' "$detail" | jq -c \
            --arg cluster "$cluster" --arg nodegroup "$nodegroup" --argjson paths "$PARAMETER_PATHS" '
            (.nodegroup // {}) as $n
            | ($n.amiType // null) as $ami
            | ($n.version // null) as $k8s
            | (if $ami == null or $k8s == null then null
               else ($paths[$ami] // null | if . == null then null else sub("\\{kubernetes_version\\}"; $k8s) end) end) as $param
            | {cluster: $cluster, nodegroup: $nodegroup, ami_type: $ami, kubernetes_version: $k8s,
               observed: ($n.releaseVersion // null), nodegroup_status: ($n.status // null),
               last_modified_at: ($n.modifiedAt // null), parameter_name: $param}' >> "$_NODEGROUPS"
    done < "$_NODEGROUP_NAMES"
done < "$_CLUSTER_NAMES"

# One SSM read per distinct parameter: node groups across clusters routinely
# share an AMI type and Kubernetes version.
jq -rs '[.[] | .parameter_name | select(. != null)] | unique[]' "$_NODEGROUPS" > "$_PARAMETER_NAMES"
while read -r parameter; do
    [ -z "$parameter" ] && continue
    resp=$(aws ssm get-parameter --name "$parameter" --output json 2>"$_ERR")
    if [ $? -ne 0 ]; then
        if grep -qi 'ParameterNotFound' "$_ERR"; then
            log_error "Public parameter $parameter does not exist here; the latest release cannot be read"
            jq -cn --arg p "$parameter" '{parameter_name: $p, value: null, last_modified: null, not_found: true}' >> "$_PARAMS"
        else
            jq -cn --arg p "$parameter" '{parameter_name: $p, value: null, last_modified: null, not_found: false}' >> "$_PARAMS"
        fi
        record_failure "ssm:GetParameter" "aws ssm get-parameter ($parameter) failed"
        continue
    fi
    printf '%s' "$resp" | jq -c --arg p "$parameter" '{
        parameter_name: $p, value: (.Parameter.Value // null),
        last_modified: (.Parameter.LastModifiedDate // null), not_found: false}' >> "$_PARAMS"
done < "$_PARAMETER_NAMES"

# Release versions carry two shapes. Bottlerocket's 1.37.0-6a2d0e4e ends in a
# build hash, so two builds of one release must compare equal; AL2023's
# 1.32.0-20250301 ends in a date stamp, where that suffix is the whole point.
# Hence: compare the dotted part always, the suffix only when both are numbers.
jq -n \
  --arg profile "$PROFILE" --arg region "$REGION" --arg datetime "$DATETIME" \
  --arg account_id "$ACCOUNT_ID" --arg arn "$ARN" --argjson max_days "$MAX_DAYS" \
  --slurpfile nodegroups "$_NODEGROUPS" --slurpfile params "$_PARAMS" \
  --slurpfile failures "$_API_FAILURES" '
    def rkey: (. // "") | split("-") as $p
      | [($p[0] | split(".") | map(if test("^[0-9]+$") then tonumber else . end)),
         (if ($p | length) > 1 and ($p[1] | test("^[0-9]+$")) then ($p[1] | tonumber) else null end)];
    def at_least($other): rkey as $a | ($other | rkey) as $b
      | if $a[0] != $b[0] then $a[0] >= $b[0]
        elif $a[1] != null and $b[1] != null then $a[1] >= $b[1]
        else true end;
    def epoch: if . == null or . == "" then null
               else (sub("\\.[0-9]+";"")) as $t
                    | (if ($t | test("[+-][0-9]{2}:[0-9]{2}$"))
                       then ($t | capture("^(?<b>.+)(?<s>[+-])(?<hh>[0-9]{2}):(?<mm>[0-9]{2})$")) as $m
                            | (try (($m.b + "Z") | fromdateiso8601) catch null)
                            | (if . == null then null
                               else . - (if $m.s == "+" then 1 else -1 end)
                                        * (($m.hh | tonumber) * 3600 + ($m.mm | tonumber) * 60) end)
                       else (try ($t | fromdateiso8601) catch null)
                       end) end;
    ($datetime | epoch) as $now
    | (reduce $params[] as $p ({}; .[$p.parameter_name] = $p)) as $lookup
    | ($nodegroups | map(
        . as $n
        | ($lookup[$n.parameter_name // ""] // null) as $ref
        | ($ref.value // null) as $latest
        | (if $latest == null or $n.observed == null then null
           else ($n.observed | at_least($latest)) end) as $up_to_date
        | (($ref.last_modified // null) | epoch) as $published
        | (if $up_to_date == null then null
           elif $up_to_date then 0
           elif $published == null or $now == null then null
           else (($now - $published) / 86400 | floor) end) as $days_behind
        | {
            resource: "\($n.cluster)/\($n.nodegroup)",
            cluster: $n.cluster,
            nodegroup: $n.nodegroup,
            ami_type: $n.ami_type,
            kubernetes_version: $n.kubernetes_version,
            observed: $n.observed,
            latest_available: $latest,
            available_since: ($ref.last_modified // null),
            days_behind: $days_behind,
            reference_source: ($n.parameter_name // "ssm:GetParameter"),
            reference_retrieved_at: $datetime,
            nodegroup_status: $n.nodegroup_status,
            last_modified_at: $n.last_modified_at,
            status: (if $up_to_date == null then "unavailable"
                     elif $up_to_date then "current"
                     elif $days_behind == null then "unavailable"
                     elif $days_behind <= $max_days then "behind"
                     else "past_threshold" end)
          })) as $results
    | {
        metadata: {
            profile: $profile, region: $region, datetime: $datetime,
            account_id: $account_id, arn: $arn,
            partial_failure: ($failures | length > 0), api_failures: $failures
        },
        summary: {
            max_days_behind: $max_days,
            node_groups: ($results | length),
            current: ($results | map(select(.status == "current")) | length),
            behind: ($results | map(select(.status == "behind")) | length),
            past_threshold: ($results | map(select(.status == "past_threshold")) | length),
            unavailable: ($results | map(select(.status == "unavailable")) | length),
            node_groups_past_threshold: ($results | map(select(.status == "past_threshold") | .resource)),
            ami_types_without_a_parameter_path:
                ([$nodegroups[] | select(.parameter_name == null and .ami_type != null) | .ami_type] | unique),
            parameters_not_found: ([$params[] | select(.not_found) | .parameter_name] | unique)
        },
        results: ($results | sort_by(.resource))
    }' > "$_RENDER" || {
    log_error "Failed to render the evidence JSON"
    aws_report_render_failed "could not render $OUTPUT_JSON from the collected EKS node group responses"
    exit 1
}
mv "$_RENDER" "$OUTPUT_JSON"

aws_finish
