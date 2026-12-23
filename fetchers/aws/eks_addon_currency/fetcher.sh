#!/bin/bash
# EKS managed add-on versions against the default for each cluster's Kubernetes version.

set -o pipefail

[ -f .env ] && { set -a; . .env; set +a; }

OUTPUT_DIR="${EVIDENCE_DIR:-./evidence}"
mkdir -p "$OUTPUT_DIR"

source "$(dirname "$0")/../_shared/aws.sh"

_TARGET_ID="$(aws_target_id "$REGION")"
OUTPUT_JSON="$OUTPUT_DIR/aws_eks_addon_currency_${_TARGET_ID}.json"
_FAILURE_LOG="$(mktemp -t aws_eks_addon_currency_fail.XXXXXX)"
_API_FAILURES="$(mktemp -t aws_eks_addon_currency_apifail.XXXXXX)"
_ERR="$(mktemp -t aws_eks_addon_currency_err.XXXXXX)"
_INSTALLED="$(mktemp -t aws_eks_addon_currency_installed.XXXXXX)"
_AVAILABLE="$(mktemp -t aws_eks_addon_currency_available.XXXXXX)"
_RENDER="$(mktemp -t aws_eks_addon_currency_render.XXXXXX)"
_CLUSTER_NAMES="$(mktemp -t aws_eks_addon_currency_cluster_names.XXXXXX)"
_ADDON_NAMES="$(mktemp -t aws_eks_addon_currency_addon_names.XXXXXX)"
_VERSION_ADDON_PAIRS="$(mktemp -t aws_eks_addon_currency_version_addon_pairs.XXXXXX)"
trap 'rm -f "$_FAILURE_LOG" "$_API_FAILURES" "$_ERR" "$_INSTALLED" "$_AVAILABLE" "$_RENDER" "$_AWS_ERR_LOG" "$_CLUSTER_NAMES" "$_ADDON_NAMES" "$_VERSION_ADDON_PAIRS"' EXIT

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

POLICY="${EKS_ADDON_POLICY:-default}"
case "$POLICY" in
    default|latest) ;;
    *) aws_report_target_misconfigured "EKS_ADDON_POLICY must be 'default' or 'latest', got '$POLICY'"; exit 1 ;;
esac
EXCLUDED=$(jq -Rcn --arg raw "${EKS_EXCLUDE_ADDONS:-}" \
    '$raw | split(",") | map(sub("^ +";"") | sub(" +$";"")) | map(select(length > 0))')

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
    k8s_version=""
    resp=$(aws eks describe-cluster --name "$cluster" --output json 2>"$_ERR")
    if [ $? -ne 0 ]; then
        record_failure "eks:DescribeCluster" "aws eks describe-cluster ($cluster) failed"
        log_error "Failed to describe cluster $cluster"
    else
        k8s_version=$(printf '%s' "$resp" | jq -r '.cluster.version // ""')
    fi

    resp=$(aws eks list-addons --cluster-name "$cluster" --output json 2>"$_ERR")
    if [ $? -ne 0 ]; then
        record_failure "eks:ListAddons" "aws eks list-addons ($cluster) failed"
        log_error "Failed to list add-ons on cluster $cluster"
        continue
    fi
    printf '%s' "$resp" | jq -r '.addons[]? | select(. != null and . != "")' > "$_ADDON_NAMES"
    while read -r addon; do
        [ -z "$addon" ] && continue
        detail=$(aws eks describe-addon --cluster-name "$cluster" --addon-name "$addon" --output json 2>"$_ERR")
        if [ $? -ne 0 ]; then
            record_failure "eks:DescribeAddon" "aws eks describe-addon ($cluster/$addon) failed"
            log_error "Failed to describe add-on $addon on cluster $cluster"
            detail='{}'
        fi
        printf '%s' "$detail" | jq -c \
            --arg cluster "$cluster" --arg addon "$addon" --arg k8s "$k8s_version" '{
            cluster: $cluster, addon: $addon,
            kubernetes_version: (if $k8s == "" then null else $k8s end),
            observed: (.addon.addonVersion // null),
            addon_status: (.addon.status // null),
            last_modified_at: (.addon.modifiedAt // null)}' >> "$_INSTALLED"
    done < "$_ADDON_NAMES"
done < "$_CLUSTER_NAMES"

# One version lookup per distinct Kubernetes version and add-on pair: two
# clusters on the same version running the same add-on share one answer.
printf '%s' "$(cat "$_INSTALLED")" | jq -rs \
    '[.[] | select(.kubernetes_version != null) | {kubernetes_version, addon}] | unique[] | [.kubernetes_version, .addon] | @tsv' > "$_VERSION_ADDON_PAIRS"
while IFS=$'\t' read -r k8s addon; do
    [ -z "$k8s" ] || [ -z "$addon" ] && continue
    resp=$(aws eks describe-addon-versions --kubernetes-version "$k8s" --addon-name "$addon" --output json 2>"$_ERR")
    if [ $? -ne 0 ]; then
        record_failure "eks:DescribeAddonVersions" "aws eks describe-addon-versions ($k8s/$addon) failed"
        log_error "Failed to read compatible versions for $addon on Kubernetes $k8s"
        jq -cn --arg k "$k8s" --arg a "$addon" '{kubernetes_version: $k, addon: $a, versions: null}' >> "$_AVAILABLE"
        continue
    fi
    printf '%s' "$resp" | jq -c --arg k "$k8s" --arg a "$addon" '
        . as $r | {kubernetes_version: $k, addon: $a,
          versions: (if (($r.addons // []) | length) == 0 then null
                     else [$r.addons[] | .addonVersions[]? | {
                        version: .addonVersion,
                        is_default: ([.compatibilities[]? | select(.defaultVersion == true)] | length > 0)}]
                     end)}' >> "$_AVAILABLE"
done < "$_VERSION_ADDON_PAIRS"

# Versions compare as a semantic version plus the eksbuild number, each part
# numeric: as text, v1.14.7-eksbuild.4 sorts after v1.14.7-eksbuild.35.
jq -n \
  --arg profile "$PROFILE" --arg region "$REGION" --arg datetime "$DATETIME" \
  --arg account_id "$ACCOUNT_ID" --arg arn "$ARN" --arg policy "$POLICY" \
  --argjson excluded "$EXCLUDED" \
  --slurpfile installed "$_INSTALLED" --slurpfile available "$_AVAILABLE" \
  --slurpfile failures "$_API_FAILURES" '
    def akey: (. // "") | sub("^v";"") | split("-eksbuild.") as $p
      | [($p[0] | split(".") | map(if test("^[0-9]+$") then tonumber else . end)),
         (if ($p | length) > 1 then ($p[1] | if test("^[0-9]+$") then tonumber else . end) else 0 end)];
    (reduce $available[] as $a ({}; .["\($a.kubernetes_version)|\($a.addon)"] = $a.versions)) as $lookup
    | ($installed | map(
        . as $i
        | ($lookup["\($i.kubernetes_version)|\($i.addon)"] // null) as $versions
        | (if $versions == null or ($versions | length) == 0 then null
           else ($versions | max_by(.version | akey) | .version) end) as $latest
        | (if $versions == null then null
           else ([$versions[] | select(.is_default)] | if length == 0 then null
                 else (max_by(.version | akey) | .version) end) end) as $default
        | (if $policy == "latest" then $latest else $default end) as $reference
        | (if $reference == null or $i.observed == null then null
           else (($i.observed | akey) >= ($reference | akey)) end) as $meets
        | {
            resource: "\($i.cluster)/\($i.addon)",
            cluster: $i.cluster,
            addon: $i.addon,
            kubernetes_version: $i.kubernetes_version,
            observed: $i.observed,
            latest_available: $latest,
            default_version: $default,
            available_since: null,
            days_behind: null,
            reference_source: "eks:DescribeAddonVersions",
            reference_retrieved_at: $datetime,
            policy: $policy,
            meets_policy: $meets,
            addon_status: $i.addon_status,
            last_modified_at: $i.last_modified_at,
            status: (if $meets == null then "unavailable"
                     elif ($meets | not) then "past_threshold"
                     elif ($latest != null and (($i.observed | akey) < ($latest | akey))) then "behind"
                     else "current" end),
            excluded: (($excluded | index($i.addon)) != null)
          })) as $results
    | ($results | map(select(.excluded | not))) as $scope
    | {
        metadata: {
            profile: $profile, region: $region, datetime: $datetime,
            account_id: $account_id, arn: $arn, policy: $policy,
            partial_failure: ($failures | length > 0), api_failures: $failures
        },
        summary: {
            policy: $policy,
            addons: ($scope | length),
            meets_policy: ($scope | map(select(.meets_policy == true)) | length),
            current: ($scope | map(select(.status == "current")) | length),
            behind: ($scope | map(select(.status == "behind")) | length),
            past_threshold: ($scope | map(select(.status == "past_threshold")) | length),
            unavailable: ($scope | map(select(.status == "unavailable")) | length),
            addons_past_threshold: ($scope | map(select(.status == "past_threshold") | .resource)),
            excluded_addons: ($results | map(select(.excluded) | .resource))
        },
        results: ($results | sort_by(.resource))
    }' > "$_RENDER" || {
    log_error "Failed to render the evidence JSON"
    aws_report_render_failed "could not render $OUTPUT_JSON from the collected EKS add-on responses"
    exit 1
}
mv "$_RENDER" "$OUTPUT_JSON"

aws_finish
