#!/bin/bash
#
# K8s — Kubernetes Security Configuration Validation
#
# For each EKS cluster in $AWS_DEFAULT_REGION (under $AWS_PROFILE), collects:
#   - pod security contexts
#   - validating webhook configurations
#   - network policies
#   - podSecurity: the settings of every pod and of its containers, init
#     containers and ephemeral containers, with the value each container
#     inherits from the pod
# Counts least-privilege settings for every container of every pod, per
# cluster and across all clusters.
#
# Output: $EVIDENCE_DIR/k8s_kubectl_security.json
# Optional env (else the AWS CLI's ambient identity/region — EKS IRSA /
#   instance role / SSO / ~/.aws): AWS_PROFILE, AWS_DEFAULT_REGION
# Required tools: aws, kubectl, jq

set -o pipefail

[ -f .env ] && { set -a; . .env; set +a; }

OUTPUT_DIR="${EVIDENCE_DIR:-./evidence}"
mkdir -p "$OUTPUT_DIR"

# Identity/region come from the AWS CLI's own credential chain — env vars when
# the runner sets them, else ambient (EKS IRSA / instance role / SSO / ~/.aws).
# We do NOT pass --profile/--region; the CLI reads AWS_PROFILE / AWS_DEFAULT_REGION
# itself. PROFILE and REGION (set by eks.sh) go in the evidence metadata only;
# empty = ambient.
PROFILE="${AWS_PROFILE:-}"

OUTPUT_JSON="$OUTPUT_DIR/k8s_kubectl_security.json"
_WORK="$(mktemp -d -t k8s_kubectl_security.XXXXXX)"
_CLUSTERS_NDJSON="$_WORK/clusters.ndjson"   # one result object per cluster read
: > "$_CLUSTERS_NDJSON"
_PODSEC_NDJSON="$_WORK/podsecurity.ndjson" # one podSecurity entry per cluster whose pods were read
: > "$_PODSEC_NDJSON"
_ALL_CLUSTERS="$_WORK/all_clusters.json"   # the cluster list; null until it is read
_CLUSTER_NAMES="$_WORK/cluster_names"
echo null > "$_ALL_CLUSTERS"

log_info() { printf '%s INFO k8s_kubectl_security %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }

# Per-run kubeconfig, the CLI error text behind each failure, and the shared
# failure path (report_failure writes the reason to $FETCHER_STATUS_FILE).
source "$(dirname "$0")/../_shared/eks.sh"
trap 'rm -rf "$_WORK"; eks_cleanup' EXIT

# One cluster's result from `kubectl get pods -o json`: every container of every
# pod, with its own securityContext and the pod's, and the least-privilege counts
# for that cluster. Container ids are namespace/pod/container.
#
# runAsNonRoot is the one counted field that a pod-level securityContext can set
# for its containers; a container's own value wins, false included (so not `//`).
# privileged, allowPrivilegeEscalation, readOnlyRootFilesystem and capabilities
# exist only on the container, so "missing context" means the container has none.
read -r -d '' CLUSTER_JQ <<'JQ'
[ .items[]
  | (.metadata.namespace + "/" + .metadata.name) as $pod
  | (.spec.securityContext // {}) as $podctx
  | .spec.containers[]?
  | { id: ($pod + "/" + .name),
      namespace: ($pod | split("/")[0]),
      pod: ($pod | split("/")[1]),
      container: .name,
      securityContext: (.securityContext // {}),
      podSecurityContext: $podctx } ] as $c
| { clusterName: $name,
    podSecurityContexts: [$c[] | del(.id)],
    validatingWebhooks: $webhooks,
    networkPolicies: $network,
    leastPrivilegeSummary: {
      total_containers: ($c | length),
      run_as_non_root: [$c[] | select(
          (if .securityContext | has("runAsNonRoot") then .securityContext.runAsNonRoot
           else .podSecurityContext.runAsNonRoot end) == true)] | length,
      allow_privilege_escalation_false: [$c[] | select(.securityContext.allowPrivilegeEscalation == false)] | length,
      read_only_root_filesystem: [$c[] | select(.securityContext.readOnlyRootFilesystem == true)] | length,
      drop_all_capabilities: [$c[] | select((.securityContext.capabilities.drop // []) | index("ALL"))] | length,
      privileged_containers: [$c[] | select(.securityContext.privileged == true) | .id],
      missing_context_containers: [$c[] | select(.securityContext | length == 0) | .id],
      excessive_capabilities_containers: [$c[] | select((.securityContext.capabilities.add // []) | length > 0) | .id]
    } }
JQ

# One cluster's podSecurity entry from `kubectl get pods -o json`. It keeps
# only the named fields, so environment variables, commands and arguments
# (which can hold secrets) never reach the evidence. An effective value is the
# container's value, else the pod's value, else null; `//` would treat false
# as unset, so first_set compares with null.
read -r -d '' POD_SECURITY_JQ <<'JQ'
def first_set($a; $b): if $a != null then $a else $b end;
def container($pod; $type):
  (.securityContext // {}) as $own
  | { name, type: $type, image,
      effective: {
        runAsNonRoot: first_set($own.runAsNonRoot; $pod.runAsNonRoot),
        runAsUser: first_set($own.runAsUser; $pod.runAsUser),
        seccompProfile: first_set($own.seccompProfile; $pod.seccompProfile) },
      securityContext: {
        runAsNonRoot: $own.runAsNonRoot,
        runAsUser: $own.runAsUser,
        runAsGroup: $own.runAsGroup,
        seccompProfile: $own.seccompProfile,
        privileged: $own.privileged,
        allowPrivilegeEscalation: $own.allowPrivilegeEscalation,
        readOnlyRootFilesystem: $own.readOnlyRootFilesystem,
        capabilities: { add: $own.capabilities.add, drop: $own.capabilities.drop } } };
if (.items | type) != "array" then error("the pod list has no items") else . end
| { clusterName: $name,
    pods: [ .items[]
      | (.spec.securityContext // {}) as $pod
      | { namespace: .metadata.namespace,
          name: .metadata.name,
          phase: .status.phase,
          hostNetwork: .spec.hostNetwork,
          hostPID: .spec.hostPID,
          hostIPC: .spec.hostIPC,
          automountServiceAccountToken: .spec.automountServiceAccountToken,
          securityContext: {
            runAsNonRoot: $pod.runAsNonRoot,
            runAsUser: $pod.runAsUser,
            runAsGroup: $pod.runAsGroup,
            fsGroup: $pod.fsGroup,
            supplementalGroups: $pod.supplementalGroups,
            seccompProfile: $pod.seccompProfile },
          containers: (
            [(.spec.containers // [])[] | container($pod; "container")]
            + [(.spec.initContainers // [])[] | container($pod; "initContainer")]
            + [(.spec.ephemeralContainers // [])[] | container($pod; "ephemeralContainer")]) } ] }
JQ

# The evidence file: every cluster read, and a summary that adds their counts.
# Ids in the summary lists gain the cluster: cluster/namespace/pod/container.
read -r -d '' OUTPUT_JQ <<'JQ'
($clusters | map(.leastPrivilegeSummary as $s | .clusterName as $n
   | $s | with_entries(if (.value | type) == "array" then .value |= map($n + "/" + .) else . end))) as $per
| (reduce $per[] as $s (
    { total_containers: 0, run_as_non_root: 0, allow_privilege_escalation_false: 0,
      read_only_root_filesystem: 0, drop_all_capabilities: 0, privileged_containers: [],
      missing_context_containers: [], excessive_capabilities_containers: [] };
    with_entries(.key as $k | .value += $s[$k]))) as $total
| { metadata: { region: $region, profile: $profile, datetime: $datetime },
    results: $clusters,
    podSecurity: (if $all[0] == null then null else
      [$all[0][] as $n | { clusterName: $n,
        pods: (first($podsec[] | select(.clusterName == $n) | .pods) // null) }] end),
    summary: {
      least_privilege_summary: $total,
      formatted_summary: (
        "Least Privilege Summary for \($clusters | length) cluster(s)"
        + (if ($clusters | length) > 0 then " (\($clusters | map(.clusterName) | join(", ")))" else "" end) + ":\n"
        + "- Total Containers: \($total.total_containers)\n"
        + "- With 'runAsNonRoot': \($total.run_as_non_root)\n"
        + "- With 'allowPrivilegeEscalation: false': \($total.allow_privilege_escalation_false)\n"
        + "- With 'readOnlyRootFilesystem': \($total.read_only_root_filesystem)\n"
        + "- With 'capabilities: drop [ALL]': \($total.drop_all_capabilities)\n"
        + "- Privileged: \($total.privileged_containers | length)\n"
        + "- Missing securityContext: \($total.missing_context_containers | length)\n"
        + "- Excessive capabilities: \($total.excessive_capabilities_containers | length)")
    } }
JQ

DATETIME="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

write_output() {
    jq -n --slurpfile clusters "$_CLUSTERS_NDJSON" \
        --slurpfile podsec "$_PODSEC_NDJSON" --slurpfile all "$_ALL_CLUSTERS" \
        --arg region "$REGION" --arg profile "$PROFILE" --arg datetime "$DATETIME" \
        "$OUTPUT_JQ" > "$_WORK/output.json" && mv "$_WORK/output.json" "$OUTPUT_JSON"
}

# An empty result first, so a run that fails before any cluster still leaves
# a well-formed file.
write_output

if ! clusters=$(eks_list_clusters); then
    eks_report_failure "Failed to list EKS clusters" ""
    exit 1
fi
# From here on, a cluster that is not read shows `pods: null` in podSecurity.
echo "$clusters" | jq -c 'if type == "array" then . else null end' > "$_ALL_CLUSTERS" 2>/dev/null \
    || echo null > "$_ALL_CLUSTERS"

any_cluster_successful=false
error_occurred=false

echo "$clusters" | jq -r '.[]' > "$_CLUSTER_NAMES"
while read -r cluster_name; do
    log_info "Processing cluster $cluster_name"

    if ! eks_use_cluster "$cluster_name"; then
        error_occurred=true
        continue
    fi

    # Files, not variables: a large cluster's pod list is too long for a
    # command-line argument to jq.
    if ! kubectl get pods --all-namespaces -o json > "$_WORK/pods.json" 2>/dev/null; then
        eks_record_failure "$cluster_name" "kubectl get pods (security contexts)" "$(eks_last_kubectl_error)"
        error_occurred=true
        continue
    fi

    # An empty or malformed reply is a failure, not "no pods".
    if ! jq -c --arg name "$cluster_name" "$POD_SECURITY_JQ" "$_WORK/pods.json" > "$_WORK/podsecurity.part" 2>/dev/null \
            || [ ! -s "$_WORK/podsecurity.part" ]; then
        eks_record_failure "$cluster_name" "pod security settings" "kubectl returned no readable pod list"
        error_occurred=true
        continue
    fi
    cat "$_WORK/podsecurity.part" >> "$_PODSEC_NDJSON"

    if ! kubectl get validatingwebhookconfigurations -A -o yaml > "$_WORK/webhooks.yaml" 2>/dev/null; then
        eks_record_failure "$cluster_name" "kubectl get validatingwebhookconfigurations" "$(eks_last_kubectl_error)"
        error_occurred=true
        continue
    fi

    if ! kubectl get networkpolicies -A -o yaml > "$_WORK/networkpolicies.yaml" 2>/dev/null; then
        eks_record_failure "$cluster_name" "kubectl get networkpolicies" "$(eks_last_kubectl_error)"
        error_occurred=true
        continue
    fi

    if ! jq -c --arg name "$cluster_name" \
            --rawfile webhooks "$_WORK/webhooks.yaml" \
            --rawfile network "$_WORK/networkpolicies.yaml" \
            "$CLUSTER_JQ" "$_WORK/pods.json" >> "$_CLUSTERS_NDJSON"; then
        eks_record_failure "$cluster_name" "security context summary" "jq could not process the kubectl output"
        error_occurred=true
        continue
    fi

    any_cluster_successful=true
done < "$_CLUSTER_NAMES"

# The clusters that worked are kept even when another one failed.
if ! write_output; then
    eks_record_failure "all" "summary" "jq could not write $OUTPUT_JSON"
    error_occurred=true
fi

if [ "$any_cluster_successful" = false ]; then
    eks_report_failure "No clusters were successfully processed" ""
    exit 1
fi

if [ "$error_occurred" = true ]; then
    eks_report_failure "Some clusters had processing errors"
    exit 1
fi

log_info "Evidence saved to $OUTPUT_JSON"
