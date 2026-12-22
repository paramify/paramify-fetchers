#!/bin/bash
#
# K8s — EKS Pod Inventory
#
# For each EKS cluster in $AWS_DEFAULT_REGION (under $AWS_PROFILE), lists
# all pods with cluster/namespace/node/status/images.
#
# NOTE: this port drops the upstream's `aws sso login` step. The caller must
# already be authenticated (via SSO session cache, instance profile, OIDC,
# pre-exported AWS credentials, etc.) before invoking.
#
# Output: $EVIDENCE_DIR/k8s_eks_pod_inventory.json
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

OUTPUT_JSON="$OUTPUT_DIR/k8s_eks_pod_inventory.json"
_FETCHER_TMP_JSON="$(mktemp -t k8s_eks_pod_inventory.XXXXXX.json)"

log_info() { printf '%s INFO k8s_eks_pod_inventory %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }

# Per-run kubeconfig, the CLI error text behind each failure, and the shared
# failure path (report_failure writes the reason to $FETCHER_STATUS_FILE).
source "$(dirname "$0")/../_shared/eks.sh"
_CLUSTER_NAMES="$(mktemp -t k8s_eks_pod_inventory_cluster_names.XXXXXX)"
trap 'rm -f "$_FETCHER_TMP_JSON" "$_CLUSTER_NAMES"; eks_cleanup' EXIT

echo "[]" > "$OUTPUT_JSON"

if ! clusters=$(eks_list_clusters); then
    eks_report_failure "Failed to list EKS clusters" ""
    exit 1
fi

any_cluster_successful=false
error_occurred=false

echo "$clusters" | jq -r '.[]' > "$_CLUSTER_NAMES"
while read -r cluster; do
    log_info "Fetching pods for cluster $cluster"

    if ! eks_use_cluster "$cluster"; then
        error_occurred=true
        continue
    fi

    if ! pod_data=$(kubectl get pods --all-namespaces -o json 2>/dev/null); then
        eks_record_failure "$cluster" "kubectl get pods" "$(eks_last_kubectl_error)"
        error_occurred=true
        continue
    fi

    any_cluster_successful=true

    pod_data=$(echo "$pod_data" | jq --arg cluster "$cluster" '[.items[] | {
        cluster: $cluster,
        namespace: .metadata.namespace,
        pod_name: .metadata.name,
        node_name: .spec.nodeName,
        status: .status.phase,
        images: [.spec.containers[].image] | join(";")
    }]')

    jq --argjson newData "$pod_data" '. + $newData' "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON"
done < "$_CLUSTER_NAMES"

if [ "$any_cluster_successful" = false ]; then
    eks_report_failure "No clusters were successfully processed" ""
    exit 1
fi

if [ "$error_occurred" = true ]; then
    eks_report_failure "Some clusters had processing errors"
    exit 1
fi

log_info "Evidence saved to $OUTPUT_JSON"
