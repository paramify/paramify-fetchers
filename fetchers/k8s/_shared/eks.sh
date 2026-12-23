#!/usr/bin/env bash
# Shared helpers for the k8s (EKS) fetchers. SOURCED, not executed:
#
#   source "$(dirname "$0")/../_shared/eks.sh"
#   trap 'eks_cleanup' EXIT
#   clusters=$(eks_list_clusters) || { eks_report_failure "Failed to list EKS clusters" ""; exit 1; }
#   # Read the loop from a temp file, not `< <(...)`: process substitution needs
#   # /dev/fd, and a runner such as AWS Lambda has none.
#   echo "$clusters" | jq -r '.[]' > "$_CLUSTER_NAMES"
#   while read -r cluster; do
#       eks_use_cluster "$cluster" || { error_occurred=true; continue; }
#       if ! pods=$(kubectl get pods -A -o json); then
#           eks_record_failure "$cluster" "kubectl get pods" "$(eks_last_kubectl_error)"
#           ...
#   done < "$_CLUSTER_NAMES"
#   eks_report_failure "No clusters were successfully processed"
#
# Why this file exists: every k8s fetcher ran `aws eks update-kubeconfig ...
# >/dev/null 2>&1` and kubectl with its stderr discarded. A run in EKS with IRSA
# whose IAM role had no EKS access entry reported only "Failed to update
# kubeconfig for cluster X" or "No clusters were successfully processed", so the
# operator could not tell an unmapped role from missing credentials, a missing
# RBAC grant or an unreachable private endpoint. Each failure now records the
# CLI's own error text, a hint for the common causes, and a classified code.
#
# It also gives each run its own kubeconfig. `update-kubeconfig` used to write
# to $HOME/.kube/config, which fails on a read-only root filesystem and, on a
# workstation, replaced the operator's current kubectl context.

_EKS_SHARED_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# report_failure, the transparent `aws` wrapper (it records failed calls in
# $_AWS_ERR_LOG) and aws_classify_code. The k8s fetchers reach EKS through the
# AWS CLI, so its errors classify the same way as in the aws category.
source "$_EKS_SHARED_DIR/../../aws/_shared/aws.sh"

# The region for the evidence metadata and the reports. aws.sh sets REGION from
# AWS_DEFAULT_REGION only, but the IRSA webhook sets AWS_REGION, so a fetcher that
# set REGION before this file wrote "region": "" in an EKS pod. Set it here, after
# aws.sh, for every k8s fetcher.
# shellcheck disable=SC2034  # read by the fetchers that source this file
REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-}}"

# One directory per run holds the kubeconfig and the error files. The
# kubeconfig path does not exist until `update-kubeconfig` creates it.
_EKS_DIR="$(mktemp -d -t k8s_eks.XXXXXX)"
export KUBECONFIG="$_EKS_DIR/kubeconfig"
# A hardened pod (readOnlyRootFilesystem, an emptyDir on /tmp) cannot write
# $HOME. The AWS CLI v2 creates ~/.aws (its credential cache) on every call, so
# there it fails before it reaches AWS: "[Errno 30] Read-only file system:
# '/root/.aws'" (seen on a live EKS test, 2026-12-10). Then HOME moves to this
# run's directory. The config and credentials files that the old HOME holds stay
# in use through AWS_CONFIG_FILE and AWS_SHARED_CREDENTIALS_FILE, so a profile
# still resolves.
if ! { [ -n "${HOME:-}" ] && { [ -w "$HOME/.aws" ] || { [ ! -e "$HOME/.aws" ] && [ -w "$HOME" ]; }; }; }; then
    if [ -z "${AWS_CONFIG_FILE:-}" ] && [ -f "${HOME:-}/.aws/config" ]; then
        export AWS_CONFIG_FILE="$HOME/.aws/config"
    fi
    if [ -z "${AWS_SHARED_CREDENTIALS_FILE:-}" ] && [ -f "${HOME:-}/.aws/credentials" ]; then
        export AWS_SHARED_CREDENTIALS_FILE="$HOME/.aws/credentials"
    fi
    export HOME="$_EKS_DIR/home"
    mkdir -p "$HOME"
fi

_EKS_FAILURES="$_EKS_DIR/failures"   # one line per failed step, across the run
_EKS_KUBECTL_ERR="$_EKS_DIR/kubectl.err"
: > "$_EKS_FAILURES"

# eks_cleanup -- remove the per-run kubeconfig and error files. Call it from the
# fetcher's EXIT trap.
eks_cleanup() {
    rm -rf "$_EKS_DIR"
    rm -f "$_AWS_ERR_LOG"
}

_eks_log() {
    printf '%s %s %s %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$1" "$(_fetcher_label "$0")" "$2" >&2
}

_eks_region() {
    printf '%s' "${AWS_REGION:-${AWS_DEFAULT_REGION:-the AWS CLI default region}}"
}

# The identity the AWS CLI resolved (IRSA, Pod Identity, instance role, profile
# or keys). `command aws` on purpose: this call only decorates a report, so its
# own failure must not reach $_AWS_ERR_LOG and change the classified code.
_eks_caller_arn() {
    command aws sts get-caller-identity --query Arn --output text 2>/dev/null || printf 'unknown'
}

# kubectl ... -- the real kubectl, with the stderr of the last call also kept in
# $_EKS_KUBECTL_ERR. stdout, stderr and the exit code reach the caller unchanged,
# so `2>/dev/null` and `2>&1` call sites behave as before. A file, not a
# variable: call sites run in a $(...) subshell.
kubectl() {
    local _ec
    command kubectl "$@" 2>"$_EKS_KUBECTL_ERR"
    _ec=$?
    cat "$_EKS_KUBECTL_ERR" >&2
    return $_ec
}

# eks_last_kubectl_error -- the stderr of the most recent kubectl call.
eks_last_kubectl_error() {
    cat "$_EKS_KUBECTL_ERR" 2>/dev/null
}

# _eks_hint <error-text> -- the likely fix for a kubectl error, or nothing.
_eks_hint() {
    if printf '%s' "$1" | grep -qiE 'You must be logged in to the server|\(Unauthorized\)'; then
        printf 'the cluster does not accept the AWS identity %s: add an EKS access entry (or an aws-auth mapping) for its IAM role' "$(_eks_caller_arn)"
    elif printf '%s' "$1" | grep -qiE '\(Forbidden\)|is forbidden'; then
        printf 'the identity is mapped, but its Kubernetes RBAC does not allow this read: see Required permissions in fetchers/k8s/README.md'
    elif printf '%s' "$1" | grep -qiE 'getting credentials: exec'; then
        # kubectl prints "Unable to connect to the server" also when its exec
        # plugin (`aws eks get-token`) fails. The endpoint is not the problem.
        printf 'kubectl could not get a token from `aws eks get-token`: check the AWS credentials of this runner'
    elif printf '%s' "$1" | grep -qiE 'Unable to connect to the server|i/o timeout|connection refused|no such host|TLS handshake timeout'; then
        printf 'the cluster API endpoint is not reachable from this runner: check the endpoint access setting and the network path'
    fi
}

# eks_record_failure <cluster> <step> <error-text> -- log one failed step and keep
# it for the final report, with a hint for the common causes.
eks_record_failure() {
    local cluster="$1" step="$2" text hint line
    text="$(printf '%s' "$3" | tr '\n\r\t' '   ' | tr -s ' ' | sed -e 's/^ //' -e 's/ $//' | cut -c1-500)"
    [ -n "$text" ] || text="no error output"
    hint="$(_eks_hint "$text")"
    line="cluster $cluster: $step failed: $text${hint:+ -- $hint}"
    _eks_log ERROR "$line"
    printf '%s\n' "$line" >> "$_EKS_FAILURES"
}

# eks_list_clusters -- print the EKS cluster names as a JSON array. On failure,
# record the AWS error and return 1; the caller reports it with
# eks_report_failure, so the report sits next to its `exit 1`.
eks_list_clusters() {
    local out
    if ! out="$(aws eks list-clusters --query "clusters" --output json 2>&1)"; then
        printf '%s\n' "aws eks list-clusters in $(_eks_region) failed: $(printf '%s' "$out" | tr '\n\r\t' '   ' | tr -s ' ' | cut -c1-500)" >> "$_EKS_FAILURES"
        return 1
    fi
    _eks_log INFO "Found $(printf '%s' "$out" | jq 'length') EKS cluster(s) in $(_eks_region)"
    printf '%s\n' "$out"
}

# eks_use_cluster <cluster> -- write the cluster's entry to this run's
# kubeconfig and confirm the API server accepts our identity. Returns 1 after
# recording the reason when either step fails.
eks_use_cluster() {
    local cluster="$1" err
    if ! err="$(aws eks update-kubeconfig --name "$cluster" --kubeconfig "$KUBECONFIG" 2>&1 >/dev/null)"; then
        eks_record_failure "$cluster" "aws eks update-kubeconfig" "$err"
        return 1
    fi
    if ! kubectl get --raw /version --request-timeout=20s >/dev/null 2>&1; then
        eks_record_failure "$cluster" "kubectl connection check" "$(eks_last_kubectl_error)"
        return 1
    fi
    return 0
}

# _eks_classify_code [file] -- the contract code for the error text in <file>
# (default: this run's recorded failures). AWS error text first (it also covers
# the `aws eks get-token` text that kubectl relays when the credentials
# themselves are bad), then the kubectl wordings.
_eks_classify_code() {
    local code f="${1:-$_EKS_FAILURES}"
    code="$(aws_classify_code "$f")"
    if [ "$code" != "partial_failure" ]; then
        printf '%s' "$code"
    elif grep -qiE 'You must be logged in to the server|\(Unauthorized\)|\(Forbidden\)|is forbidden' "$f"; then
        printf 'not_authorized'
    elif grep -qiE 'getting credentials: exec' "$f"; then
        printf 'auth_failed'
    elif grep -qiE 'Unable to connect to the server|i/o timeout|connection refused|no such host|TLS handshake timeout' "$f"; then
        printf 'target_unreachable'
    else
        printf 'partial_failure'
    fi
}

# eks_report_failure <summary> [fallback-code] -- report the run's failures to the
# runner: the summary, the first three recorded failures, and a classified code.
# The fallback replaces an unclassified partial_failure (default: keep it; pass
# "" for no code).
eks_report_failure() {
    local summary="$1" fallback="${2-partial_failure}" count reasons code
    count=$(wc -l < "$_EKS_FAILURES" | tr -d ' ')
    if [ "${count:-0}" -eq 0 ]; then
        reasons="no EKS clusters found in $(_eks_region) for the AWS identity $(_eks_caller_arn)"
    else
        reasons="$(head -n 3 "$_EKS_FAILURES" | awk '{printf "%s%s", sep, $0; sep="; "}')"
        [ "$count" -gt 3 ] && reasons="${reasons} (+$((count - 3)) more)"
    fi
    code="$(_eks_classify_code)"
    [ "$code" = "partial_failure" ] && code="$fallback"
    FETCHER="${FETCHER:-$(_fetcher_label "$0")}" report_failure "$summary: $reasons" "$code"
}
