#!/bin/bash
#
# AWS — EKS Least Privilege and Security Configuration
#
# For each EKS cluster, collects logging configuration, pod-identity
# associations, and installed add-ons. Aggregates a per-account summary.
# Also records the IAM roles that workloads get: the cluster's OIDC issuer and
# whether IAM has a provider for it, the IAM roles that trust that provider
# (IAM roles for service accounts, IRSA), and the role of each pod-identity
# association.
#
# Output: $EVIDENCE_DIR/aws_eks_least_privilege.json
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
OUTPUT_JSON="$OUTPUT_DIR/aws_eks_least_privilege_${_TARGET_ID}.json"
_FETCHER_TMP_JSON="$(mktemp -t aws_eks_least_privilege.XXXXXX.json)"
_FAILURE_LOG="$(mktemp -t aws_eks_least_privilege_fail.XXXXXX)"
# Workload identity data, one JSON object per line, joined into the evidence at the end.
_ISSUERS="$(mktemp -t aws_eks_least_privilege_issuers.XXXXXX)"
_POD_ROLES="$(mktemp -t aws_eks_least_privilege_pod_roles.XXXXXX)"
_POD_UNREAD="$(mktemp -t aws_eks_least_privilege_pod_unread.XXXXXX)"
_PROVIDERS="$(mktemp -t aws_eks_least_privilege_providers.XXXXXX)"
_ROLES="$(mktemp -t aws_eks_least_privilege_roles.XXXXXX)"
_PAGE="$(mktemp -t aws_eks_least_privilege_page.XXXXXX)"
_MATCHES="$(mktemp -t aws_eks_least_privilege_matches.XXXXXX)"
_ROLE_POLICIES="$(mktemp -t aws_eks_least_privilege_role_policies.XXXXXX)"
trap 'rm -f "$_FETCHER_TMP_JSON" "$_FAILURE_LOG" "$_AWS_ERR_LOG" "$_ISSUERS" "$_POD_ROLES" "$_POD_UNREAD" "$_PROVIDERS" "$_ROLES" "$_PAGE" "$_MATCHES" "$_ROLE_POLICIES"' EXIT

log_info() { printf '%s INFO aws_eks_least_privilege %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }
log_error() { printf '%s ERROR aws_eks_least_privilege %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }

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
  '{"metadata": {"profile": $profile, "region": $region, "datetime": $datetime, "account_id": $account_id, "arn": $arn}, "results": [], "summary": {"clusters": {"total": 0, "logging_enabled": 0, "pod_identities": 0}}}' \
  > "$OUTPUT_JSON"

clusters=$(aws eks list-clusters --query "clusters" --output json 2>/dev/null)
list_exit=$?
if [ $list_exit -ne 0 ]; then
    echo "aws eks list-clusters failed (exit=$list_exit)" >> "$_FAILURE_LOG"
    log_error "Failed to list EKS clusters"
else
    total_clusters=0
    logging_enabled=0
    total_pod_identities=0

    while read -r cluster_name; do
        total_clusters=$((total_clusters + 1))

        # One describe-cluster call gives both the logging config and the OIDC issuer.
        cluster_desc=$(aws eks describe-cluster --name "$cluster_name" --output json 2>/dev/null)
        if [ $? -ne 0 ]; then
            echo "aws eks describe-cluster ($cluster_name) failed" >> "$_FAILURE_LOG"
            logging_config='{}'
            jq -cn --arg c "$cluster_name" '{cluster: $c, read: false, issuer: null}' >> "$_ISSUERS"
        else
            logging_config=$(printf '%s' "$cluster_desc" | jq '.cluster.logging')
            printf '%s' "$cluster_desc" | jq -c --arg c "$cluster_name" \
                '{cluster: $c, read: true, issuer: (.cluster.identity.oidc.issuer // null)}' >> "$_ISSUERS"
        fi

        pod_identities=$(aws eks list-pod-identity-associations --cluster-name "$cluster_name" --output json 2>/dev/null)
        if [ $? -ne 0 ]; then
            echo "aws eks list-pod-identity-associations ($cluster_name) failed" >> "$_FAILURE_LOG"
            pod_identities='{"associations":[]}'
            echo "$cluster_name" >> "$_POD_UNREAD"
        else
            # The list does not return the role, so read each association.
            while read -r association_id; do
                [ -n "$association_id" ] || continue
                association=$(aws eks describe-pod-identity-association --cluster-name "$cluster_name" \
                    --association-id "$association_id" --output json 2>/dev/null)
                if [ $? -ne 0 ]; then
                    echo "aws eks describe-pod-identity-association ($cluster_name/$association_id) failed" >> "$_FAILURE_LOG"
                    printf '%s' "$pod_identities" | jq -c --arg c "$cluster_name" --arg id "$association_id" \
                        '.associations[] | select(.associationId == $id)
                         | {cluster: $c, associationId, namespace, serviceAccount, roleArn: null}' >> "$_POD_ROLES"
                else
                    printf '%s' "$association" | jq -c --arg c "$cluster_name" \
                        '.association | {cluster: $c, associationId, namespace, serviceAccount, roleArn: (.roleArn // null)}' >> "$_POD_ROLES"
                fi
            done < <(printf '%s' "$pod_identities" | jq -r '.associations[]?.associationId // empty')
        fi

        addons=$(aws eks list-addons --cluster-name "$cluster_name" --output json 2>/dev/null)
        if [ $? -ne 0 ]; then
            echo "aws eks list-addons ($cluster_name) failed" >> "$_FAILURE_LOG"
            addons='{"addons":[]}'
        fi

        if echo "$logging_config" | jq -e '.clusterLogging[0].enabled == true' > /dev/null 2>&1; then
            logging_enabled=$((logging_enabled + 1))
        fi
        pod_identity_count=$(echo "$pod_identities" | jq -r '.associations | length // 0')
        total_pod_identities=$((total_pod_identities + pod_identity_count))

        cluster_data=$(jq -n \
            --arg name "$cluster_name" \
            --argjson logging "$logging_config" \
            --argjson identities "$pod_identities" \
            --argjson addons "$addons" \
            '{"clusterName": $name, "loggingConfig": $logging, "podIdentities": $identities, "addons": $addons}')

        jq --argjson cluster "$cluster_data" '.results += [$cluster]' "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON"

    done < <(echo "$clusters" | jq -r '.[]')

    jq --arg total "$total_clusters" --arg logging "$logging_enabled" --arg identities "$total_pod_identities" \
       '.summary.clusters = {"total": ($total | tonumber), "logging_enabled": ($logging | tonumber), "pod_identities": ($identities | tonumber)}' \
       "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON"

    # --- Workload IAM roles (IRSA) ---------------------------------------------
    # IAM is global, so each list is read once per run, not once per cluster.
    # With no clusters there is nothing to match, so no IAM call is made.
    providers_read=true
    roles_read=true
    if [ "$total_clusters" -gt 0 ]; then
        if ! aws iam list-open-id-connect-providers --output json > "$_PROVIDERS" 2>/dev/null; then
            echo "aws iam list-open-id-connect-providers failed" >> "$_FAILURE_LOG"
            providers_read=false
            : > "$_PROVIDERS"
        fi

        # Paged by hand, so a failed page makes the role list unread (null), not short.
        # Each role is kept as name, ARN and trust policy only, in a file, never in argv.
        token=""
        while :; do
            if [ -n "$token" ]; then
                aws iam list-roles --max-items 1000 --starting-token "$token" --output json > "$_PAGE" 2>/dev/null
            else
                aws iam list-roles --max-items 1000 --output json > "$_PAGE" 2>/dev/null
            fi
            if [ $? -ne 0 ]; then
                echo "aws iam list-roles failed" >> "$_FAILURE_LOG"
                roles_read=false
                : > "$_ROLES"
                break
            fi
            jq -c '
                def hexval: ascii_downcase | explode
                    | reduce .[] as $c (0; . * 16 + (if $c >= 97 then $c - 87 else $c - 48 end));
                def urldecode: gsub("%(?<h>[0-9A-Fa-f]{2})"; [.h | hexval] | implode);
                .Roles[]? | {name: .RoleName, arn: .Arn,
                    trust: (.AssumeRolePolicyDocument
                        | if type == "string" then (. as $s | try fromjson catch ($s | urldecode | try fromjson catch null)) else . end)}
            ' "$_PAGE" >> "$_ROLES"
            next_token=$(jq -r '.NextToken // ""' "$_PAGE")
            if [ -z "$next_token" ] || [ "$next_token" = "$token" ]; then
                break
            fi
            token="$next_token"
        done

        # The roles whose trust policy names a cluster's OIDC provider as a federated
        # principal. The service accounts come from the <issuer>:sub condition values,
        # as written, wildcards included.
        if [ "$roles_read" = true ]; then
            jq -cn --slurpfile issuers "$_ISSUERS" '
                def as_list: if . == null then [] elif type == "array" then . else [.] end;
                [inputs] as $roles
                | $issuers[] | select(.issuer != null) | .cluster as $cluster
                | (.issuer | sub("^https://"; "")) as $path
                | $roles[] | .name as $name | .arn as $arn
                | [(.trust.Statement? | as_list)[]
                    | select(.Effect == "Allow")
                    | select(any((.Principal.Federated? | as_list)[]; endswith(":oidc-provider/" + $path)))] as $st
                | select($st | length > 0)
                | [$st[] | (.Condition // {}) | to_entries[] | .value | to_entries[]
                    | select(.key == ($path + ":sub")) | .value | as_list[]] as $accounts
                | {cluster: $cluster, roleName: $name, roleArn: $arn,
                   serviceAccounts: ($accounts | unique),
                   serviceAccountWildcard: any($accounts[]; test("[*?]")),
                   subCondition: all($st[]; (.Condition // {}) | [.[] | keys[]] | index($path + ":sub") != null),
                   audienceCondition: all($st[]; (.Condition // {}) | [.[] | keys[]] | index($path + ":aud") != null)}
            ' "$_ROLES" > "$_MATCHES"

            # Policy names and ARNs only, never the policy documents.
            while read -r role_name; do
                [ -n "$role_name" ] || continue
                attached=$(aws iam list-attached-role-policies --role-name "$role_name" --output json 2>/dev/null)
                if [ $? -ne 0 ]; then
                    echo "aws iam list-attached-role-policies ($role_name) failed" >> "$_FAILURE_LOG"
                    attached='null'
                else
                    attached=$(printf '%s' "$attached" | jq -c '[.AttachedPolicies[]?.PolicyArn]')
                fi
                inline=$(aws iam list-role-policies --role-name "$role_name" --output json 2>/dev/null)
                if [ $? -ne 0 ]; then
                    echo "aws iam list-role-policies ($role_name) failed" >> "$_FAILURE_LOG"
                    inline='null'
                else
                    inline=$(printf '%s' "$inline" | jq -c '[.PolicyNames[]?]')
                fi
                jq -cn --arg n "$role_name" --argjson a "$attached" --argjson i "$inline" \
                    '{roleName: $n, attachedPolicyArns: $a, inlinePolicyNames: $i}' >> "$_ROLE_POLICIES"
            done < <(jq -r '.roleName' "$_MATCHES" | sort -u)
        fi
    fi

    # Append the workload identity fields to each cluster, and their counts to the summary.
    # null means "could not be read"; an empty list means "none".
    jq --slurpfile issuers "$_ISSUERS" --slurpfile providers_doc "$_PROVIDERS" \
       --slurpfile matches "$_MATCHES" --slurpfile policies "$_ROLE_POLICIES" \
       --slurpfile pod_roles "$_POD_ROLES" --rawfile pod_unread "$_POD_UNREAD" \
       --arg providers_read "$providers_read" --arg roles_read "$roles_read" '
        ($pod_unread | split("\n") | map(select(length > 0))) as $unread
        | ([$providers_doc[]?.OpenIDConnectProviderList[]?.Arn]) as $provider_arns
        | .results |= map(
            .clusterName as $c
            | ([$issuers[] | select(.cluster == $c)] | .[0]) as $i
            | (if $i == null or $i.read == false then null else $i.issuer end) as $issuer
            | . + {
                oidcIssuer: $issuer,
                oidcProviderExists: (
                    if $i == null or $i.read == false or $providers_read != "true" then null
                    elif $issuer == null then false
                    else ($issuer | sub("^https://"; "")) as $path
                        | any($provider_arns[]; endswith(":oidc-provider/" + $path)) end),
                irsaRoles: (
                    if $i == null or $i.read == false or $roles_read != "true" then null
                    else [$matches[] | select(.cluster == $c) | .roleName as $n
                        | del(.cluster)
                        + (([$policies[] | select(.roleName == $n)] | .[0]
                            // {attachedPolicyArns: null, inlinePolicyNames: null}) | del(.roleName))] end),
                podIdentityRoles: (
                    if ($unread | index($c)) != null then null
                    else [$pod_roles[] | select(.cluster == $c) | del(.cluster)] end)
              })
        | .results as $r
        | .summary += {
            clusters_without_oidc_provider: (
                if any($r[]; .oidcProviderExists == null) then null
                else [$r[] | select(.oidcProviderExists == false)] | length end),
            irsa_roles: (
                if any($r[]; .irsaRoles == null) then null
                else [$r[].irsaRoles[].roleArn] | unique | length end),
            irsa_roles_with_wildcard_service_account: (
                if any($r[]; .irsaRoles == null) then null
                else [$r[].irsaRoles[] | select(.serviceAccountWildcard) | .roleArn] | unique | length end),
            irsa_roles_without_sub_condition: (
                if any($r[]; .irsaRoles == null) then null
                else [$r[].irsaRoles[] | select(.subCondition | not) | .roleArn] | unique | length end),
            pod_identity_roles: (
                if any($r[]; .podIdentityRoles == null) or any($r[].podIdentityRoles[]?; .roleArn == null) then null
                else [$r[].podIdentityRoles[].roleArn] | unique | length end)
          }
    ' "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON"
fi

# When the cluster list could not be read, nothing below it is known.
if [ $list_exit -ne 0 ]; then
    jq '.summary += {clusters_without_oidc_provider: null, irsa_roles: null,
        irsa_roles_with_wildcard_service_account: null, irsa_roles_without_sub_condition: null,
        pod_identity_roles: null}' "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON"
fi

aws_finish
