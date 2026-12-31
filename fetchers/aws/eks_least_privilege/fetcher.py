#!/usr/bin/env python3
"""AWS EKS least privilege and security configuration.

For each EKS cluster: its logging configuration, pod-identity associations and
installed add-ons. Also the IAM roles that its workloads get: the cluster's OIDC
issuer and whether IAM has a provider for it, the IAM roles that trust that
provider (IAM roles for service accounts, IRSA), and the role of each
pod-identity association. null means "could not be read"; [] means "none".

Output: $EVIDENCE_DIR/aws_eks_least_privilege_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import unquote

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

Row = Dict[str, Any]
UNREAD_POLICIES = {"attachedPolicyArns": None, "inlinePolicyNames": None}
# A StringNot*, Null or Bool condition does not restrict the service account, so it
# counts as no condition.
RESTRICTING_OPERATORS = ("StringEquals", "StringEqualsIgnoreCase", "StringLike")


def as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def trust_policy(document: Any) -> Optional[Row]:
    """A role's trust policy as an object, or None when it does not decode."""
    if isinstance(document, str):
        for text in (document, unquote(document)):
            try:
                document = json.loads(text)
                break
            except ValueError:
                pass
    return document if isinstance(document, dict) else None


def condition_values(statement: Row, key: str) -> List[Tuple[str, str]]:
    """The (operator, value) pairs that restrict `key`, values as written, wildcards included."""
    found = []
    condition = statement.get("Condition")
    for operator, tests in condition.items() if isinstance(condition, dict) else ():
        base = re.sub(r"IfExists$", "", re.sub(r"^(ForAnyValue|ForAllValues):", "", operator))
        if base not in RESTRICTING_OPERATORS or not isinstance(tests, dict):
            continue
        found += [(base, value) for name, values in tests.items() if name.lower() == key.lower()
                  for value in as_list(values) if isinstance(value, str)]
    return found


def trusting_statements(trust: Row, provider: str) -> List[Row]:
    """The Allow statements that name the OIDC provider as a federated principal."""
    statements = []
    for statement in as_list(trust.get("Statement")):
        if not isinstance(statement, dict) or statement.get("Effect") != "Allow":
            continue
        principal = statement.get("Principal")
        federated = as_list(principal.get("Federated")) if isinstance(principal, dict) else []
        if any(isinstance(arn, str) and arn.endswith(f":oidc-provider/{provider}") for arn in federated):
            statements.append(statement)
    return statements


def irsa_role(role: Row, trust: Row, provider: str) -> Optional[Row]:
    """The role as a role for service accounts of this OIDC provider, or None."""
    statements = trusting_statements(trust, provider)
    if not statements:
        return None
    subjects = [pair for statement in statements for pair in condition_values(statement, f"{provider}:sub")]
    return {
        "roleName": role["RoleName"],
        "roleArn": role["Arn"],
        "serviceAccounts": sorted({value for _, value in subjects}),
        # * and ? are wildcards only under StringLike.
        "serviceAccountWildcard": any(operator == "StringLike" and re.search(r"[*?]", value) is not None
                                      for operator, value in subjects),
        "subCondition": all(condition_values(statement, f"{provider}:sub") for statement in statements),
        "audienceCondition": all(condition_values(statement, f"{provider}:aud") for statement in statements),
    }


def role_in_account(arn: Optional[str], account: str) -> Optional[str]:
    """The name of a role in this account, else None: another account's role cannot be read from here."""
    parts = (arn or "").split(":")
    return parts[-1].split("/")[-1] if len(parts) > 4 and parts[4] == account else None


def read_pod_roles(run: aws.Run, cluster: str, associations: List[Row]) -> List[Row]:
    """The role of each pod-identity association. The list does not return the role."""
    rows = []
    for listed in associations:
        ident = listed.get("associationId")
        if not ident:
            continue
        answer = run.call("eks", "describe_pod_identity_association", clusterName=cluster, associationId=ident,
                          label=f"aws eks describe-pod-identity-association ({cluster}/{ident}) failed")
        association = listed if answer is None else answer.get("association") or {}
        rows.append({
            **{key: association.get(key) for key in ("associationId", "namespace", "serviceAccount")},
            "roleArn": None if answer is None else association.get("roleArn"),
            "targetRoleArn": None if answer is None else association.get("targetRoleArn"),
        })
    return rows


def read_roles(run: aws.Run) -> Optional[List[Tuple[Row, Row]]]:
    """Every IAM role with its trust policy. None when the list or a trust policy could
    not be read: a role left out would look like a role that trusts nobody."""
    answer = run.call("iam", "list_roles")
    if answer is None:
        return None
    roles, undecoded = [], []
    for role in answer.get("Roles") or []:
        trust = trust_policy(role.get("AssumeRolePolicyDocument"))
        if trust is None:
            undecoded.append(role["RoleName"])
        else:
            roles.append((role, trust))
    if undecoded:
        run.fail(f"aws iam list-roles: the trust policy of role(s) {' '.join(undecoded[:5])} could not be decoded")
        return None
    return roles


def read_policies(run: aws.Run, role: str) -> Row:
    """Policy names and ARNs only, never the policy documents."""
    attached = run.call("iam", "list_attached_role_policies", RoleName=role,
                        label=f"aws iam list-attached-role-policies ({role}) failed")
    inline = run.call("iam", "list_role_policies", RoleName=role,
                      label=f"aws iam list-role-policies ({role}) failed")
    return {
        "attachedPolicyArns": None if attached is None else [
            policy.get("PolicyArn") for policy in attached.get("AttachedPolicies") or []],
        "inlinePolicyNames": None if inline is None else inline.get("PolicyNames") or [],
    }


def distinct(rows: Iterable[Row], key: str = "roleArn") -> int:
    return len({row[key] for row in rows if row[key] is not None})


def workload_summary(clusters: List[Row]) -> Row:
    providers = [cluster["oidcProviderExists"] for cluster in clusters]
    irsa = [role for cluster in clusters for role in cluster["irsaRoles"] or []]
    irsa_known = all(cluster["irsaRoles"] is not None for cluster in clusters)
    pods = [role for cluster in clusters for role in cluster["podIdentityRoles"] or []]
    pods_known = (all(cluster["podIdentityRoles"] is not None for cluster in clusters)
                  and all(role["roleArn"] is not None for role in pods))
    return {
        "clusters_without_oidc_provider": None if None in providers else providers.count(False),
        "irsa_roles": distinct(irsa) if irsa_known else None,
        "irsa_roles_with_wildcard_service_account":
            distinct(role for role in irsa if role["serviceAccountWildcard"]) if irsa_known else None,
        "irsa_roles_without_sub_condition":
            distinct(role for role in irsa if not role["subCondition"]) if irsa_known else None,
        "pod_identity_roles": distinct(pods) if pods_known else None,
        "pod_identity_target_roles": distinct(pods, "targetRoleArn") if pods_known else None,
    }


def add_workload_roles(run: aws.Run, clusters: List[Row], read: Dict[str, bool]) -> None:
    """Read the IAM side and finish each cluster's record. IAM is global, so each list
    is read once per run, not once per cluster."""
    listed = run.call("iam", "list_open_id_connect_providers")
    providers = None if listed is None else [p["Arn"] for p in listed.get("OpenIDConnectProviderList") or []]
    roles = read_roles(run)

    for cluster in clusters:
        known, issuer = read[cluster["clusterName"]], cluster["oidcIssuer"]
        provider = re.sub(r"^https://", "", issuer or "")
        if known and providers is not None:
            cluster["oidcProviderExists"] = issuer is not None and any(
                arn.endswith(f":oidc-provider/{provider}") for arn in providers)
        if known and roles is not None:
            matches = (irsa_role(role, trust, provider) for role, trust in roles) if issuer is not None else ()
            cluster["irsaRoles"] = [match for match in matches if match is not None]

    names = {role["roleName"] for cluster in clusters for role in cluster["irsaRoles"] or []}
    names |= {name for cluster in clusters for role in cluster["podIdentityRoles"] or []
              if (name := role_in_account(role["roleArn"], run.account_id))}
    policies = {name: read_policies(run, name) for name in sorted(names)}
    for cluster in clusters:
        for role in cluster["irsaRoles"] or []:
            role.update(policies[role["roleName"]])
        for role in cluster["podIdentityRoles"] or []:
            role.update(policies.get(role_in_account(role["roleArn"], run.account_id) or "", UNREAD_POLICIES))


def collect(run: aws.Run) -> None:
    counts: Row = {"total": 0, "logging_enabled": 0, "pod_identities": 0}
    clusters: List[Row] = []
    read: Dict[str, bool] = {}
    listed = run.call("eks", "list_clusters")
    for name in (listed or {}).get("clusters") or []:
        # One describe-cluster call gives both the logging config and the OIDC issuer.
        described = run.call("eks", "describe_cluster", name=name, label=f"aws eks describe-cluster ({name}) failed")
        read[name] = described is not None
        cluster = (described or {}).get("cluster") or {}
        logging = None if described is None else cluster.get("logging") or {}

        identities = run.call("eks", "list_pod_identity_associations", clusterName=name,
                              label=f"aws eks list-pod-identity-associations ({name}) failed")
        associations = (identities or {}).get("associations") or []
        pod_roles = None if identities is None else read_pod_roles(run, name, associations)
        addons = run.call("eks", "list_addons", clusterName=name, label=f"aws eks list-addons ({name}) failed")

        counts["total"] += 1
        # null when any cluster, or the association list of any cluster, could not be read.
        if logging is None or counts["logging_enabled"] is None:
            counts["logging_enabled"] = None
        # EKS returns one entry for the enabled log types and one for the disabled types, in no fixed order.
        elif any(entry.get("enabled") is True for entry in logging.get("clusterLogging") or []):
            counts["logging_enabled"] += 1
        if identities is None or counts["pod_identities"] is None:
            counts["pod_identities"] = None
        else:
            counts["pod_identities"] += len(associations)
        clusters.append({
            "clusterName": name,
            "loggingConfig": logging,
            "podIdentities": identities,
            "addons": addons,
            "oidcIssuer": ((cluster.get("identity") or {}).get("oidc") or {}).get("issuer"),
            "oidcProviderExists": None,
            "irsaRoles": None,
            "podIdentityRoles": pod_roles,
        })

    # With no clusters there is nothing to match, so no IAM call is made.
    if clusters:
        add_workload_roles(run, clusters, read)
    summary = workload_summary(clusters)
    run.evidence = {
        "metadata": run.metadata,
        # When the cluster list could not be read, nothing below it is known.
        "results": None if listed is None else clusters,
        "summary": {"clusters": counts, **summary} if listed is not None else {
            "clusters": dict.fromkeys(counts), **dict.fromkeys(summary)},
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_eks_least_privilege", collect, results=[]))
