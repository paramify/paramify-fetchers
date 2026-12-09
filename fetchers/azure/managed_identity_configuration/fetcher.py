#!/usr/bin/env python3
"""Azure managed identities: every user- and system-assigned identity, what it is attached to, what its roles let it do, its federated credentials and its Microsoft Graph permissions."""

import asyncio
import fnmatch
import logging
import os
import sys
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from arm_rest import arm_rest_client, list_all  # noqa: E402
from azure_common import (  # noqa: E402
    NOT_REGISTERED,
    REGISTRATION_UNKNOWN,
    Collector,
    arm_client_kwargs,
    basename,
    build_payload,
    classify_failure_code,
    credential,
    failure_reason,
    model_attr,
    provider_registration_status,
    report_failure,
    resolve_subscription,
    resource_group_from_id,
    sanitize_for_filename,
    write_evidence,
)
from entra_graph import (  # noqa: E402
    DEFAULT_ACCESS_ROLE_ID,
    MICROSOFT_GRAPH_APP_ID,
    is_denied,
    is_graph_resource,
    is_privileged_graph_permission,
    paginate,
    with_graph_client,
)
from resource_exclusions import ResourceExclusions  # noqa: E402
from resource_graph import query_all, resource_graph_client  # noqa: E402

logger = logging.getLogger("azure_managed_identity_configuration")

# Built-in roles that grant write on everything in scope, or the power to grant access.
BROAD_ROLES = {
    "owner",
    "contributor",
    "user access administrator",
    "role based access control administrator",
}
GRANT_ACCESS_OPERATION = "Microsoft.Authorization/roleAssignments/write"
# Control-plane operations that hand back a credential for the data plane.
KEY_OPERATIONS = (
    "Microsoft.Storage/storageAccounts/listKeys/action",
    "Microsoft.CognitiveServices/accounts/listKeys/action",
    "Microsoft.CognitiveServices/accounts/projects/connections/listSecrets/action",
    "Microsoft.Search/searchServices/listAdminKeys/action",
    "Microsoft.DocumentDB/databaseAccounts/listKeys/action",
    "Microsoft.Cache/redis/listKeys/action",
    "Microsoft.EventHub/namespaces/authorizationRules/listKeys/action",
    "Microsoft.ServiceBus/namespaces/authorizationRules/listKeys/action",
    "Microsoft.Web/sites/config/list/action",
    "Microsoft.ApiManagement/service/subscriptions/listSecrets/action",
)
# Federated credentials: the flexible (wildcard) matching expression only comes back on the
# preview API, and azure-mgmt-msi 7.1 has no field for it, so they are read as wire JSON.
FIC_API_VERSIONS = ("2025-01-31-preview", "2024-11-30")
TOKEN_EXCHANGE_AUDIENCE = "api://azureadtokenexchange"  # plus USGov / China suffixes


def scope_level(scope) -> str:
    """management_group / subscription / resource_group / resource / root for an ARM scope."""
    parts = [p for p in (scope or "").lower().split("/") if p]
    if not parts:
        return "root"
    if parts[0] == "providers" and "managementgroups" in parts:
        return "management_group"
    if parts[0] == "subscriptions":
        if len(parts) == 2:
            return "subscription"
        if len(parts) == 4 and parts[2] == "resourcegroups":
            return "resource_group"
        return "resource"
    return "root"


def issuer_host(issuer) -> str:
    """The lower-case host name of an issuer URL ("" when there is none).

    A value with no scheme is read as a host, so "accounts.google.com" gives the
    same host as "https://accounts.google.com".
    """
    value = str(issuer or "").strip()
    if "://" not in value:
        value = "https://" + value
    try:
        return (urlsplit(value).hostname or "").lower()
    except ValueError:  # a malformed URL, for example a bad IPv6 literal
        return ""


def issuer_kind(issuer) -> str:
    """A label for well-known federation issuers; the issuer itself is always kept.

    The label comes from the host name only. A known host name in the path or
    the query (https://example.com/accounts.google.com) does not match.
    """
    host = issuer_host(issuer)
    if host == "token.actions.githubusercontent.com":
        return "github_actions"
    if host in ("vstoken.dev.azure.com", "app.vstoken.visualstudio.com"):
        return "azure_devops"
    if host.endswith(".oic.prod-aks.azure.com") or host == "oidc.prod-aks.azure.com":
        return "aks_workload_identity"
    if host == "accounts.google.com":
        return "google"
    if host == "amazonaws.com" or host.endswith(".amazonaws.com"):
        return "aws"
    return "other"


def github_subject_kind(subject):
    """What a GitHub Actions subject trusts: branch, tag, environment, pull_request, workflow or other."""
    value = str(subject or "").lower()
    if not value.startswith("repo:"):
        return None
    if ":pull_request" in value:
        return "pull_request"
    if ":environment:" in value:
        return "environment"
    if ":ref:refs/heads/" in value:
        return "branch"
    if ":ref:refs/tags/" in value:
        return "tag"
    if ":job_workflow_ref:" in value:
        return "workflow"
    return "other"


def operation_matches(pattern, operation) -> bool:
    """ARM action wildcard match, case-insensitive ("*" spans path segments)."""
    return fnmatch.fnmatchcase(str(operation).lower(), str(pattern or "").lower())


def grants(permissions: list, operation: str, data: bool = False) -> bool:
    """Whether any permission block allows the operation and does not exclude it."""
    allow, deny = ("data_actions", "not_data_actions") if data else ("actions", "not_actions")
    return any(
        any(operation_matches(a, operation) for a in block[allow])
        and not any(operation_matches(n, operation) for n in block[deny])
        for block in permissions
    )


def project_role_definition(definition) -> dict:
    """Keep the permission blocks read from ARM alongside their derived capabilities."""
    raw_permissions = model_attr(definition, "permissions")
    permissions = None if raw_permissions is None else [
        {
            "actions": model_attr(p, "actions") or [],
            "not_actions": model_attr(p, "not_actions") or [],
            "data_actions": model_attr(p, "data_actions") or [],
            "not_data_actions": model_attr(p, "not_data_actions") or [],
        }
        for p in raw_permissions
    ]
    return {
        "id": model_attr(definition, "id"),
        "name": model_attr(definition, "role_name"),
        "permissions": permissions,
        "capabilities": role_capabilities(permissions or []),
    }


def role_capabilities(permissions: list) -> dict:
    """Determine what the permission blocks let a role holder do."""
    return {
        "full_control": any("*" in block["actions"] for block in permissions),
        "can_grant_access": grants(permissions, GRANT_ACCESS_OPERATION),
        "can_read_keys": any(grants(permissions, op) for op in KEY_OPERATIONS),
        "full_data_access": any(
            a == "*" or a.endswith("/*") for block in permissions for a in block["data_actions"]
        ),
    }


CAPABILITIES = ("full_control", "can_grant_access", "can_read_keys", "full_data_access")


def project_user_assigned(identity) -> dict:
    return {
        "id": model_attr(identity, "id"),
        "name": model_attr(identity, "name"),
        "location": model_attr(identity, "location"),
        "resource_group": resource_group_from_id(model_attr(identity, "id")),
        "tags": model_attr(identity, "tags") or {},
        "principal_id": model_attr(identity, "principal_id"),
        "client_id": model_attr(identity, "client_id"),
        "isolation_scope": model_attr(identity, "isolation_scope"),
    }


def project_federated_credential(raw: dict) -> dict:
    props = raw.get("properties") or {}
    issuer = props.get("issuer")
    subject = props.get("subject")
    expression = (props.get("claimsMatchingExpression") or {}).get("value")
    audiences = props.get("audiences") or []
    kind = github_subject_kind(subject)
    return {
        "name": raw.get("name"),
        "issuer": issuer,
        "issuer_kind": issuer_kind(issuer),
        "subject": subject,
        "claims_matching_expression": expression,
        "github_subject_kind": kind,
        "audiences": audiences,
        # Any pull request, a wildcard expression, or a wildcard in the subject.
        "broad_subject": kind == "pull_request" or bool(expression) or "*" in str(subject or ""),
        "nonstandard_audience": not audiences
        or any(not str(a).lower().startswith(TOKEN_EXCHANGE_AUDIENCE) for a in audiences),
    }


IDENTITY_HOLDERS_QUERY = "resources | where isnotnull(identity) | project id, name, type, location, identity | order by id asc"


def resource_identities(row: dict) -> dict:
    """The identity block of one Resource Graph row, normalized: system principal and user-assigned ids."""
    identity = row.get("identity") or {}
    kind = str(identity.get("type") or "").lower()
    user_assigned = identity.get("userAssignedIdentities") or {}
    return {
        "resource_id": row.get("id"),
        "resource_name": row.get("name"),
        "resource_type": row.get("type"),
        "resource_location": row.get("location"),
        "system_assigned": "systemassigned" in kind.replace(" ", "").replace(",", ""),
        "system_principal_id": identity.get("principalId"),
        "user_assigned_ids": sorted(k.lower() for k in user_assigned),
    }


def project_role_assignment(assignment, roles: dict) -> dict:
    """`roles` maps a role definition GUID to the definition read in this run."""
    role_id = model_attr(assignment, "role_definition_id")
    role = roles.get(basename(role_id or "").lower())
    scope = model_attr(assignment, "scope")
    caps = role["capabilities"] if role else {c: None for c in CAPABILITIES}
    name = role["name"] if role else None
    return {
        "assignment_id": model_attr(assignment, "id"),
        "principal_id": model_attr(assignment, "principal_id"),
        "role_definition_id": role_id,
        "resolved_role_definition_id": role["id"] if role else None,
        "role_definition_permissions": role["permissions"] if role else None,
        "role_name": name,
        "role_resolved": role is not None,
        "scope": scope,
        "scope_level": scope_level(scope),
        "broad_role": str(name or "").lower() in BROAD_ROLES,
        **caps,
        "condition": model_attr(assignment, "condition"),
    }


def privileged_graph_permission(value, resource_app_id=MICROSOFT_GRAPH_APP_ID):
    """Whether a Microsoft Graph application permission is privileged (`entra_graph`'s judgment).

    Only Microsoft Graph's permissions are judged: a ReadWrite role on a custom API is not a Graph
    privilege, so it is False. Null when the permission or its resource could not be resolved.
    """
    if resource_app_id is None or value is None:
        return None
    if not is_graph_resource(resource_app_id):
        return False
    return is_privileged_graph_permission(value)


def any_true(values):
    """True if any value is True; null if none is but one is unknown; False otherwise."""
    values = list(values)
    if any(v is True for v in values):
        return True
    return None if any(v is None for v in values) else False


def identity_record(identity: dict, roles_by_principal, graph_roles) -> dict:
    """An identity with its role assignments and Graph permissions; each null when it could not be read."""
    roles = None if roles_by_principal is None else roles_by_principal.get(identity["principal_id"], [])
    graph = None if graph_roles is None else graph_roles.get(identity["principal_id"])
    record = {
        **identity,
        "role_assignments": roles,
        "has_broad_role": None if roles is None else any(r["broad_role"] for r in roles),
        "has_subscription_or_higher_role": None
        if roles is None
        else any(r["scope_level"] in ("subscription", "management_group", "root") for r in roles),
        "graph_app_roles": graph,
        "has_privileged_graph_role": None if graph is None else any_true(g["privileged"] for g in graph),
    }
    for cap in CAPABILITIES:
        record[f"role_{cap}"] = None if roles is None else any(r[cap] is True for r in roles)
    return record


USER_ASSIGNED_ONLY = (
    "total_user_assigned_identities", "user_assigned_identities_no_resource_attached",
    "unattached_identities_with_roles", "federated_only_identities_with_roles",
    "user_assigned_identities_with_federated_credentials", "total_federated_credentials",
    "federated_credentials_by_issuer_kind", "federated_credentials_broad_subject",
    "federated_credentials_nonstandard_audience",
)
SYSTEM_ASSIGNED_ONLY = ("total_system_assigned_identities", "system_assigned_identities_by_resource_type")
FEDERATED_COUNTS = (
    "user_assigned_identities_with_federated_credentials", "total_federated_credentials",
    "federated_credentials_by_issuer_kind", "federated_credentials_broad_subject",
    "federated_credentials_nonstandard_audience",
)
# Counts built from each identity's role assignments, and from its Graph app role assignments.
ROLE_COUNTS = (
    "identities_with_broad_role", "identities_with_subscription_or_higher_role",
    "identities_without_role_assignments", "role_assignments_unresolved_role",
    *(f"identities_{cap}" for cap in CAPABILITIES),
)
GRAPH_COUNTS = ("identities_with_graph_roles", "identities_with_privileged_graph_roles")


def unattached_status(identity: dict):
    """unattached / federated_only / other, or None when a list the answer needs was not read."""
    roles, attached, fics = identity["role_assignments"], identity["attached_resources"], identity["federated_credentials"]
    if roles == [] or (attached is not None and attached != []):
        return "other"
    if roles is None or attached is None or fics is None:
        return None
    return "federated_only" if fics else "unattached"


def summarize(user_assigned: list[dict] | None, system_assigned: list[dict] | None, graph_access: str | None) -> dict:
    """A list that was not read (None) gives null for every count built from it."""
    counts = identity_counts(user_assigned or [], system_assigned or [], graph_access)
    for key in counts:
        if key == "graph_access":
            continue
        ua_only, sa_only = key in USER_ASSIGNED_ONLY, key in SYSTEM_ASSIGNED_ONLY
        unread = (
            user_assigned is None if ua_only else system_assigned is None if sa_only
            else user_assigned is None or system_assigned is None
        )
        if unread:
            counts[key] = None
    statuses = [unattached_status(i) for i in user_assigned or []]
    if None in statuses:
        counts["unattached_identities_with_roles"] = counts["federated_only_identities_with_roles"] = None
    if any(i["attached_resources"] is None for i in user_assigned or []):
        counts["user_assigned_identities_no_resource_attached"] = None
    if any(i["federated_credentials"] is None for i in user_assigned or []):
        for key in FEDERATED_COUNTS:
            counts[key] = None
    everyone = (user_assigned or []) + (system_assigned or [])
    # An identity whose role or Graph assignments were not read could hold any role, so the count is unknown.
    if any(i["role_assignments"] is None for i in everyone):
        for key in ROLE_COUNTS:
            counts[key] = None
    if any(i["graph_app_roles"] is None for i in everyone):
        for key in GRAPH_COUNTS:
            counts[key] = None
    return counts


def identity_counts(user_assigned: list[dict], system_assigned: list[dict], graph_access: str | None) -> dict:
    everyone = user_assigned + system_assigned
    fics = [f for i in user_assigned for f in i["federated_credentials"] or []]
    assignments = [r for i in everyone for r in i["role_assignments"] or []]

    def count(items, pred):
        return sum(1 for i in items if pred(i))

    summary = {
        "total_identities": len(everyone),
        "total_user_assigned_identities": len(user_assigned),
        "total_system_assigned_identities": len(system_assigned),
        "system_assigned_identities_by_resource_type": {
            t: count(system_assigned, lambda i, t=t: i["resource_type"] == t)
            for t in sorted({i["resource_type"] for i in system_assigned})
        },
        "user_assigned_identities_no_resource_attached": count(user_assigned, lambda i: i["attached_resources"] == []),
        # Standing access with nothing using it: the identity to review first. An identity used only
        # through federated credentials (GitHub Actions, AKS workload identity) is never attached to a
        # resource by design, so one with federated credentials is counted separately, not here.
        "unattached_identities_with_roles": count(
            user_assigned, lambda i: unattached_status(i) == "unattached" and bool(i["role_assignments"])
        ),
        "federated_only_identities_with_roles": count(
            user_assigned, lambda i: unattached_status(i) == "federated_only" and bool(i["role_assignments"])
        ),
        "user_assigned_identities_with_federated_credentials": count(
            user_assigned, lambda i: i["federated_credentials"]
        ),
        "total_federated_credentials": len(fics),
        "federated_credentials_by_issuer_kind": {
            k: count(fics, lambda f, k=k: f["issuer_kind"] == k) for k in sorted({f["issuer_kind"] for f in fics})
        },
        "federated_credentials_broad_subject": count(fics, lambda f: f["broad_subject"]),
        "federated_credentials_nonstandard_audience": count(fics, lambda f: f["nonstandard_audience"]),
        "identities_with_broad_role": count(everyone, lambda i: i["has_broad_role"] is True),
        "identities_with_subscription_or_higher_role": count(
            everyone, lambda i: i["has_subscription_or_higher_role"] is True
        ),
        "identities_without_role_assignments": count(everyone, lambda i: i["role_assignments"] == []),
        "identities_role_assignments_unknown": count(everyone, lambda i: i["role_assignments"] is None),
        "role_assignments_unresolved_role": count(assignments, lambda r: not r["role_resolved"]),
        "graph_access": graph_access,
        "identities_with_privileged_graph_roles": count(everyone, lambda i: i["has_privileged_graph_role"] is True),
        "identities_with_graph_roles": count(everyone, lambda i: i["graph_app_roles"]),
        # Unknown when the assignments could not be listed, or an assigned permission could not be resolved.
        "identities_graph_roles_unknown": count(
            everyone, lambda i: i["graph_app_roles"] is None or i["has_privileged_graph_role"] is None
        ),
    }
    for cap in CAPABILITIES:
        summary[f"identities_{cap}"] = count(everyone, lambda i, cap=cap: i[f"role_{cap}"] is True)
    return summary


def api_version_rejected(exc) -> bool:
    """ARM refusing the api-version itself. A retired version usually comes back as NoRegisteredProviderFound
    rather than InvalidApiVersion, so every form is treated as "try the next version"."""
    text = str(exc).lower().replace(" ", "")
    return any(code in text for code in ("invalidapiversion", "nosuchapi", "noregisteredproviderfound", "invalidresourcetype"))


def list_federated_credentials(rest, identity_id: str) -> list:
    """Federated credentials on the preview API (flexible expressions), falling back to the stable one."""
    last = None
    for version in FIC_API_VERSIONS:
        try:
            return [
                project_federated_credential(f)
                for f in list_all(rest, f"{identity_id}/federatedIdentityCredentials", version)["items"]
            ]
        except Exception as exc:  # noqa: BLE001 — try the next API version, re-raise the last
            if not api_version_rejected(exc):
                raise
            last = exc
    raise last


async def read_graph_roles(collector: Collector, cred, principal_ids: list) -> tuple:
    """principal id → its Graph app role assignments, and whether Graph could be read at all."""

    async def work(client):
        roles_by_resource: dict = {}
        results: dict = {}
        for pid in principal_ids:
            try:
                rows = await paginate(
                    collector,
                    f"msgraph.servicePrincipals.appRoleAssignments({pid})",
                    client.service_principals.by_service_principal_id(pid).app_role_assignments,
                    raise_on_error=True,
                )
            except Exception as exc:  # noqa: BLE001
                if is_denied(exc):
                    return None, "not_authorized"
                if getattr(exc, "response_status_code", None) == 404:
                    results[pid] = []
                    continue
                collector.record(f"msgraph.servicePrincipals.appRoleAssignments({pid})", exc)
                results[pid] = None
                continue
            assignments = []
            for a in rows:
                resource_id = str(getattr(a, "resource_id", "") or "")
                if resource_id not in roles_by_resource:
                    try:
                        sp = await client.service_principals.by_service_principal_id(resource_id).get()
                        roles_by_resource[resource_id] = {
                            "app_id": getattr(sp, "app_id", None),
                            "roles": {str(r.id): r.value for r in (getattr(sp, "app_roles", None) or [])},
                        }
                    except Exception as exc:  # noqa: BLE001
                        collector.record(f"msgraph.servicePrincipals({resource_id})", exc)
                        # Unread resource: its permissions and whether it is Graph are unknown, never "not privileged".
                        roles_by_resource[resource_id] = {"app_id": None, "roles": {}}
                resource = roles_by_resource[resource_id]
                role_id = str(getattr(a, "app_role_id", "") or "")
                if role_id == DEFAULT_ACCESS_ROLE_ID and resource["app_id"] is not None:
                    # Default access: an assignment that grants no app role, so no permission at all.
                    assignments.append({"resource": getattr(a, "resource_display_name", None),
                                        "resource_app_id": resource["app_id"], "permission": None, "privileged": False})
                    continue
                value = resource["roles"].get(role_id)
                assignments.append(
                    {
                        "resource": getattr(a, "resource_display_name", None),
                        "resource_app_id": resource["app_id"],
                        "permission": value,
                        "privileged": privileged_graph_permission(value, resource["app_id"]),
                    }
                )
            results[pid] = sorted(assignments, key=lambda g: (g["resource"] or "", g["permission"] or ""))
        return results, "read"

    outcome = await with_graph_client(collector, cred, work, default=(None, "failed"))
    return outcome


def keep_reaching(items: list, entries: list, id_of, principal_of, roles_by_principal, exclusions,
                  kept: frozenset = frozenset()) -> tuple:
    """(items back in scope, entries still excluded). An identity a pattern matched stays in scope while it holds an
    Azure role at an in-scope scope (a subscription or wider, a group or resource no pattern matches, or a
    user-assigned identity in `kept`): whoever controls it reaches into the boundary through it. With the role list
    unread (roles_by_principal None) its reach is unknown, so every one stays."""
    by_id = {(id_of(i) or "").lower(): i for i in items}
    back, out = [], []
    for entry in entries:
        item = by_id.get((entry["id"] or "").lower())
        roles = (roles_by_principal or {}).get(principal_of(item)) if item else None
        if item is not None and (roles_by_principal is None or any(
                scope_level(r["scope"]) not in ("resource_group", "resource")
                or not exclusions.match(r["scope"], record=False)
                or (r["scope"] or "").lower() in kept for r in roles or [])):
            item["kept_by_identity_rule"] = entry["pattern"] or entry["reason"]
            back.append(item)
        else:
            out.append(entry)
    return back, out


def keep_reaching_user_assigned(items: list, entries: list, roles_by_principal, exclusions) -> tuple:
    """keep_reaching for user-assigned identities, repeated until nothing changes: a role on one already kept counts
    as in scope, so a chain of identities reaching in stays whole. (back, out, the kept identities' ids)."""
    kept: frozenset = frozenset()
    back, out = [], entries
    for _ in range(len(entries) + 1):  # each pass keeps at least one more, or stops
        back, out = keep_reaching(items, entries, lambda i: i["id"], lambda i: i["principal_id"], roles_by_principal,
                                  exclusions, kept)
        grown = frozenset((i["id"] or "").lower() for i in back)
        if grown == kept:
            break
        kept = grown
    return back, out, kept


def collect(subscription_id, cred, collector: Collector, exclusions: ResourceExclusions | None = None,
            excluded: list | None = None) -> tuple:
    """Excluded identities get no federated-credential or Graph reads; one holding a role at an in-scope scope, or on
    a user-assigned identity kept that way, stays in scope. Attachments and role assignments of an in-scope identity stay whole, whatever resource or scope."""
    exclusions = exclusions or ResourceExclusions()
    def _clients():
        from azure.mgmt.authorization import AuthorizationManagementClient  # lazy
        from azure.mgmt.msi import ManagedServiceIdentityClient  # lazy

        kwargs = {"credential": cred, "subscription_id": subscription_id, **arm_client_kwargs()}
        return (
            ManagedServiceIdentityClient(**kwargs),
            AuthorizationManagementClient(**kwargs),
            arm_rest_client(cred),
            resource_graph_client(cred),
        )

    clients = collector.guard("managed identity clients (init)", _clients)
    if clients is None:
        return None, None, "failed"
    msi, authorization, rest, graph = clients

    user_assigned = collector.guard(
        "msi.user_assigned_identities.list_by_subscription",
        lambda: [project_user_assigned(i) for i in msi.user_assigned_identities.list_by_subscription()],
    )
    user_assigned_read = user_assigned is not None

    def _roles():
        roles = {
            basename(model_attr(d, "id") or "").lower(): project_role_definition(d)
            for d in authorization.role_definitions.list(scope=f"/subscriptions/{subscription_id}")
        }
        by_principal: dict = {}
        for a in authorization.role_assignments.list_for_subscription():
            record = project_role_assignment(a, roles)
            by_principal.setdefault(record["principal_id"], []).append(record)
        for records in by_principal.values():
            records.sort(key=lambda r: (r["scope"] or "", r["role_name"] or ""))
        return by_principal

    roles_by_principal = collector.guard("authorization.role_assignments.list_for_subscription", _roles)

    listed_user_assigned = user_assigned or []
    user_assigned, out_user = exclusions.split(listed_user_assigned, "user_assigned_identity")
    back, out_user, kept = keep_reaching_user_assigned(listed_user_assigned, out_user, roles_by_principal, exclusions)
    user_assigned += back
    holders = collector.guard(
        "resourcegraph.resources(identity)",
        lambda: [resource_identities(r) for r in query_all(graph, subscription_id, IDENTITY_HOLDERS_QUERY)["rows"]],
    )
    # A system-assigned identity follows the resource it belongs to.
    listed_holders = [h for h in holders or [] if h["system_assigned"] and h["system_principal_id"]]
    system_holders, out_system = exclusions.split(
        listed_holders, "system_assigned_identity",
        resource_id=lambda h: h["resource_id"], location=lambda h: h["resource_location"],
        resource_group=lambda h: resource_group_from_id(h["resource_id"]), name=lambda h: h["resource_name"])
    back, out_system = keep_reaching(listed_holders, out_system, lambda h: h["resource_id"],
                                     lambda h: h["system_principal_id"], roles_by_principal, exclusions, kept)
    system_holders += back
    if excluded is not None:
        excluded += sorted(out_user + out_system, key=lambda e: (e["kind"], e["id"] or ""))
    if not user_assigned_read or holders is None or roles_by_principal is None:
        exclusions.mark_unread()
    exclusions.warn_unmatched(logger)

    principal_ids = [i["principal_id"] for i in user_assigned if i["principal_id"]]
    principal_ids += [h["system_principal_id"] for h in system_holders]
    if principal_ids:
        graph_roles, graph_access = asyncio.run(read_graph_roles(collector, cred, sorted(set(principal_ids))))
    else:
        graph_roles = {}
        # Graph was never called: nothing to look up, or an identity list was not read
        graph_access = None if not user_assigned_read or holders is None else "not_read"

    attached: dict = {}
    for holder in holders or []:
        for uai in holder["user_assigned_ids"]:
            attached.setdefault(uai, []).append(
                {"resource_id": holder["resource_id"], "resource_type": holder["resource_type"]}
            )

    ua_records = []
    for identity in user_assigned:
        fics = collector.guard(
            f"msi.federated_identity_credentials.list({identity['resource_group']}/{identity['name']})",
            lambda identity=identity: list_federated_credentials(rest, identity["id"]),
        )
        ua_records.append(
            {
                **identity_record({**identity, "kind": "user_assigned"}, roles_by_principal, graph_roles),
                # null when the resource list failed: unknown, not "attached to nothing"
                "attached_resources": None
                if holders is None
                else sorted(attached.get((identity["id"] or "").lower(), []), key=lambda r: r["resource_id"] or ""),
                "federated_credentials": None if fics is None else sorted(fics, key=lambda f: f["name"] or ""),
            }
        )

    sa_records = [
        identity_record(
            {
                "kind": "system_assigned",
                "principal_id": h["system_principal_id"],
                "resource_id": h["resource_id"],
                "resource_name": h["resource_name"],
                "resource_type": h["resource_type"],
                "resource_group": resource_group_from_id(h["resource_id"]),
                **({"kept_by_identity_rule": h["kept_by_identity_rule"]} if "kept_by_identity_rule" in h else {}),
            },
            roles_by_principal,
            graph_roles,
        )
        for h in system_holders
    ]
    # None for a list that wasn't read.
    return (
        sorted(ua_records, key=lambda r: r["id"] or "") if user_assigned_read else None,
        sorted(sa_records, key=lambda r: r["resource_id"] or "") if holders is not None else None,
        graph_access,
    )


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    logging.getLogger("azure").setLevel(logging.WARNING)
    logging.getLogger("httpx").setLevel(logging.WARNING)  # one INFO line per Graph request
    load_dotenv()

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    collector = Collector(logger)

    sub = resolve_subscription(collector)
    subscription_id = sub["subscription_id"]
    cred = collector.guard("azure.identity.DefaultAzureCredential", credential)

    user_assigned: list | None = None
    system_assigned: list | None = None
    exclusions = ResourceExclusions.from_env()
    excluded: list[dict] = []
    graph_access = None
    registration = REGISTRATION_UNKNOWN
    if subscription_id and cred is not None:
        registration = provider_registration_status(collector, subscription_id, cred, "Microsoft.ManagedIdentity")
        if registration == NOT_REGISTERED:
            logger.warning(
                "Microsoft.ManagedIdentity is not registered on subscription %s — reporting status not_registered",
                subscription_id,
            )
        user_assigned, system_assigned, graph_access = collect(
            subscription_id, cred, collector, exclusions, excluded
        )
    elif not subscription_id:
        collector.record(
            "resolve_subscription",
            RuntimeError(
                "no subscription id (set AZURE_SUBSCRIPTION_ID or configure an "
                "ambient Azure credential that can list subscriptions)"
            ),
        )

    exclusions.record_invalid(collector)
    in_scope = {"user_assigned_identities": None if user_assigned is None else len(user_assigned),
                "system_assigned_identities": None if system_assigned is None else len(system_assigned)}
    evidence = build_payload(
        subscription_id=subscription_id,
        subscription_source=sub["subscription_source"],
        collector=collector,
        results={
            "user_assigned_identities": user_assigned or [],
            "system_assigned_identities": system_assigned or [],
            "provider_registration_status": registration,
            "excluded": excluded,
        },
        summary={
            **summarize(user_assigned, system_assigned, graph_access),
            "provider_registration_status": registration,
            **exclusions.summary(excluded, ("user_assigned_identity", "system_assigned_identity"), in_scope),
        },
    )
    filename = f"azure_managed_identity_configuration_{sanitize_for_filename(subscription_id or 'unknown')}.json"
    path = write_evidence(output_dir, filename, evidence)

    if not collector.ok:
        report_failure(failure_reason(collector.failures), classify_failure_code(collector.failures))
        return 1
    logger.info("Evidence saved to %s", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
