#!/usr/bin/env python3
"""Residual elements in one subscription: unattached or idle network, compute and DNS resources, empty resource groups and plans, unused identities, stale slots, and role assignments whose principal is gone."""

import asyncio
import logging
import os
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from arm_rest import arm_rest_client, list_all  # noqa: E402
from azure_common import (  # noqa: E402
    Collector,
    arm_client_kwargs,
    build_payload,
    classify_failure_code,
    failure_reason,
    report_failure,
    resolve_subscription,
    sanitize_for_filename,
    sorted_counts,
    write_evidence,
)
from azure_rest import parse_time, pinned_credential  # noqa: E402
from entra_graph import aguard, with_graph_client  # noqa: E402
from resource_exclusions import ResourceExclusions  # noqa: E402
from resource_graph import query_all, resource_graph_client  # noqa: E402

logger = logging.getLogger("azure_residual_resources")

GRAPH_BATCH = 1000
DEFAULT_STALE_SLOT_DAYS = 90
FIC_API_VERSION = "2023-01-31"
KEY_VAULT_API_VERSION = "2024-11-01"
# Groups from another tenant (CSP/GDAP partners); this tenant's directory can never return them.
FOREIGN_PRINCIPAL_TYPES = frozenset({"foreigngroup"})
_PROJECT = " | project id = tostring(id), name, type, resourceGroup, location, tags | order by id asc"

ORPHAN_QUERIES = {
    "unattached_disk": (
        "Resources | where type =~ 'microsoft.compute/disks'"
        " and tostring(properties.diskState) =~ 'Unattached'" + _PROJECT
    ),
    "unattached_nic": (
        "Resources | where type =~ 'microsoft.network/networkinterfaces'"
        " and isnull(properties.virtualMachine) and isnull(properties.privateEndpoint)"
        " and isnull(properties.privateLinkService)"
        " and coalesce(array_length(properties.hostedWorkloads), 0) == 0" + _PROJECT
    ),
    "unattached_nsg": (
        "Resources | where type =~ 'microsoft.network/networksecuritygroups'"
        " and coalesce(array_length(properties.networkInterfaces), 0) == 0"
        " and coalesce(array_length(properties.subnets), 0) == 0" + _PROJECT
    ),
    "unattached_public_ip": (
        "Resources | where type =~ 'microsoft.network/publicipaddresses'"
        " and isnull(properties.ipConfiguration) and isnull(properties.natGateway)" + _PROJECT
    ),
    "unattached_nat_gateway": (
        "Resources | where type =~ 'microsoft.network/natgateways'"
        " and coalesce(array_length(properties.subnets), 0) == 0" + _PROJECT
    ),
    "disconnected_private_endpoint": (
        "Resources | where type =~ 'microsoft.network/privateendpoints'"
        " and (tostring(properties.privateLinkServiceConnections[0].properties.privateLinkServiceConnectionState.status)"
        " =~ 'Disconnected' or tostring(properties.manualPrivateLinkServiceConnections[0].properties"
        ".privateLinkServiceConnectionState.status) =~ 'Disconnected')" + _PROJECT
    ),
    "unlinked_private_dns_zone": (
        "Resources | where type =~ 'microsoft.network/privatednszones'"
        " and toint(properties.numberOfVirtualNetworkLinks) == 0" + _PROJECT
    ),
    "empty_app_service_plan": (
        "Resources | where type =~ 'microsoft.web/serverfarms' and toint(properties.numberOfSites) == 0" + _PROJECT
    ),
}

# Two paged queries rather than a join: a join over a summarize is not paged and could drop groups unnoticed.
RESOURCE_GROUPS_QUERY = (
    "ResourceContainers | where type =~ 'microsoft.resources/subscriptions/resourcegroups'"
    " | project id = tostring(id), name, type, resourceGroup = name, location, tags | order by id asc"
)
OCCUPIED_GROUPS_QUERY = "Resources | summarize resources = count() by id = tolower(resourceGroup) | order by id asc"

SUBSCRIPTION_QUERY = (
    "ResourceContainers | where type =~ 'microsoft.resources/subscriptions'"
    " | project id = tostring(id), tenantId = tostring(tenantId) | order by id asc"
)

IDENTITIES_QUERY = (
    "Resources | where type =~ 'microsoft.managedidentity/userassignedidentities'"
    " | project id = tostring(id), name, type, resourceGroup, location, tags,"
    " principalId = tostring(properties.principalId), clientId = tostring(properties.clientId)"
    " | order by id asc"
)

# Measured: Bot Service, Database Watcher and others name the identity inside properties, not identity.userAssignedIdentities.
IDENTITY_REFERENCES_QUERY = (
    "Resources | extend refs = extract_all(@'(/subscriptions/[0-9a-f-]+/resourcegroups/[^/]+/providers/"
    "microsoft\\.managedidentity/userassignedidentities/[^/\"]+)', tolower(strcat(tostring(identity), tostring(properties))))"
    " | where array_length(refs) > 0 | mv-expand identityId = refs limit 2000"
    " | project id = tostring(id), identityId = tostring(identityId) | order by id asc"
)

SLOTS_QUERY = (
    "Resources | where type =~ 'microsoft.web/sites/slots'"
    " | project id = tostring(id), name, type, resourceGroup, location, tags,"
    " state = tostring(properties.state), lastModified = tostring(properties.lastModifiedTimeUtc)"
    " | order by id asc"
)

ASSIGNMENTS_QUERY = (
    "authorizationresources | where type =~ 'microsoft.authorization/roleassignments'"
    " | project id = tostring(id), principalId = tostring(properties.principalId),"
    " principalType = tostring(properties.principalType),"
    " roleDefinitionId = tostring(properties.roleDefinitionId),"
    " scope = tostring(properties.scope), createdOn = tostring(properties.createdOn)"
    " | order by id asc"
)


def _guid(resource_id) -> str:
    return (resource_id or "").rstrip("/").rsplit("/", 1)[-1].lower()


def resource_record(row: dict, kind: str | None) -> dict:
    tags = row.get("tags")
    return {
        "id": row.get("id"),
        "name": row.get("name"),
        "type": row.get("type"),
        "resource_group": row.get("resourceGroup") or None,
        "location": row.get("location") or None,
        "tags": tags if isinstance(tags, dict) else {},
        "orphan_kind": kind,
    }


def empty_groups(groups: list, occupied: list) -> list:
    taken = {(r.get("id") or "").lower() for r in occupied}
    return [resource_record(g, "empty_resource_group") for g in groups if (g.get("name") or "").lower() not in taken]


def stale_slot_days() -> int:
    raw = os.environ.get("AZURE_STALE_SLOT_DAYS") or ""
    return int(raw) if raw.strip().isdigit() and int(raw) > 0 else DEFAULT_STALE_SLOT_DAYS


def slot_record(row: dict, days: int, now: datetime):
    """The slot as an orphan when it is stopped or untouched for `days`; None when it is in use."""
    reasons = []
    if (row.get("state") or "").lower() != "running":
        reasons.append("not_running")
    modified = row.get("lastModified") or ""
    when = parse_time(modified)
    if when and now - when > timedelta(days=days):
        reasons.append(f"not_modified_in_{days}_days")
    if not reasons:
        return None
    return {
        **resource_record(row, "stale_deployment_slot"),
        "state": row.get("state") or None,
        "last_modified": modified or None,
        "stale_reasons": reasons,
    }


def identity_record(row: dict, attached, roles, federated, policy_vaults) -> dict:
    counts = (attached, roles, federated, policy_vaults)
    unused = all(count == 0 for count in counts)
    evaluation = "configured_access" if any(counts) else "unused" if unused else "unevaluated"
    return {
        **resource_record(row, "unused_identity" if unused else None),
        "principal_id": row.get("principalId") or None,
        "client_id": row.get("clientId") or None,
        "attached_resources": attached,
        "role_assignments": roles,
        "federated_credentials": federated,
        "key_vault_access_policy_vaults": policy_vaults,
        "access_evaluation": evaluation,
    }


def foreign(row: dict) -> bool:
    return (row.get("principalType") or "").lower() in FOREIGN_PRINCIPAL_TYPES


def assignment_record(row: dict, role_names: dict, found) -> dict:
    principal = (row.get("principalId") or "").lower()
    exists = None if found is None or not principal or foreign(row) else principal in found
    return {
        "id": row.get("id"),
        "principal_id": row.get("principalId") or None,
        "principal_type": row.get("principalType") or None,
        "foreign_principal": foreign(row),
        "role_definition_id": row.get("roleDefinitionId") or None,
        "role_name": role_names.get(_guid(row.get("roleDefinitionId"))),
        "scope": row.get("scope") or None,
        "created_on": row.get("createdOn") or None,
        "principal_exists": exists,
        "orphan_kind": "deleted_principal_assignment" if exists is False else None,
    }


def in_scope_count(rows: list, exclusions: ResourceExclusions) -> int:
    """Resource Graph rows no pattern matches by their own id, resource group or region."""
    return sum(1 for r in rows if not exclusions.match(r.get("id"), r.get("location"), r.get("resourceGroup")))


def summarize(resources: list, assignments: list, principal_check: str, checked: dict) -> dict:
    kinds = Counter(r["orphan_kind"] for r in resources)
    kinds.update(a["orphan_kind"] for a in assignments if a["orphan_kind"])
    principals = {a["principal_id"] for a in assignments if a["principal_id"]}
    missing = {a["principal_id"] for a in assignments if a["principal_exists"] is False}
    return {
        "total_orphans": sum(kinds.values()),
        "orphans_by_kind": sorted_counts(kinds),
        "orphaned_resources": len(resources),
        "role_assignments_checked": len(assignments),
        "deleted_principal_assignments": kinds["deleted_principal_assignment"],
        "principals_checked": len(principals),
        "principals_missing": len(missing),
        "foreign_principal_assignments": sum(1 for a in assignments if a["foreign_principal"]),
        "principal_check": principal_check,
        "identities_checked": checked.get("identities", 0),
        "slots_checked": checked.get("slots", 0),
        "stale_slot_days": checked.get("stale_slot_days"),
    }


def role_definition_names(subscription_id, cred) -> dict:
    # Resource Graph does not index built-in role definitions, so names come from ARM.
    from azure.mgmt.authorization import AuthorizationManagementClient  # lazy

    client = AuthorizationManagementClient(credential=cred, subscription_id=subscription_id, **arm_client_kwargs())
    return {
        str(getattr(d, "name", "") or "").lower(): getattr(d, "role_name", None)
        for d in client.role_definitions.list(scope=f"/subscriptions/{subscription_id}")
    }


def federated_credential_count(arm, identity_id: str) -> int:
    return len(list_all(arm, f"{identity_id}/federatedIdentityCredentials", FIC_API_VERSION,
                        require_value_array=True)["items"])


def key_vault_policy_counts(vaults: list) -> Counter:
    # Count vaults rather than policy entries, so duplicate entries cannot inflate a reference count.
    grants = set()
    for vault in vaults:
        props = vault.get("properties") or {}
        mode = props.get("enableRbacAuthorization")
        if mode is True:
            continue
        vault_id, policies = vault.get("id"), props.get("accessPolicies")
        if mode is not False or not vault_id or not isinstance(policies, list):
            raise ValueError("Key Vault authorization mode or access policy list is missing")
        for policy in policies:
            principal = policy.get("objectId") if isinstance(policy, dict) else None
            if not isinstance(principal, str) or not principal:
                raise ValueError("Key Vault access policy is missing its principal object ID")
            grants.add((vault_id.lower(), principal.lower()))
    return Counter(principal for _, principal in grants)


def identity_records(arm, collector: Collector, identities: list, references, assignments, policy_counts,
                     exclusions: ResourceExclusions):
    """Read federation only where it could establish that an in-scope identity is unused."""
    attached = Counter(identity for _, identity in {
        ((r.get("id") or "").lower(), (r.get("identityId") or "").lower()) for r in references or []
    })
    roles = Counter((a.get("principalId") or "").lower() for a in assignments or [])
    identities, excluded = exclusions.split(identities, "managed_identity", resource_group=lambda r: r.get("resourceGroup"))
    for entry in excluded:
        entry.update(access_evaluation="unevaluated", federated_credentials=None)

    records = []
    for row in identities:
        identity_id = (row.get("id") or "").lower()
        principal = (row.get("principalId") or "").lower()
        if not identity_id or not principal:
            collector.record("user_assigned_identities", ValueError("Managed identity is missing its resource or principal ID"))
        n_attached = attached[identity_id] if references is not None and identity_id else None
        n_roles = roles[principal] if assignments is not None and principal else None
        n_policies = policy_counts[principal] if policy_counts is not None and principal else None
        federated = None
        if arm is not None and n_attached == n_roles == n_policies == 0:
            # Resource Graph does not index federatedIdentityCredentials.
            federated = collector.guard(
                f"managedidentity.federatedIdentityCredentials.list({row.get('name')})",
                lambda: federated_credential_count(arm, row["id"]),
            )
        records.append(identity_record(row, n_attached, n_roles, federated, n_policies))
    return records, excluded


async def existing_principals(collector: Collector, cred, ids: list, home_tenant=None):
    """Lower-cased ids of the principals Microsoft Graph still has, or None if the lookup failed."""
    from msgraph.generated.directory_objects.get_by_ids.get_by_ids_post_request_body import (  # lazy
        GetByIdsPostRequestBody,
    )

    async def _lookup(client):
        found = set()
        for start in range(0, len(ids), GRAPH_BATCH):
            response = await client.directory_objects.get_by_ids.post(
                GetByIdsPostRequestBody(ids=ids[start:start + GRAPH_BATCH])
            )
            found |= {str(getattr(o, "id", "") or "").lower() for o in (getattr(response, "value", None) or [])}
        return found

    async def _tenant(client):
        orgs = getattr(await client.organization.get(), "value", None) or []
        if not orgs or not getattr(orgs[0], "id", None):
            raise RuntimeError("organization.get() named no tenant")
        return str(orgs[0].id).lower()

    async def _work(client):
        tenant = await aguard(collector, "msgraph.organization.get", lambda: _tenant(client))
        if tenant is None:
            return None
        if home_tenant and tenant != home_tenant.lower():
            collector.record(
                "msgraph.directory_objects.get_by_ids",
                RuntimeError(
                    f"Microsoft Graph is signed in to tenant {tenant}, but the subscription belongs to tenant "
                    f"{home_tenant.lower()}, so its principals cannot be looked up; sign in to the subscription's tenant"
                ),
            )
            return None
        return await aguard(collector, "msgraph.directory_objects.get_by_ids", lambda: _lookup(client))

    return await with_graph_client(collector, cred, _work, default=None)


def collect(subscription_id, cred, collector: Collector, exclusions: ResourceExclusions | None = None):
    exclusions = exclusions if exclusions is not None else ResourceExclusions()
    client = collector.guard("resourcegraph.ResourceGraphClient (init)", lambda: resource_graph_client(cred))
    if client is None:
        return [], [], {}, "failed", {}, [], []

    sources, resources = {}, []

    def _run(label, query):
        result = collector.guard(
            f"resourcegraph.resources ({label})", lambda: query_all(client, subscription_id, query)
        )
        if result is not None:
            sources[label] = {
                "query": query,
                "rows": len(result["rows"]),
                "total_records_reported": result["total_records"],
                "pages": result["pages"],
            }
        return result["rows"] if result is not None else None

    for kind, query in ORPHAN_QUERIES.items():
        rows = _run(kind, query)
        resources.extend(resource_record(row, kind) for row in rows or [])
    groups = _run("resource_groups", RESOURCE_GROUPS_QUERY)
    occupied = _run("occupied_resource_groups", OCCUPIED_GROUPS_QUERY)
    if groups is not None and occupied is not None:
        resources.extend(empty_groups(groups, occupied))

    days = stale_slot_days()
    now = datetime.now(timezone.utc)
    slots = _run("deployment_slots", SLOTS_QUERY) or []
    resources.extend(r for r in (slot_record(row, days, now) for row in slots) if r)

    rows = _run("role_assignments", ASSIGNMENTS_QUERY)
    identities = _run("user_assigned_identities", IDENTITIES_QUERY)
    references = _run("identity_references", IDENTITY_REFERENCES_QUERY)
    arm = collector.guard("arm_rest_client", lambda: arm_rest_client(cred))

    def _read_vault_policies():
        # Read from ARM directly: Resource Graph may still show a policy just removed in a change.
        path = f"/subscriptions/{subscription_id}/providers/Microsoft.KeyVault/vaults"
        result = list_all(arm, path, KEY_VAULT_API_VERSION, require_value_array=True)
        counts = key_vault_policy_counts(result["items"])
        sources["key_vault_access_policies"] = {"operation": f"GET {path}",
                                               "rows": len(result["items"]), "pages": result["pages"]}
        return counts

    policy_counts = collector.guard("keyvault.vaults.list_by_subscription", _read_vault_policies) if arm else None
    identity_rows, excluded_identities = identity_records(
        arm, collector, identities or [], references, rows, policy_counts, exclusions
    )
    checked = {"slots": in_scope_count(slots, exclusions), "stale_slot_days": days,
               "identities": len(identity_rows)}
    resources.extend(r for r in identity_rows if r["orphan_kind"])

    role_names = collector.guard(
        "authorization.role_definitions.list", lambda: role_definition_names(subscription_id, cred), default={}
    )
    if rows is None:
        return resources, [], sources, "failed", checked, identity_rows, excluded_identities

    home = (_run("subscription", SUBSCRIPTION_QUERY) or [{}])[0].get("tenantId") or None
    ids = sorted({(r.get("principalId") or "").lower() for r in rows if r.get("principalId") and not foreign(r)})
    found = asyncio.run(existing_principals(collector, cred, ids, home)) if ids else set()
    assignments = [assignment_record(row, role_names, found) for row in rows]
    return (
        sorted(resources, key=lambda r: (r["orphan_kind"], r["id"] or "")),
        assignments,
        sources,
        "failed" if found is None else "complete",
        checked,
        identity_rows,
        excluded_identities,
    )


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    logging.getLogger("azure").setLevel(logging.WARNING)
    load_dotenv()

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    collector = Collector(logger)

    sub = resolve_subscription(collector)
    subscription_id = sub["subscription_id"]
    cred = collector.guard("azure.identity.DefaultAzureCredential", lambda: pinned_credential(subscription_id))
    exclusions = ResourceExclusions.from_env()
    exclusions.record_invalid(collector)

    resources, assignments, sources, principal_check, checked = [], [], {}, "not_run", {}
    identities, excluded_identities = [], []
    if subscription_id and cred is not None:
        resources, assignments, sources, principal_check, checked, identities, excluded_identities = collect(
            subscription_id, cred, collector, exclusions)
    elif not subscription_id:
        collector.record(
            "resolve_subscription",
            RuntimeError(
                "no subscription id (set AZURE_SUBSCRIPTION_ID or configure an "
                "ambient Azure credential that can list subscriptions)"
            ),
        )

    # Orphans and deleted principals were found against every resource and assignment, so in-scope verdicts hold.
    resources, excluded = exclusions.split(resources, "orphaned_resource")
    assignments, excluded_assignments = exclusions.split(
        assignments, "role_assignment", name=lambda a: _guid(a["id"]) or None)
    excluded += excluded_assignments + excluded_identities
    listed = {*ORPHAN_QUERIES, "resource_groups", "occupied_resource_groups", "deployment_slots", "role_assignments",
              "user_assigned_identities", "identity_references", "key_vault_access_policies"}
    orphans_read = listed <= set(sources) and not any(
        row["access_evaluation"] == "unevaluated" for row in identities
    )
    if not orphans_read:
        exclusions.mark_unread()
    exclusions.warn_unmatched(logger)

    scope_counts = exclusions.summary(excluded, ("orphaned_resource", "role_assignment", "managed_identity"), {
        "orphaned_resources": len(resources) if orphans_read else None,
        "role_assignments": len(assignments) if "role_assignments" in sources else None,
        "managed_identities": len(identities) if "user_assigned_identities" in sources else None,
    })
    evidence = build_payload(
        subscription_id=subscription_id,
        subscription_source=sub["subscription_source"],
        collector=collector,
        results={
            "orphaned_resources": resources,
            "role_assignments": assignments,
            "managed_identities": identities,
            "sources": sources,
            "excluded": excluded,
        },
        summary={
            **summarize(resources, assignments, principal_check, checked),
            **scope_counts,
        },
    )

    filename = f"azure_residual_resources_{sanitize_for_filename(subscription_id or 'unknown')}.json"
    path = write_evidence(output_dir, filename, evidence)

    if not collector.ok:
        report_failure(failure_reason(collector.failures), classify_failure_code(collector.failures))
        return 1
    logger.info("Evidence saved to %s (%d orphans)", path, evidence["summary"]["total_orphans"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
