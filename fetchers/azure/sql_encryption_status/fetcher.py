#!/usr/bin/env python3
"""
Azure SQL transparent data encryption (TDE) and its key source

Per logical server: the encryption protector (customer-managed Key Vault key vs the
platform key) and each database's TDE state.

Ported from prowler/providers/azure/services/sqlserver/sqlserver_service.py
(Apache-2.0), diverging twice on azure-mgmt-sql 4.0.0: the TDE state field is
`.state`, not Prowler's `.status` (absent there — every database would read as
unknown), and the protector name is passed POSITIONALLY because 4.0.0 renamed
`transparent_data_encryption_name` to `tde_name`.

Inherited rules (shared code; see each module):
- azure_rest.run_subscription: no subscription or credential means nothing is read, empty results and summary, and
  a recorded failure; so does an AZURE_TARGET_SUBSCRIPTION_ONLY other than true/false, or true without
  AZURE_SUBSCRIPTION_ID, with code bad_config.
- azure_common.Collector: every failed read is listed in metadata.api_failures and sets partial_failure; the run then
  exits 1 with that reason and code (classify_failure_code) in the status file.
- azure_common.provider_registration_status: a failed lookup is recorded and reads "unknown".
- resource_exclusions: an invalid pattern is a recorded failure; an unread list leaves the in-scope counts null.
"""

import logging
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from azure_common import (  # noqa: E402
    NOT_REGISTERED,
    Collector,
    arm_client_kwargs,
    coverage_percentage,
    model_attr,
    provider_registration_status,
    resource_group_from_id,
)
from azure_rest import run_subscription  # noqa: E402
from resource_exclusions import ResourceExclusions  # noqa: E402

NAME = "azure_sql_encryption_status"
logger = logging.getLogger(NAME)

# EncryptionProtector.server_key_type: "AzureKeyVault" = a customer-managed Key Vault
# key (BYOK), "ServiceManaged" = the platform default.
SERVER_KEY_TYPE_CMK = "azurekeyvault"

# TransparentDataEncryptionState. Azure returns "Enabled" / "Disabled".
TDE_ENABLED = "enabled"

# `master` is Azure-created and its TDE state is not customer-controlled, so (like
# Prowler) it is excluded from the user-database counts — but kept in the evidence
# with `is_system_database: true` rather than dropped.
SYSTEM_DATABASES = ("master",)


# --- projection: azure-mgmt models in, flat dicts out ---

def project_sql_server(server) -> dict:
    return {
        "id": model_attr(server, "id"),
        "name": model_attr(server, "name"),
        "type": model_attr(server, "type"),
        "location": model_attr(server, "location"),
        "version": model_attr(server, "version"),
        "state": model_attr(server, "state"),
        "fully_qualified_domain_name": model_attr(server, "fully_qualified_domain_name"),
    }


def project_encryption_protector(protector) -> dict:
    """Read an `EncryptionProtector` — the CMK evidence."""
    return {
        "id": model_attr(protector, "id"),
        "name": model_attr(protector, "name"),
        "type": model_attr(protector, "type"),
        "kind": model_attr(protector, "kind"),
        "server_key_name": model_attr(protector, "server_key_name"),
        "server_key_type": model_attr(protector, "server_key_type"),
        "uri": model_attr(protector, "uri"),
        "auto_rotation_enabled": model_attr(protector, "auto_rotation_enabled"),
    }


def project_database(database) -> dict:
    return {
        "id": model_attr(database, "id"),
        "name": model_attr(database, "name"),
        "type": model_attr(database, "type"),
        "location": model_attr(database, "location"),
        "managed_by": model_attr(database, "managed_by"),
        "status": model_attr(database, "status"),
    }


def project_transparent_data_encryption(tde) -> dict:
    """Read a `LogicalDatabaseTransparentDataEncryption` model into a flat dict.

    `state`, NOT Prowler's `status` (see the module docstring). The value is a
    `TransparentDataEncryptionState` enum, which `model_attr` unwraps to the wire
    string "Enabled" / "Disabled" for the comparison below.
    """
    return {
        "id": model_attr(tde, "id"),
        "name": model_attr(tde, "name"),
        "type": model_attr(tde, "type"),
        "state": model_attr(tde, "state"),
    }


# --- pure transforms (flat snake_case dicts in, evidence records out) ---

def encryption_protector_record(protector: dict | None) -> dict | None:
    """None means the protector GET did not answer — not the same as "ServiceManaged"."""
    if not protector:
        return None
    return {
        "id": protector.get("id"),
        "name": protector.get("name"),
        "type": protector.get("type"),
        "kind": protector.get("kind"),
        "server_key_name": protector.get("server_key_name"),
        "server_key_type": protector.get("server_key_type"),
        "key_vault_key_uri": protector.get("uri"),
        # Azure omits autoRotationEnabled when it was never turned on, so absent
        # must read as False: a validator asserting `false` would not match `null`.
        "auto_rotation_enabled": bool(protector.get("auto_rotation_enabled") or False),
    }


def database_record(database: dict, tde: dict | None) -> dict:
    """An unanswered TDE GET stays None: reading it as "disabled" would publish a gap
    as a finding.
    """
    name = database.get("name") or ""
    state = (tde or {}).get("state")
    return {
        "id": database.get("id"),
        "name": database.get("name"),
        "type": database.get("type"),
        "location": database.get("location"),
        "managed_by": database.get("managed_by"),
        "status": database.get("status"),
        "is_system_database": name.lower() in SYSTEM_DATABASES,
        "tde_id": (tde or {}).get("id"),
        "tde_state": state,
        "tde_enabled": None if state is None else str(state).lower() == TDE_ENABLED,
    }


def server_record(server: dict, protector: dict | None, databases: list[dict]) -> dict:
    resource_id = server.get("id")
    protector_record = encryption_protector_record(protector)
    key_type = (protector_record or {}).get("server_key_type")
    user_databases = [d for d in databases if not d["is_system_database"]]

    return {
        "id": resource_id,
        "name": server.get("name"),
        "type": server.get("type"),
        "location": server.get("location"),
        "resource_group": resource_group_from_id(resource_id),
        "version": server.get("version"),
        "state": server.get("state"),
        "fully_qualified_domain_name": server.get("fully_qualified_domain_name"),
        # --- encryption ---
        "encryption_protector": protector_record,
        "server_key_type": key_type,
        "customer_managed_key": str(key_type or "").lower() == SERVER_KEY_TYPE_CMK,
        # --- per-database TDE (user-database counts exclude `master`) ---
        "databases": databases,
        "total_databases": len(databases),
        "total_user_databases": len(user_databases),
        "tde_enabled_user_databases": sum(1 for d in user_databases if d["tde_enabled"] is True),
        "tde_disabled_user_databases": sum(1 for d in user_databases if d["tde_enabled"] is False),
        # A server with no user databases reports None, not a vacuous True.
        "all_user_databases_tde_enabled": (
            all(d["tde_enabled"] is True for d in user_databases) if user_databases else None
        ),
    }


def summarize(servers: list[dict]) -> dict:
    """CMK coverage, not encrypted/total: TDE is on by default, so an "encrypted"
    percentage would be a constant 100.
    """
    total = len(servers)
    cmk = sum(1 for s in servers if s["customer_managed_key"])
    user_databases = [d for s in servers for d in s["databases"] if not d["is_system_database"]]
    return {
        "total_sql_servers": total,
        "customer_managed_key_servers": cmk,
        "service_managed_key_servers": total - cmk,
        "cmk_percentage": coverage_percentage(cmk, total),
        "key_auto_rotation_servers": sum(
            1
            for s in servers
            if (s["encryption_protector"] or {}).get("auto_rotation_enabled")
        ),
        "total_databases": sum(s["total_databases"] for s in servers),
        "total_user_databases": len(user_databases),
        "tde_enabled_user_databases": sum(1 for d in user_databases if d["tde_enabled"] is True),
        "tde_disabled_user_databases": sum(1 for d in user_databases if d["tde_enabled"] is False),
        "tde_unknown_user_databases": sum(1 for d in user_databases if d["tde_enabled"] is None),
        "tde_percentage": coverage_percentage(
            sum(1 for d in user_databases if d["tde_enabled"] is True), len(user_databases)
        ),
        "servers_with_a_tde_disabled_user_database": sum(
            1 for s in servers if s["tde_disabled_user_databases"] > 0
        ),
    }


# --- collection (lazy azure imports) ---

# Azure answers "this optional sub-resource was never configured" with a 404, not an
# empty body. That is evidence of absence, not a collection failure, and it must not
# discard the rest of the server's evidence.
NOT_FOUND_TYPES = ("resourcenotfounderror",)
NOT_FOUND_MARKERS = ("(resourcenotfound)", "(404)", "was not found", "could not be found")


def is_not_found(exc: BaseException) -> bool:
    """Azure's "that optional sub-resource does not exist" answer (also in siblings)."""
    if type(exc).__name__.lower() in NOT_FOUND_TYPES:
        return True
    message = f"{getattr(exc, 'message', '') or ''} {exc}".lower()
    return any(marker in message for marker in NOT_FOUND_MARKERS)


def _optional_get(collector: Collector, operation: str, fn):
    """Run one GET whose absence is evidence: a 404 is logged, a real failure recorded."""
    try:
        return fn()
    except Exception as exc:  # noqa: BLE001 — boundary: classify, don't crash the run
        if is_not_found(exc):
            logger.info("%s: not configured (404) — recording as absent", operation)
            return None
        collector.record(operation, exc)
        return None


def collect_sql_servers(subscription_id, cred, collector: Collector, exclusions=None, excluded=None) -> list[dict] | None:
    """One servers.list(); per in-scope server a protector GET, databases, a TDE GET each — every
    call guarded separately so one inaccessible server does not blank out the rest. Excluded
    servers (and their databases, never read) are appended to `excluded`.
    """

    def _client():
        from azure.mgmt.sql import SqlManagementClient  # lazy

        return SqlManagementClient(credential=cred, subscription_id=subscription_id, **arm_client_kwargs())

    # Guarded: a missing azure-mgmt-sql becomes internal_error, evidence still written.
    client = collector.guard("sql.SqlManagementClient (init)", _client)
    if client is None:
        return None

    def _list():
        # ItemPaged: the SDK follows nextLink itself, so pagination is handled.
        return [project_sql_server(s) for s in client.servers.list()]

    projected_servers = collector.guard("sql.servers.list", _list)
    if projected_servers is None:
        return None

    if exclusions:
        projected_servers, out = exclusions.split(projected_servers, "sql_server")
        if excluded is not None:
            excluded.extend(out)

    servers: list[dict] = []
    for server in projected_servers:
        group, name = resource_group_from_id(server.get("id")), server.get("name")
        if not group or not name:
            collector.record(
                "sql.encryption_protectors.get",
                RuntimeError(f"SQL server {name!r} has no resource group in its id"),
            )
            continue

        protector = _optional_get(
            collector,
            f"sql.encryption_protectors.get ({name})",
            lambda: project_encryption_protector(
                # "current" is the only valid protector name (EncryptionProtectorName.CURRENT).
                client.encryption_protectors.get(group, name, "current")
            ),
        )
        databases = _collect_databases(client, collector, group, name)
        servers.append(server_record(server, protector, databases))

    return sorted(servers, key=lambda r: r.get("id") or "")


def _collect_databases(client, collector: Collector, group: str, server_name: str) -> list[dict]:
    """databases.list_by_server(), plus one TDE GET per database."""

    def _list():
        return [project_database(d) for d in client.databases.list_by_server(group, server_name)]

    projected = collector.guard(
        f"sql.databases.list_by_server ({server_name})", _list, default=[]
    )

    databases = []
    for database in projected:
        database_name = database.get("name")
        tde = None
        if database_name:
            tde = _optional_get(
                collector,
                f"sql.transparent_data_encryptions.get ({server_name}/{database_name})",
                # "current" positional: 4.0.0 renamed Prowler's
                # `transparent_data_encryption_name` to `tde_name`.
                lambda: project_transparent_data_encryption(
                    client.transparent_data_encryptions.get(
                        group, server_name, database_name, "current"
                    )
                ),
            )
        databases.append(database_record(database, tde))

    return sorted(databases, key=lambda r: r.get("id") or "")


def collect_subscription(client, subscription_id: str, collector: Collector) -> tuple:
    """Provider registration, then the servers and their databases, as (results, summary); SDK clients use the runner's credential, client.cred."""
    cred = client.cred
    exclusions = ResourceExclusions.from_env()
    exclusions.record_invalid(collector)
    excluded: list[dict] = []
    # Asked first: an unregistered provider returns an empty list, not an error.
    registration = provider_registration_status(
        collector, subscription_id, cred, "Microsoft.Sql"
    )
    if registration == NOT_REGISTERED:
        logger.warning(
            "Microsoft.Sql is not registered on subscription %s — no Azure SQL "
            "in use; reporting status not_registered",
            subscription_id,
        )
    servers = collect_sql_servers(subscription_id, cred, collector, exclusions, excluded)

    listed = servers is not None
    if not listed:
        exclusions.mark_unread()
    exclusions.warn_unmatched(logger)
    servers = servers or []

    results = {
        "sql_servers": servers,
        "provider_registration_status": registration,
        "excluded": excluded,
    }
    summary = {
        **summarize(servers),
        "provider_registration_status": registration,
        **exclusions.summary(excluded, ("sql_server",), {"sql_servers": len(servers) if listed else None}),
    }
    return results, summary


def main() -> int:
    return run_subscription(fetcher=NAME, logger=logger, collect=collect_subscription)


if __name__ == "__main__":
    sys.exit(main())
