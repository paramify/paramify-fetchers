#!/usr/bin/env python3
"""
GCP Cloud SQL Network & Authentication Configuration

Boundary posture for each Cloud SQL instance in one project: public-IP presence,
the authorized networks that reach it (0.0.0.0/0 being the finding), SSL/TLS
enforcement and minimum version, private connectivity, and the per-engine
database flags that decide connection logging and cross-database authentication.
Instance IP *addresses* are deliberately not copied — the posture fact is whether
a public address exists, not what it is. Also the database users of each instance
(name, host, type, password policy status), never a password.

Ported from Prowler's GCP Cloud SQL service (Apache-2.0).
"""

import logging
import os
import sys
from pathlib import Path

from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
import gcp_common  # noqa: E402
from gcp_common import (  # noqa: E402
    Collector,
    build_payload,
    coverage_percentage,
    credentials,
    dig_any,
    resolve_project,
    rest_service,
    sanitize_for_filename,
    service_disabled,
    write_evidence,
    report_failure,
)

logger = logging.getLogger("gcp_cloud_sql_network_configuration")

# Cloud SQL Admin has no read-only scope: its methods accept cloud-platform or sqlservice.admin. The IAM role limits it to reads.
SCOPES = ["https://www.googleapis.com/auth/cloud-platform"]

# Authorized networks that whitelist the internet — Prowler's cloudsql_instance_public_access.
_OPEN_TO_INTERNET_CIDRS = frozenset({"0.0.0.0/0", "::/0"})

# sslMode values that force an encrypted connection. ALLOW_UNENCRYPTED_AND_ENCRYPTED
# does not; SSL_MODE_UNSPECIFIED (or an absent field) defers to requireSsl.
_SSL_ENFORCING_MODES = frozenset({"ENCRYPTED_ONLY", "TRUSTED_CLIENT_CERTIFICATE_REQUIRED"})

# Security-relevant database flags per engine: normalized name → the API's own flag
# name. SQL Server's names contain SPACES ("cross db ownership chaining") — that is
# the literal the API returns and the literal Prowler matches on.
_POSTGRES_SECURITY_FLAGS = {
    "log_checkpoints": "log_checkpoints",
    "log_connections": "log_connections",
    "log_disconnections": "log_disconnections",
    "log_min_messages": "log_min_messages",
    "log_min_duration_statement": "log_min_duration_statement",
    "log_min_error_statement": "log_min_error_statement",
    "log_error_verbosity": "log_error_verbosity",
    "log_statement": "log_statement",
    "cloudsql_enable_pgaudit": "cloudsql.enable_pgaudit",
    "ssl_min_protocol_version": "ssl_min_protocol_version",
}
_MYSQL_SECURITY_FLAGS = {
    "local_infile": "local_infile",
    "skip_show_database": "skip_show_database",
    "tls_version": "tls_version",
}
_SQLSERVER_SECURITY_FLAGS = {
    "cross_db_ownership_chaining": "cross db ownership chaining",
    "contained_database_authentication": "contained database authentication",
    "external_scripts_enabled": "external scripts enabled",
    "remote_access": "remote access",
    "user_connections": "user connections",
    "user_options": "user options",
    "trace_flag_3625": "3625",
}
_ENGINE_SECURITY_FLAGS = {
    "POSTGRES": _POSTGRES_SECURITY_FLAGS,
    "MYSQL": _MYSQL_SECURITY_FLAGS,
    "SQLSERVER": _SQLSERVER_SECURITY_FLAGS,
}

# Cloud SQL has no ipConfiguration field for a minimum TLS version — it is a database
# flag, named differently per engine, so both spellings are looked up in order.
_MIN_TLS_FLAGS = ("tls_version", "ssl_min_protocol_version")

# The flag that turns on IAM database authentication: PostgreSQL's name, then MySQL's.
# SQL Server has none. Google: the flag does not stop existing password users logging in.
_IAM_AUTHENTICATION_FLAGS = ("cloudsql.iam_authentication", "cloudsql_iam_authentication")

# users.list omits `type` for the database's own password users: BUILT_IN is the enum's zero value.
_BUILT_IN_USER_TYPE = "BUILT_IN"
# Every Cloud IAM type starts with this. CLOUD_IAM_GROUP is the group itself, which cannot log in.
_IAM_USER_TYPE_PREFIX = "CLOUD_IAM_"
_IAM_GROUP_USER_TYPE = "CLOUD_IAM_GROUP"

# The admin user Cloud SQL creates with every instance, per engine. It is a built-in
# user, counted with the others and also on its own so a validator can leave it out.
_DEFAULT_ADMIN_USERS = {"POSTGRES": "postgres", "MYSQL": "root", "SQLSERVER": "sqlserver"}
# A MySQL account is a name and a host. The one Cloud SQL creates is root@% (an empty host means
# the same to MySQL); root at any other host is an account someone added.
_MYSQL_ANY_HOST = frozenset({None, "%"})

# Not a Cloud SQL database: a stand-in for an external server, so it has no users to list.
_EXTERNAL_SOURCE_INSTANCE_TYPE = "ON_PREMISES_INSTANCE"

# What users.list answers (HTTP 400) for an instance that is stopped.
_INSTANCE_NOT_RUNNING_MARKER = "instance is not running"


# --- pure transforms ---

def engine_family(database_version) -> str:
    """POSTGRES / MYSQL / SQLSERVER from a databaseVersion like POSTGRES_15."""
    version = str(database_version or "").upper()
    for family in _ENGINE_SECURITY_FLAGS:
        if version.startswith(family):
            return family
    return "OTHER"


def flag_map(flags) -> dict:
    """settings.databaseFlags[] → {flag name: value}, keyed by the API's own name."""
    result = {}
    for flag in flags or []:
        name = dig_any(flag, "name")
        if name:
            result[str(name)] = dig_any(flag, "value")
    return result


def ssl_enforced(ssl_mode, require_ssl) -> bool:
    """Whether the instance refuses unencrypted connections.

    SSL_MODE_UNSPECIFIED, or no sslMode at all on an instance never updated since the
    field was added, defers to the legacy requireSsl boolean; Prowler instead defaults
    an absent sslMode to ALLOW_UNENCRYPTED_AND_ENCRYPTED and so reports such an
    instance as not requiring SSL.
    """
    mode = str(ssl_mode or "").upper()
    if mode in _SSL_ENFORCING_MODES:
        return True
    if mode == "ALLOW_UNENCRYPTED_AND_ENCRYPTED":
        return False
    return bool(require_ssl)


def min_tls_version(flags: dict):
    """The pinned minimum TLS version, or None when the engine's flag is unset."""
    for name in _MIN_TLS_FLAGS:
        if name in flags:
            return flags[name]
    return None


def iam_authentication_flag(flags: dict):
    """The IAM database authentication flag's value as set, or None when it is not set."""
    for name in _IAM_AUTHENTICATION_FLAGS:
        if name in flags:
            return flags[name]
    return None


def user_record(user: dict, instance, engine) -> dict:
    """Normalize one database user. Copies named fields only, so `password` can never pass through."""
    reported_type = dig_any(user, "type") or None
    user_type = str(reported_type or _BUILT_IN_USER_TYPE)
    name = dig_any(user, "name") or None
    host = dig_any(user, "host") or None
    built_in = user_type == _BUILT_IN_USER_TYPE
    default_admin = built_in and name is not None and name == _DEFAULT_ADMIN_USERS.get(engine)
    if default_admin and engine == "MYSQL":
        default_admin = isinstance(host, (str, type(None))) and host in _MYSQL_ANY_HOST
    policy = dig_any(user, "password_policy") or {}
    status = dig_any(policy, "status") or {}
    sqlserver = dig_any(user, "sqlserver_user_details") or {}
    server_roles = set(dig_any(user, "server_roles") or []) | set(dig_any(sqlserver, "server_roles") or [])
    return {
        "instance": instance,
        "name": name,
        "host": host,
        "type": user_type,
        # None when the API left the type out, which it does for a built-in user.
        "type_reported": reported_type,
        "built_in": built_in,
        "iam": user_type.startswith(_IAM_USER_TYPE_PREFIX),
        "iam_group": user_type == _IAM_GROUP_USER_TYPE,
        "default_admin": default_admin,
        "iam_email": dig_any(user, "iam_email") or None,
        "iam_status": dig_any(user, "iam_status") or None,
        "database_roles": sorted(dig_any(user, "database_roles") or []),
        "server_roles": sorted(server_roles),
        # SQL Server only; None when the API reports no SQL Server details.
        "disabled": bool(dig_any(sqlserver, "disabled")) if sqlserver else None,
        "dual_password_type": dig_any(user, "dual_password_type") or None,
        # --- password policy: settings and status only, never the password ---
        "password_policy_reported": bool(policy),
        "password_locked": bool(dig_any(status, "locked")) if status else None,
        "password_expiration_time": dig_any(status, "password_expiration_time") or None,
        "password_expiration_duration": dig_any(policy, "password_expiration_duration") or None,
        "failed_attempts_check_enabled": bool(dig_any(policy, "enable_failed_attempts_check")),
        "allowed_failed_attempts": dig_any(policy, "allowed_failed_attempts"),
        "password_verification_enabled": bool(dig_any(policy, "enable_password_verification")),
    }


def user_facts(users, unread_reason=None) -> dict:
    """The per-instance user counts. `users` is None when the list was not read; the counts are then None, not 0."""
    if users is None:
        return {
            "users_readable": False,
            "users_unread_reason": unread_reason,
            "user_count": None,
            "users_by_type": None,
            "built_in_user_count": None,
            "built_in_user_count_excluding_default_admin": None,
            "default_admin_user_present": None,
            "iam_user_count": None,
            "iam_group_count": None,
        }
    by_type: dict[str, int] = {}
    for user in users:
        by_type[user["type"]] = by_type.get(user["type"], 0) + 1
    built_in = [u for u in users if u["built_in"]]
    return {
        "users_readable": True,
        "users_unread_reason": None,
        "user_count": len(users),
        "users_by_type": dict(sorted(by_type.items())),
        "built_in_user_count": len(built_in),
        "built_in_user_count_excluding_default_admin": sum(1 for u in built_in if not u["default_admin"]),
        "default_admin_user_present": any(u["default_admin"] for u in built_in),
        "iam_user_count": sum(1 for u in users if u["iam"] and not u["iam_group"]),
        "iam_group_count": sum(1 for u in users if u["iam_group"]),
    }


def _user_order(user: dict) -> tuple:
    """Sort key for the users of one instance: name, host, then type."""
    return (user["name"] or "", user["host"] or "", user["type"])


def instance_not_running(exc: BaseException) -> bool:
    """True for the answer users.list gives when the instance is stopped: a state of the instance, not a failed read."""
    return _INSTANCE_NOT_RUNNING_MARKER in str(exc).lower()


def authorized_network_record(network: dict) -> dict:
    """One authorized-network entry: the CIDR, its label, and any expiry."""
    value = dig_any(network, "value")
    return {
        "name": dig_any(network, "name") or None,
        "value": value,
        "expiration_time": dig_any(network, "expiration_time") or None,
        "open_to_internet": value in _OPEN_TO_INTERNET_CIDRS,
    }


def instance_record(inst: dict) -> dict:
    """Normalize one Cloud SQL instance resource into a network-posture record."""
    settings = dig_any(inst, "settings") or {}
    ip_config = dig_any(settings, "ip_configuration") or {}
    psc_config = dig_any(ip_config, "psc_config") or {}

    ip_types = sorted(
        {
            str(dig_any(addr, "type") or "")
            for addr in (dig_any(inst, "ip_addresses") or [])
            if dig_any(addr, "type")
        }
    )
    public_ip = "PRIMARY" in ip_types
    private_ip = "PRIVATE" in ip_types

    networks = sorted(
        (authorized_network_record(n) for n in (dig_any(ip_config, "authorized_networks") or [])),
        key=lambda n: (n["value"] or "", n["name"] or ""),
    )
    open_networks = [n["value"] for n in networks if n["open_to_internet"]]

    flags = flag_map(dig_any(settings, "database_flags"))
    engine = engine_family(dig_any(inst, "database_version"))
    relevant = _ENGINE_SECURITY_FLAGS.get(engine, {})
    # None when unset: an unset flag is the finding, so it must be visible, not absent.
    security_flags = {norm: flags.get(api_name) for norm, api_name in relevant.items()}

    ssl_mode = dig_any(ip_config, "ssl_mode") or None
    require_ssl = dig_any(ip_config, "require_ssl")
    iam_flag = iam_authentication_flag(flags)

    return {
        "name": dig_any(inst, "name"),
        "region": dig_any(inst, "region"),
        "database_version": dig_any(inst, "database_version"),
        "engine": engine,
        "state": dig_any(inst, "state"),
        "instance_type": dig_any(inst, "instance_type") or None,
        # --- network exposure ---
        # The addresses are deliberately not copied — only whether a public one exists.
        "ip_address_types": ip_types,
        "public_ip": public_ip,
        "private_ip": private_ip,
        "private_ip_only": private_ip and not public_ip,
        "public_ip_enabled": bool(dig_any(ip_config, "ipv4_enabled")),
        "authorized_networks": networks,
        "authorized_network_count": len(networks),
        "open_to_internet": bool(open_networks),
        "open_authorized_networks": open_networks,
        # --- private connectivity ---
        "private_network": dig_any(ip_config, "private_network") or None,
        "allocated_ip_range": dig_any(ip_config, "allocated_ip_range") or None,
        "private_path_for_google_cloud_services": bool(
            dig_any(ip_config, "enable_private_path_for_google_cloud_services")
        ),
        "psc_enabled": bool(dig_any(psc_config, "psc_enabled")),
        "psc_allowed_consumer_projects": sorted(
            dig_any(psc_config, "allowed_consumer_projects") or []
        ),
        # --- transport security ---
        "ssl_mode": ssl_mode,
        "require_ssl": bool(require_ssl),
        "ssl_required": ssl_enforced(ssl_mode, require_ssl),
        "min_tls_version": min_tls_version(flags),
        "server_ca_mode": dig_any(ip_config, "server_ca_mode") or None,
        # --- database flags ---
        "database_flags": flags,
        "database_flag_count": len(flags),
        "security_flags": security_flags,
        "unset_security_flags": sorted(k for k, v in security_flags.items() if v is None),
        # --- database authentication ---
        # ALWAYS, or NEVER for a stopped instance, whose users cannot be listed.
        "activation_policy": dig_any(settings, "activation_policy") or None,
        "iam_authentication_flag": iam_flag,
        "iam_authentication_enabled": str(iam_flag or "").lower() == "on",
        # Filled in by collect_users; None until the user list has been read.
        **user_facts(None),
    }


def summarize(instances: list[dict], *, api_readable: bool = True, users: list[dict] | None = None) -> dict:
    users = users or []
    users_read = [i for i in instances if i.get("users_readable")]
    iam_auth = [i for i in instances if i.get("iam_authentication_enabled")]
    users_by_type: dict[str, int] = {}
    for user in users:
        users_by_type[user["type"]] = users_by_type.get(user["type"], 0) + 1
    built_in_users = [u for u in users if u["built_in"]]
    ssl_required = sum(1 for i in instances if i["ssl_required"])
    private_only = sum(1 for i in instances if i["private_ip_only"])
    engines: dict[str, int] = {}
    for inst in instances:
        engines[inst["engine"]] = engines.get(inst["engine"], 0) + 1
    return {
        # False when sqladmin.googleapis.com is disabled (recorded in skipped_calls) —
        # "no Cloud SQL instances" is not the same as "could not look".
        "cloud_sql_api_readable": api_readable,
        "total_instances": len(instances),
        "instances_by_engine": engines,
        "public_ip_instances": sum(1 for i in instances if i["public_ip"]),
        "private_ip_only_instances": private_only,
        "private_ip_only_percentage": coverage_percentage(private_only, len(instances)),
        "ssl_required_instances": ssl_required,
        "ssl_required_percentage": coverage_percentage(ssl_required, len(instances)),
        "instances_with_min_tls_version": sum(
            1 for i in instances if i["min_tls_version"] is not None
        ),
        # The finding: 0.0.0.0/0 reaches the instance from anywhere on the internet.
        "instances_open_to_internet": sum(1 for i in instances if i["open_to_internet"]),
        "instances_with_authorized_networks": sum(
            1 for i in instances if i["authorized_network_count"]
        ),
        "private_network_instances": sum(1 for i in instances if i["private_network"]),
        "private_path_instances": sum(
            1 for i in instances if i["private_path_for_google_cloud_services"]
        ),
        "psc_instances": sum(1 for i in instances if i["psc_enabled"]),
        "instances_with_unset_security_flags": sum(
            1 for i in instances if i["unset_security_flags"]
        ),
        # --- database users: counted over the instances whose user list was read ---
        "iam_authentication_instances": len(iam_auth),
        "instances_with_users_read": len(users_read),
        # Above 0 means the user counts below do not cover every instance.
        "instances_with_users_unread": len(instances) - len(users_read),
        "total_database_users": len(users),
        "database_users_by_type": dict(sorted(users_by_type.items())),
        "built_in_users": len(built_in_users),
        "default_admin_users": sum(1 for u in built_in_users if u["default_admin"]),
        "built_in_users_excluding_default_admin": sum(1 for u in built_in_users if not u["default_admin"]),
        "iam_users": sum(1 for u in users if u["iam"] and not u["iam_group"]),
        "iam_groups": sum(1 for u in users if u["iam_group"]),
        "instances_with_built_in_users_excluding_default_admin": sum(
            1 for i in users_read if i["built_in_user_count_excluding_default_admin"]
        ),
        # IAM authentication on does not stop a password login, so these two are the finding.
        "iam_authentication_instances_with_built_in_users": sum(
            1 for i in iam_auth if i.get("built_in_user_count")
        ),
        "iam_authentication_instances_with_built_in_users_excluding_default_admin": sum(
            1 for i in iam_auth if i.get("built_in_user_count_excluding_default_admin")
        ),
    }


# --- collection ---

def collect_instances(project, creds, collector: Collector) -> list[dict] | None:
    """Every Cloud SQL instance in the project, or None when it could not list."""

    def _list():
        service = rest_service("sqladmin", "v1beta4", creds)
        items, page_token = [], None
        while True:
            resp = service.instances().list(project=project, pageToken=page_token).execute()
            items.extend(resp.get("items", []) or [])
            page_token = resp.get("nextPageToken")
            if not page_token:
                break
        return [instance_record(i) for i in items]

    # A project that has never run Cloud SQL has sqladmin.googleapis.com disabled and
    # the call 403s rather than returning an empty list — evidence, not a failure.
    records = collector.guard("sqladmin.instances.list", _list, tolerate=service_disabled)
    if records is None:
        return None
    return sorted(records, key=lambda r: r.get("name") or "")


def collect_users(project, creds, instances: list[dict], collector: Collector) -> list[dict]:
    """The database users of every instance, adding the per-instance counts to each instance record.

    users.list has no paging. A stopped instance refuses it: that is recorded as skipped, and
    the instance's counts stay None. Any other error fails the run.
    """
    service = collector.guard("sqladmin.users.list (client)", lambda: rest_service("sqladmin", "v1beta4", creds))
    users: list[dict] = []
    for inst in instances:
        name = inst["name"]
        if service is None:
            inst.update(user_facts(None, "api_error"))
            continue
        if inst.get("instance_type") == _EXTERNAL_SOURCE_INSTANCE_TYPE:
            inst.update(user_facts(None, "external_source_instance"))
            continue

        def _list(name=name, engine=inst["engine"]):
            response = service.users().list(project=project, instance=name).execute(
                num_retries=gcp_common.API_RETRIES
            ) or {}
            if response.get("nextPageToken"):
                # users.list takes no page token, so a second page could not be asked for.
                raise RuntimeError("users.list returned a nextPageToken: the list is not the whole list")
            found = sorted(
                (user_record(u, name, engine) for u in response.get("items") or []), key=_user_order
            )
            # Sorted and counted here, inside the guard: a response this code cannot read fails the run, it does not crash it.
            return found, user_facts(found)

        skipped_before = len(collector.skipped)
        page = collector.guard(f"sqladmin.users.list ({name})", _list, tolerate=instance_not_running)
        if page is None:
            stopped = len(collector.skipped) > skipped_before
            inst.update(user_facts(None, "instance_not_running" if stopped else "api_error"))
            continue
        found, facts = page
        inst.update(facts)
        users += found
    # Instances arrive sorted by name and each instance's users are sorted above; this keeps both.
    return sorted(users, key=lambda u: str(u["instance"] or ""))


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    collector = Collector(logger)

    proj = resolve_project(collector)
    project = proj["project"]
    creds = collector.guard("google.auth.default (credentials)", lambda: credentials(SCOPES))

    instances: list[dict] | None = None
    users: list[dict] = []
    if project and creds is not None:
        instances = collect_instances(project, creds, collector)
        if instances:
            users = collect_users(project, creds, instances, collector)
    elif not project:
        collector.record("resolve_project", RuntimeError("no project id (set GOOGLE_CLOUD_PROJECT or configure ADC)"))

    evidence = build_payload(
        project=project,
        project_source=proj["project_source"],
        collector=collector,
        results={"instances": instances or [], "database_users": users},
        summary=summarize(instances or [], api_readable=instances is not None, users=users),
    )

    filename = (
        f"gcp_cloud_sql_network_configuration_{sanitize_for_filename(project or 'unknown')}.json"
    )
    path = write_evidence(output_dir, filename, evidence)

    if not collector.ok:
        reason, code = collector.failure_report()
        report_failure(reason, code)
        return 1
    logger.info("Evidence saved to %s", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
