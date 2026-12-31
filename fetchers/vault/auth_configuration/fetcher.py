#!/usr/bin/env python3
"""Vault auth methods and the roles machines sign in with: credential lifetimes, limits on use and address, and policies."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "_shared"))
from vault_client import count, read_auth_methods, run, tally  # noqa: E402

NAME = "vault_auth_configuration"


def zero(value):
    """Whether a setting is 0, its unset value in Vault; None when it is not known."""
    return None if value is None else value == 0


def limits_address(cidrs):
    return bool(cidrs) and not any(c.endswith("/0") for c in cidrs)


def any_service_account(role):
    """Whether every service account in the cluster can sign in; None when namespace labels decide, or it is unread."""
    names, namespaces = role.get("bound_service_account_names"), role.get("bound_service_account_namespaces")
    if names is None:
        return None
    if not any(n and not n.strip("*") for n in names):
        return False
    if any(n and not n.strip("*") for n in namespaces or []):
        return True
    return None if namespaces is None or role.get("bound_service_account_namespace_selector") else False


def token_maximum(role, method_max):
    """(seconds, what sets it) for the longest life of a role's token. Vault uses the smallest limit that is set, and
    its own system maximum, which this fetcher does not read, when none is."""
    explicit, period, own = (role.get(f"token_{f}") for f in ("explicit_max_ttl", "period", "max_ttl"))
    if None in (explicit, period, own, method_max):
        return None, None
    if period:  # renewable for ever unless an explicit maximum is set
        return (explicit, "role") if explicit else (None, "none_periodic")
    limits = [v for v in (explicit, own) if v]
    if method_max and (not limits or method_max < min(limits)):
        return method_max, "auth_method"
    return (min(limits), "role") if limits else (None, "system_default")


def role_row(method, name, role, method_max):
    """One role; every setting is None when it could not be read. The secret ID fields apply to AppRole only."""
    read = role is not None
    role = role or {}
    maximum, source = token_maximum(role, method_max)
    row = {
        "auth_method": method["path"],
        "type": method["type"],
        "name": name,
        "read": read,
        "token_ttl_seconds": role.get("token_ttl"),
        "token_max_ttl_seconds": role.get("token_max_ttl"),
        "token_life_limit_seconds": maximum,
        "token_life_limit_set_by": source,
        "token_period_seconds": role.get("token_period"),
        "token_num_uses": role.get("token_num_uses"),
        "token_type": role.get("token_type"),
        "token_policies": sorted(role.get("token_policies") or []) if read else None,
        "token_no_default_policy": role.get("token_no_default_policy"),
        "token_bound_cidrs": (role.get("token_bound_cidrs") or []) if read else None,
        "address_bound": (limits_address(role.get("secret_id_bound_cidrs")) or limits_address(role.get("token_bound_cidrs"))) if read else None,
    }
    if method["type"] == "approle":
        row.update(
            secret_id_required=role.get("bind_secret_id"),
            secret_id_ttl_seconds=role.get("secret_id_ttl"),
            secret_id_never_expires=zero(role.get("secret_id_ttl")),
            secret_id_num_uses=role.get("secret_id_num_uses"),
            secret_id_unlimited_uses=zero(role.get("secret_id_num_uses")),
            secret_id_bound_cidrs=(role.get("secret_id_bound_cidrs") or []) if read else None,
        )
    if method["type"] == "kubernetes":
        row.update(
            service_account_names=role.get("bound_service_account_names"),
            service_account_namespaces=role.get("bound_service_account_namespaces"),
            any_service_account=any_service_account(role),
        )
    return row


def build(methods, enterprise=None):
    """`methods` comes from read_auth_methods: None when the auth methods could not be read."""
    rows = roles = approles = kubernetes = None
    if methods is not None:
        rows, roles = [], []
        for m in methods:
            config = m["info"].get("config") or {}
            rows.append({
                "path": m["path"], "type": m["type"], "local": bool(m["info"].get("local")),
                "default_lease_ttl_seconds": config.get("default_lease_ttl"), "max_lease_ttl_seconds": config.get("max_lease_ttl"),
                "token_type": config.get("token_type"), "roles_supported": m["roles_supported"],
                "roles_read": m["roles_supported"] and m["roles"] is not None,
                "roles": len(m["roles"]) if m["roles_supported"] and m["roles"] is not None else None,
            })
            roles += [role_row(m, n, r, config.get("max_lease_ttl")) for n, r in sorted((m["roles"] or {}).items())]
        approles, kubernetes = (  # counts need every method of the type
            [r for r in roles if r["type"] == kind] if all(m["roles"] is not None for m in methods if m["type"] == kind) else None
            for kind in ("approle", "kubernetes"))
    complete = roles if methods is not None and all(m["roles"] is not None for m in methods) else None
    types = [r["type"] for r in rows or []]
    return {
        "summary": {
            "one_namespace_only": None if rows is None else enterprise,
            "auth_methods_total": None if rows is None else len(rows),
            "auth_methods_by_type": tally(rows, "type"),
            "userpass_methods": None if rows is None else types.count("userpass"),
            "auth_methods_roles_not_read": None if rows is None else [r["path"] for r in rows if not r["roles_read"]],
            "roles_total": None if complete is None else len(complete),
            "roles_by_type": tally(complete, "type"),
            "approle_roles_total": None if approles is None else len(approles),
            "approle_secret_id_not_required": count(approles, "secret_id_required", False),
            "approle_secret_id_never_expires": count(approles, "secret_id_never_expires"),
            "approle_secret_id_unlimited_uses": count(approles, "secret_id_unlimited_uses"),
            "approle_not_address_bound": count(approles, "address_bound", False),
            "kubernetes_roles_any_service_account": count(kubernetes, "any_service_account"),
            "roles_token_limit_set_by": tally(complete, "token_life_limit_set_by"),
        },
        "auth_methods": rows,
        "roles": roles,
    }


def collect(client, _settings):
    return build(read_auth_methods(client), client.enterprise)


if __name__ == "__main__":
    sys.exit(run(NAME, collect, lambda _settings: build(None)))
