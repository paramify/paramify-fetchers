#!/usr/bin/env python3
"""Argo CD access: local accounts and API keys, single sign-on, anonymous access, and the RBAC policy with its default role."""

import logging
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

import yaml

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from argocd_client import CODES, TIMEOUT, ArgoClient, clean_url, collect_with, nulls, positive_int, utc  # noqa: E402
from fetcher_run import run_fetcher  # noqa: E402

logger = logging.getLogger("argocd_access_control")

ADMIN_ROLE = "role:admin"
SECRET_ENDINGS = ("secret", "password", "bindpw")
SKIPPED = "read_configmaps is false, so the RBAC policy, anonymous access and session length were not collected"


# --- accounts and sign-in, from the Argo CD API ---

def account_records(items: List[Dict[str, Any]], now: float) -> List[Dict[str, Any]]:
    return [{"name": a.get("name"), "enabled": a.get("enabled") is True, "capabilities": sorted(a.get("capabilities") or []),
             "api_keys": [{"id": t.get("id"), "issued_at": utc(t.get("issuedAt")), "expires_at": utc(t.get("expiresAt")),
                           "expired": 0 < int(t.get("expiresAt") or 0) <= now,
                           "age_days": round((now - int(t["issuedAt"])) / 86400, 1) if t.get("issuedAt") else None}
                          for t in a.get("tokens") or []]} for a in items]


def summarize_accounts(accounts: List[Dict[str, Any]], max_age: Optional[int]) -> Dict[str, Any]:
    keys = [k for a in accounts for k in a["api_keys"]]
    ages = [k["age_days"] for k in keys if k["age_days"] is not None]
    enabled = [a for a in accounts if a["enabled"]]
    return {
        "admin_account_enabled": any(a["name"] == "admin" for a in enabled),
        "enabled_local_accounts": sum(1 for a in enabled if a["name"] != "admin"),
        "enabled_accounts_with_password_sign_in": sum(1 for a in enabled if "login" in a["capabilities"]),
        "api_keys": len(keys),
        "api_keys_without_expiry": sum(1 for k in keys if not k["expires_at"]),
        "expired_api_keys": sum(1 for k in keys if k["expired"]),
        "oldest_api_key_days": max(ages) if ages else None,
        "max_api_key_age_days": max_age,
        "api_keys_over_max_age": sum(1 for k in keys if k["age_days"] is None or k["age_days"] > max_age) if max_age else None,
    }


def sso_record(settings: Dict[str, Any]) -> Dict[str, Any]:
    oidc, dex = settings.get("oidcConfig"), settings.get("dexConfig")
    connectors = [{k: c.get(k) for k in ("name", "type")} for c in (dex or {}).get("connectors") or []]
    return {"oidc": {"name": oidc.get("name"), "issuer": clean_url(oidc.get("issuer"))} if oidc else None, "dex_connectors": connectors}


# --- RBAC and sign-in options, from the ConfigMaps ---

def holds_plain_secret(node: Any) -> bool:
    """Whether a sign-in config holds a secret value itself, where Argo CD supports a $reference to a Secret."""
    if isinstance(node, dict):
        return any(holds_plain_secret(v) or (str(k).lower().endswith(SECRET_ENDINGS) and isinstance(v, str) and v != "" and v[0] != "$")
                   for k, v in node.items())
    return isinstance(node, list) and any(holds_plain_secret(v) for v in node)


def parse_policy(data: Dict[str, str]) -> Dict[str, Any]:
    """The rules and role members of policy.csv and every policy.<name>.csv. Comments are not copied."""
    rules, members, unread = [], [], 0
    for key in sorted(k for k in data if k.startswith("policy.") and k.endswith("csv")):
        for line in (data[key] or "").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            fields = [f.strip().strip('"') for f in line.split(",")]
            if fields[0] == "p" and len(fields) == 6:
                rules.append(dict(zip(("subject", "resource", "action", "object", "effect"), fields[1:])))
            elif fields[0] == "g" and len(fields) == 3:
                members.append({"member": fields[1], "role": fields[2]})
            else:
                unread += 1
    return {"rules": rules, "role_members": members, "unread_lines": unread}


def admin_equivalents(policy: Dict[str, Any]) -> Set[str]:
    """Everyone and every role that reaches role:admin, or a rule that allows every action on every resource."""
    found = {ADMIN_ROLE, "admin"} | {r["subject"] for r in policy["rules"] if r["effect"] == "allow" and r["resource"] == r["action"] == "*"
                                     and r["object"] in ("*", "*/*")}
    while True:
        more = {m["member"] for m in policy["role_members"] if m["role"] in found} - found
        if not more:
            return found
        found |= more


def configmap_facts(cm: Dict[str, str], rbac: Dict[str, str]) -> Dict[str, Any]:
    policy, configs = parse_policy(rbac), [yaml.safe_load(cm.get(k) or "") for k in ("oidc.config", "dex.config")]
    admins = admin_equivalents(policy)
    return {
        "rbac": {"default_role": rbac.get("policy.default") or None, "match_mode": rbac.get("policy.matchMode") or "glob",
                 "scopes": rbac.get("scopes") or "[groups]", **policy,
                 "admin_subjects": sorted(s for s in admins if not s.startswith("role:"))},
        "sign_in": {"anonymous_access_enabled": (cm.get("users.anonymous.enabled") or "").strip().lower() == "true",
                    "session_duration": cm.get("users.session.duration") or "24h",
                    "sso_secret_in_configmap": any(holds_plain_secret(c) for c in configs)},
        "default_role_is_admin": (rbac.get("policy.default") or "") in admins,
    }


def read_configmaps(client: ArgoClient, accounts: Optional[List[Dict[str, Any]]]) -> Optional[Dict[str, Any]]:
    from kubernetes import client as k8s
    from kubernetes import config
    from kubernetes.client.exceptions import ApiException

    operation = "read ConfigMaps argocd-cm and argocd-rbac-cm"
    context = os.environ.get("ARGOCD_KUBERNETES_CONTEXT") or None
    namespace = os.environ.get("ARGOCD_NAMESPACE") or "argocd"
    try:
        try:
            api = config.new_client_from_config(context=context, persist_config=False)
        except config.ConfigException:
            if context:
                raise
            configuration = k8s.Configuration()
            config.load_incluster_config(client_configuration=configuration)
            api = k8s.ApiClient(configuration)
        with api:
            core = k8s.CoreV1Api(api)
            cm, rbac = (core.read_namespaced_config_map(name, namespace, _request_timeout=TIMEOUT).data or {}
                        for name in ("argocd-cm", "argocd-rbac-cm"))
    except config.ConfigException:
        return client.fail(operation, "ConfigException", "no usable Kubernetes credentials were found. Check KUBECONFIG and "
                           "kubernetes_context, or set read_configmaps to false to leave the RBAC policy out", "bad_config")
    except ApiException as exc:
        return client.fail(operation, f"HTTP {exc.status}", f"Kubernetes answered {exc.status}; the identity needs get on both ConfigMaps in "
                           f"namespace {namespace}", CODES.get(exc.status, "partial_failure"))
    except Exception as exc:  # noqa: BLE001 - the type only: a transport error can quote credentials
        return client.fail(operation, type(exc).__name__, "the Kubernetes API could not be read", "target_unreachable")
    # The kubeconfig could point at another cluster: its Argo CD must define the same local accounts.
    if accounts is None:
        return client.fail(operation, "NotConfirmed", "the accounts could not be read, so the ConfigMaps cannot be matched to this Argo CD")
    named = {k[len("accounts."):].removesuffix(".enabled") for k in cm if k.startswith("accounts.")}
    if named != {a["name"] for a in accounts} - {"admin"}:
        return client.fail(operation, "DifferentInstance", "the accounts in argocd-cm are not the accounts of this Argo CD; check the "
                           "kubeconfig context and the namespace", "bad_config")
    try:
        return configmap_facts(cm, rbac)
    except yaml.YAMLError:
        return client.fail(operation, "YAMLError", "oidc.config or dex.config in argocd-cm is not valid YAML")


def summarize_configmaps(facts: Dict[str, Any]) -> Dict[str, Any]:
    rbac, sign_in = facts["rbac"], facts["sign_in"]
    return {**sign_in, "default_role": rbac["default_role"], "default_role_is_admin": facts["default_role_is_admin"],
            "rbac_rules": len(rbac["rules"]), "rbac_role_members": len(rbac["role_members"]),
            "rbac_unread_lines": rbac["unread_lines"], "admin_subjects": len(rbac["admin_subjects"])}


def build(client: ArgoClient) -> Dict[str, Any]:
    max_age = positive_int("ARGOCD_MAX_API_KEY_AGE_DAYS")
    wanted = (os.environ.get("ARGOCD_READ_CONFIGMAPS") or "true").strip().lower() != "false"
    items = client.items("list accounts", "/api/v1/account", "accounts, get") if client.may_get("accounts") else None
    accounts = None if items is None else account_records(items, time.time())
    settings = client.get("read settings", "/api/v1/settings")
    sso = None if settings is None else sso_record(settings)
    facts = read_configmaps(client, accounts) if wanted else None

    by_account = summarize_accounts(accounts or [], max_age)
    by_configmap = summarize_configmaps(facts or configmap_facts({}, {}))
    return {
        "results": {"accounts": accounts, "sso": sso, "rbac": facts and facts["rbac"], "sign_in": facts and facts["sign_in"],
                    "not_collected": [] if wanted else [SKIPPED]},
        "summary": {**(nulls(by_account) if accounts is None else by_account),
                    "sso_configured": None if sso is None else bool(sso["oidc"] or sso["dex_connectors"]),
                    "configmaps_read": facts is not None,
                    **(nulls(by_configmap) if facts is None else by_configmap)},
    }


if __name__ == "__main__":
    sys.exit(run_fetcher("argocd_access_control.json", lambda: collect_with(build), logger))
