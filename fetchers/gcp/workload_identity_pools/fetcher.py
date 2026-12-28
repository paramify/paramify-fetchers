#!/usr/bin/env python3
"""Workload identity pools in one project and the identity providers each trusts, with their attribute conditions."""

import logging
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from gcp_common import (  # noqa: E402
    CLOUD_PLATFORM_SCOPE,
    Collector,
    basename,
    build_payload,
    credentials,
    first,
    list_all,
    resolve_project,
    rest_service,
    sanitize_for_filename,
    service_disabled,
    write_evidence,
    report_failure,
)

logger = logging.getLogger("gcp_workload_identity_pools")

# The IAM API's pool and provider methods accept only cloud-platform.
SCOPES = [CLOUD_PLATFORM_SCOPE]

PROVIDER_TYPES = ("oidc", "aws", "saml", "x509")
# Pools that give identities to Google Cloud workloads; the API allows no provider in them.
PROVIDERLESS_MODES = ("TRUST_DOMAIN", "SYSTEM_TRUST_DOMAIN")

# Issuers that every customer of the service shares, so only an attribute condition keeps other tenants out.
MULTI_TENANT_ISSUER_HOSTS = {
    "gitlab.com": "gitlab",
    "token.actions.githubusercontent.com": "github",
    "app.terraform.io": "terraform_cloud",
}

# Token claims that name the tenant (group, organization) or one project inside it.
TENANT_SCOPE_CLAIMS = {
    "gitlab": {"namespace_id", "namespace_path", "project_id", "project_path", "sub"},
    "github": {"repository", "repository_id", "repository_owner", "repository_owner_id", "sub"},
    "terraform_cloud": {"terraform_organization_id", "terraform_organization_name", "terraform_workspace_id",
                        "terraform_full_workspace", "sub"},
}

_ASSERTION_CLAIM = re.compile(r"""\bassertion(?:\.([A-Za-z_][A-Za-z0-9_]*)|\[\s*['"]([^'"\]]+)['"]\s*\])""")
_MAPPED_ATTRIBUTE = re.compile(r"\b(google\.(?:subject|groups)|attribute\.[A-Za-z0-9_]+)")
# Anything a condition can take from the token: a claim, or an attribute the mapping fills.
_READS_TOKEN = re.compile(r"\b(?:assertion\b|google\.(?:subject|groups)\b|attribute\.[A-Za-z0-9_])")


# --- pure transforms ---

def issuer_host(issuer_uri) -> str | None:
    return (urlparse(str(issuer_uri)).hostname or "").lower() or None if issuer_uri else None


def issuer_kind(issuer_uri) -> str | None:
    """gitlab, github, terraform_cloud or other for an OIDC issuer; None without one."""
    if not issuer_uri:
        return None
    host = issuer_host(issuer_uri) or ""
    if host in MULTI_TENANT_ISSUER_HOSTS:
        return MULTI_TENANT_ISSUER_HOSTS[host]
    return "gitlab" if "gitlab" in host else "other"


def assertion_claims(expression) -> set[str]:
    """Top-level token claims a CEL expression reads, as assertion.<claim> or assertion['<claim>']."""
    return {a or b for a, b in _ASSERTION_CLAIM.findall(str(expression or ""))}


def condition_claims(condition, mapping: dict) -> list[str]:
    """Token claims the condition reads, directly or through an attribute the mapping fills from a claim."""
    claims = assertion_claims(condition)
    for attribute in _MAPPED_ATTRIBUTE.findall(str(condition or "")):
        claims |= assertion_claims(mapping.get(attribute))
    return sorted(claims)


def condition_reads_token(condition) -> bool | None:
    """Whether a condition reads anything from the token. One that reads nothing, such as true, lets every token
    through. None without a condition."""
    return bool(_READS_TOKEN.search(str(condition))) if condition else None


def provider_type(provider: dict) -> str:
    return next((kind for kind in PROVIDER_TYPES if first(provider, kind) is not None), "unknown")


def provider_record(provider: dict, pool: dict) -> dict:
    """Normalize one WorkloadIdentityPoolProvider of `pool` (a pool_record). JWKS, SAML metadata and certificates are flagged or counted, not copied."""
    oidc = first(provider, "oidc") or {}
    issuer = first(oidc, "issuerUri")
    kind = issuer_kind(issuer)
    mapping = first(provider, "attributeMapping") or {}
    condition = first(provider, "attributeCondition") or None
    claims = condition_claims(condition, mapping)
    anchors = (first(first(provider, "x509") or {}, "trustStore") or {}).get("trustAnchors") or []
    audiences = sorted(first(oidc, "allowedAudiences") or [])
    kind_type = provider_type(provider)
    pool_usable = not pool.get("disabled") and pool.get("state") != "DELETED"
    return {
        "name": basename(first(provider, "name")),
        "resource_name": first(provider, "name"),
        "pool": pool.get("name"),
        "display_name": first(provider, "displayName"),
        "description": first(provider, "description"),
        "type": kind_type,
        "state": first(provider, "state"),
        "disabled": bool(first(provider, "disabled")),
        "pool_disabled": bool(pool.get("disabled")),
        "usable": pool_usable and not first(provider, "disabled") and first(provider, "state") != "DELETED",
        "issuer_uri": issuer,
        "issuer_host": issuer_host(issuer),
        "issuer_kind": kind,
        "multi_tenant_issuer": issuer_host(issuer) in MULTI_TENANT_ISSUER_HOSTS if issuer else None,
        "allowed_audiences": audiences,
        "uses_default_audience": not audiences if kind_type == "oidc" else None,
        "jwks_uploaded": bool(first(oidc, "jwksJson")) if kind_type == "oidc" else None,
        "aws_account_id": first(first(provider, "aws") or {}, "accountId"),
        "saml_metadata_present": bool(first(first(provider, "saml") or {}, "idpMetadataXml")) if kind_type == "saml" else None,
        "x509_trust_anchor_count": len(anchors) if kind_type == "x509" else None,
        "attribute_mapping": dict(mapping),
        "has_attribute_condition": condition is not None,
        "attribute_condition": condition,
        "condition_reads_token": condition_reads_token(condition),
        "condition_assertion_claims": claims,
        "condition_names_tenant_scope": bool(TENANT_SCOPE_CLAIMS[kind] & set(claims)) if kind in TENANT_SCOPE_CLAIMS else None,
    }


def pool_record(pool: dict, provider_count: int = 0) -> dict:
    return {
        "name": basename(first(pool, "name")),
        "resource_name": first(pool, "name"),
        "display_name": first(pool, "displayName"),
        "description": first(pool, "description"),
        "mode": first(pool, "mode"),
        "state": first(pool, "state"),
        "disabled": bool(first(pool, "disabled")),
        "provider_count": provider_count,
    }


def _label(provider: dict) -> str:
    return f"{provider['pool']}/{provider['name']}"


def summarize(pools: list[dict], providers: list[dict], *, api_readable: bool = True) -> dict:
    usable = [p for p in providers if p["usable"]]
    multi_tenant = [p for p in usable if p["multi_tenant_issuer"]]
    gitlab = [p for p in usable if p["issuer_kind"] == "gitlab"]
    unconditioned = sorted(_label(p) for p in usable if not p["has_attribute_condition"])
    # A condition is set, but it reads nothing from the token, so it cannot turn any token away.
    idle = sorted(_label(p) for p in usable if p["condition_reads_token"] is False)
    return {
        "workload_identity_api_readable": api_readable,
        "total_pools": len(pools),
        "disabled_pools": sum(1 for p in pools if p["disabled"]),
        "total_providers": len(providers),
        "usable_providers": len(usable),
        "providers_by_type": {kind: sum(1 for p in providers if p["type"] == kind) for kind in (*PROVIDER_TYPES, "unknown")},
        "issuers": sorted({p["issuer_uri"] for p in providers if p["issuer_uri"]}),
        "providers_with_attribute_condition": sum(1 for p in usable if p["has_attribute_condition"]),
        "providers_without_attribute_condition": unconditioned,
        "providers_with_condition_that_reads_no_claim": idle,
        "all_usable_providers_have_attribute_condition":
            not (unconditioned or idle) if api_readable and usable else None,
        "multi_tenant_providers": len(multi_tenant),
        "multi_tenant_providers_without_tenant_condition": sorted(
            _label(p) for p in multi_tenant if not p["condition_names_tenant_scope"]),
        "gitlab_providers": len(gitlab),
        "gitlab_providers_with_scoped_condition": sum(1 for p in gitlab if p["condition_names_tenant_scope"]),
    }


# --- collection ---

def collect_pools(project, creds, collector: Collector) -> tuple[list[dict], list[dict]] | None:
    """(pools, providers) of the project, or None when any list could not be read to the end."""

    def _pools():
        api = rest_service("iam", "v1", creds).projects().locations().workloadIdentityPools()
        parent = f"projects/{project}/locations/global"
        return api, list_all(lambda token: api.list(parent=parent, pageSize=100, pageToken=token), "workloadIdentityPools")

    listed = collector.guard("iam.projects.locations.workloadIdentityPools.list", _pools, tolerate=service_disabled)
    if listed is None:
        return None
    api, raw_pools = listed

    def _providers(raw):
        found = list_all(lambda token: api.providers().list(parent=raw["name"], pageSize=100, pageToken=token),
                         "workloadIdentityPoolProviders")
        pool = pool_record(raw, len(found))
        return pool, [provider_record(p, pool) for p in found]

    pools, providers = [], []
    for raw in sorted(raw_pools, key=lambda p: first(p, "name") or ""):
        if first(raw, "mode") in PROVIDERLESS_MODES:
            pools.append(pool_record(raw))
            continue
        read = collector.guard(
            f"iam.projects.locations.workloadIdentityPools.providers.list ({basename(first(raw, 'name'))})",
            lambda raw=raw: _providers(raw),
        )
        if read is None:
            return None
        pools.append(read[0])
        providers.extend(read[1])
    return pools, sorted(providers, key=lambda r: r.get("resource_name") or "")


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

    collected = None
    if project and creds is not None:
        collected = collect_pools(project, creds, collector)
    elif not project:
        collector.record(
            "resolve_project",
            RuntimeError("no project id (set GOOGLE_CLOUD_PROJECT or configure ADC)"),
        )
    pools, providers = collected or ([], [])

    evidence = build_payload(
        project=project,
        project_source=proj["project_source"],
        collector=collector,
        results={"pools": pools, "providers": providers},
        summary=summarize(pools, providers, api_readable=collected is not None),
    )

    filename = f"gcp_workload_identity_pools_{sanitize_for_filename(project or 'unknown')}.json"
    path = write_evidence(output_dir, filename, evidence)

    if not collector.ok:
        reason, code = collector.failure_report()
        report_failure(reason, code)
        return 1
    logger.info("Evidence saved to %s", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
