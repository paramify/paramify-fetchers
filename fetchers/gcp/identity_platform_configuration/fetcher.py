#!/usr/bin/env python3
"""Identity Platform sign-in methods, identity providers, multi-factor settings and tenants of one project."""

import logging
import os
import sys
from pathlib import Path

from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from gcp_common import (  # noqa: E402
    CLOUD_PLATFORM_SCOPE,
    Collector,
    basename,
    build_payload,
    credentials,
    dig,
    execute,
    first,
    list_all,
    not_found,
    resolve_project,
    rest_service,
    sanitize_for_filename,
    service_disabled,
    write_evidence,
    report_failure,
)

logger = logging.getLogger("gcp_identity_platform_configuration")

# projects.getConfig accepts only cloud-platform; the list methods accept it too.
SCOPES = [CLOUD_PLATFORM_SCOPE]

MFA_ON = ("ENABLED", "MANDATORY")
# What the API answers for a project where the API is enabled and Identity Platform was never set up.
NO_CONFIGURATION = "CONFIGURATION_NOT_FOUND"
TENANT_PAGE_SIZE = 1000  # the documented cap; the default is 20


# --- pure transforms ---
# Every record names the fields it keeps. API keys, client secrets, private keys, the SMTP password, the password
# hash signer key and test phone codes are in these resources and are never copied.

def mfa_facts(mfa: dict | None) -> dict:
    """Second-factor settings of a project (`mfa`) or tenant (`mfaConfig`).

    The top-level state and each provider's own state can each turn a factor on: Google's examples enable TOTP for a
    project with only the provider state, and for a tenant with only the top-level state.
    """
    mfa = mfa or {}
    state = first(mfa, "state")
    providers = sorted(first(mfa, "enabledProviders") or [])
    totp_states = [first(p, "state") for p in first(mfa, "providerConfigs") or []]
    states = [state, *totp_states]
    enforcement = "enforced" if "MANDATORY" in states else "optional" if "ENABLED" in states else "off"
    unset = (None, "MFA_STATE_UNSPECIFIED")
    totp_on = any(s in MFA_ON or (s in unset and state in MFA_ON) for s in totp_states)
    return {
        "mfa_state": state,
        "mfa_enforcement": enforcement,
        "mfa_enabled_providers": providers,
        "mfa_sms_enabled": state in MFA_ON and "PHONE_SMS" in providers,
        "mfa_totp_states": sorted(s or "UNSET" for s in totp_states),
        "mfa_totp_enabled": totp_on,
    }


def project_config_record(config: dict) -> dict:
    """Normalize the project's Config resource."""
    email = dig(config, "signIn", "email") or {}
    email_on = bool(first(email, "enabled"))
    versions = dig(config, "passwordPolicyConfig", "passwordPolicyVersions") or [{}]
    strength = first(versions[0], "customStrengthOptions") or {}
    triggers = dig(config, "blockingFunctions", "triggers") or {}
    return {
        "resource_name": first(config, "name"),
        "subtype": first(config, "subtype"),
        "email_sign_in_enabled": email_on,
        "email_password_required": bool(first(email, "passwordRequired")),
        "password_sign_in_enabled": email_on,
        "email_link_sign_in_enabled": email_on and not first(email, "passwordRequired"),
        "phone_sign_in_enabled": bool(dig(config, "signIn", "phoneNumber", "enabled")),
        "test_phone_number_count": len(dig(config, "signIn", "phoneNumber", "testPhoneNumbers") or {}),
        "anonymous_sign_in_enabled": bool(dig(config, "signIn", "anonymous", "enabled")),
        "allow_duplicate_emails": bool(dig(config, "signIn", "allowDuplicateEmails")),
        "password_hash_algorithm": dig(config, "signIn", "hashConfig", "algorithm"),
        **mfa_facts(first(config, "mfa")),
        "multi_tenancy_enabled": bool(dig(config, "multiTenant", "allowTenants")),
        "authorized_domains": sorted(first(config, "authorizedDomains") or []),
        "user_signup_disabled": bool(dig(config, "client", "permissions", "disabledUserSignup")),
        "user_deletion_disabled": bool(dig(config, "client", "permissions", "disabledUserDeletion")),
        "blocking_function_events": sorted(triggers),
        "blocking_function_uris": sorted({str(t.get("functionUri")) for t in triggers.values() if (t or {}).get("functionUri")}),
        "password_policy_enforcement_state": dig(config, "passwordPolicyConfig", "passwordPolicyEnforcementState"),
        "password_policy_force_upgrade_on_signin": bool(dig(config, "passwordPolicyConfig", "forceUpgradeOnSignin")),
        "password_policy_min_length": first(strength, "minPasswordLength"),
        "password_policy_required_characters": sorted(
            label for key, label in (
                ("containsLowercaseCharacter", "lowercase"), ("containsUppercaseCharacter", "uppercase"),
                ("containsNumericCharacter", "numeric"), ("containsNonAlphanumericCharacter", "non_alphanumeric"),
            ) if first(strength, key)
        ),
        "email_enumeration_protection": bool(dig(config, "emailPrivacyConfig", "enableImprovedEmailPrivacy")),
        "request_logging_enabled": bool(dig(config, "monitoring", "requestLogging", "enabled")),
    }


def tenant_id_of(resource_name) -> str | None:
    """The tenant id in a `projects/*/tenants/*[/...]` name, or None for a project-level resource."""
    parts = str(resource_name or "").split("/")
    return parts[3] if len(parts) >= 4 and parts[2] == "tenants" else None


def _provider_base(config: dict, provider_type: str) -> dict:
    name = first(config, "name")
    tenant = tenant_id_of(name)
    return {
        "scope": "tenant" if tenant else "project",
        "tenant_id": tenant,
        "provider_type": provider_type,
        "provider_id": basename(name),
        "resource_name": name,
        "display_name": first(config, "displayName"),
        "enabled": bool(first(config, "enabled")),
        "client_id": None,
        "oidc_issuer": None,
        "oidc_code_flow": None,
        "oidc_id_token_flow": None,
        "saml_idp_entity_id": None,
        "saml_sso_url": None,
        "saml_sign_request": None,
        "saml_idp_certificate_count": None,
        "saml_sp_entity_id": None,
        "saml_callback_uri": None,
    }


def default_idp_record(config: dict) -> dict:
    """Normalize one DefaultSupportedIdpConfig: a built-in provider such as google.com, microsoft.com or apple.com."""
    return {**_provider_base(config, "default_idp"), "client_id": first(config, "clientId")}


def saml_record(config: dict) -> dict:
    """Normalize one InboundSamlConfig."""
    return {
        **_provider_base(config, "saml"),
        "saml_idp_entity_id": dig(config, "idpConfig", "idpEntityId"),
        "saml_sso_url": dig(config, "idpConfig", "ssoUrl"),
        "saml_sign_request": bool(dig(config, "idpConfig", "signRequest")),
        "saml_idp_certificate_count": len(dig(config, "idpConfig", "idpCertificates") or []),
        "saml_sp_entity_id": dig(config, "spConfig", "spEntityId"),
        "saml_callback_uri": dig(config, "spConfig", "callbackUri"),
    }


def oidc_record(config: dict) -> dict:
    """Normalize one OAuthIdpConfig (an OpenID Connect provider)."""
    return {
        **_provider_base(config, "oidc"),
        "client_id": first(config, "clientId"),
        "oidc_issuer": first(config, "issuer"),
        "oidc_code_flow": bool(dig(config, "responseType", "code")),
        "oidc_id_token_flow": bool(dig(config, "responseType", "idToken")),
    }


def tenant_record(tenant: dict, providers: list[dict] | None) -> dict:
    """Normalize one Tenant with the ids of its enabled providers. `providers` is None when they could not be listed."""
    tenant_id = basename(first(tenant, "name"))
    own = [p for p in providers or [] if p["tenant_id"] == tenant_id and p["enabled"]]

    def ids(provider_type: str):
        return sorted(p["provider_id"] for p in own if p["provider_type"] == provider_type) if providers is not None else None

    return {
        "tenant_id": tenant_id,
        "resource_name": first(tenant, "name"),
        "display_name": first(tenant, "displayName"),
        "authentication_disabled": bool(first(tenant, "disableAuth")),
        "password_sign_in_enabled": bool(first(tenant, "allowPasswordSignup")),
        "email_link_sign_in_enabled": bool(first(tenant, "enableEmailLinkSignin")),
        "anonymous_sign_in_enabled": bool(first(tenant, "enableAnonymousUser")),
        "test_phone_number_count": len(first(tenant, "testPhoneNumbers") or {}),
        **mfa_facts(first(tenant, "mfaConfig")),
        "providers_readable": providers is not None,
        "enabled_default_identity_providers": ids("default_idp"),
        "enabled_saml_providers": ids("saml"),
        "enabled_oidc_providers": ids("oidc"),
    }


_INFER = object()


def _known(true_somewhere: bool, everything_read: bool):
    """True when seen, False when everything was read and it was not seen, None when it cannot be told."""
    return True if true_somewhere else False if everything_read else None


def summarize(config: dict | None, providers: list[dict] | None, tenants: list[dict] | None,
              tenant_providers: list[dict] | None = None, *, api_readable: bool = True,
              configured=_INFER) -> dict:
    """`config` is None when the project has no configuration or it could not be read. `providers` (the project's own)
    and `tenants` are None when they could not be listed. `tenant_providers` holds the providers of every tenant whose
    providers could be listed. `configured` is None when the configuration read failed."""
    if configured is _INFER:
        configured = config is not None
    has_config = config is not None
    live_tenants = [t for t in tenants or [] if not t["authentication_disabled"]]
    live_ids = {t["tenant_id"] for t in live_tenants}
    tenants_read = tenants is not None and all(t["providers_readable"] for t in tenants)
    everything_read = has_config and providers is not None and tenants_read

    def enabled_ids(provider_type: str) -> list[str]:
        return sorted(p["provider_id"] for p in providers or [] if p["enabled"] and p["provider_type"] == provider_type)

    def tenant_ids(predicate) -> list[str]:
        return sorted(t["tenant_id"] for t in live_tenants if predicate(t))

    project_default = enabled_ids("default_idp")
    tenant_default = {i for t in live_tenants for i in t["enabled_default_identity_providers"] or []}
    federated = [p for p in providers or [] if p["enabled"] and p["provider_type"] in ("saml", "oidc")]
    federated += [p for p in tenant_providers or []
                  if p["enabled"] and p["provider_type"] in ("saml", "oidc") and p["tenant_id"] in live_ids]

    non_federated = set(project_default) | tenant_default
    if has_config:
        non_federated |= {method for method, key in (
            ("password", "password_sign_in_enabled"), ("email_link", "email_link_sign_in_enabled"),
            ("phone", "phone_sign_in_enabled"), ("anonymous", "anonymous_sign_in_enabled"),
        ) if config[key]}
    non_federated |= {method for method, key in (
        ("password", "password_sign_in_enabled"), ("email_link", "email_link_sign_in_enabled"),
        ("anonymous", "anonymous_sign_in_enabled"),
    ) if any(t[key] for t in live_tenants)}

    password_anywhere = (has_config and config["password_sign_in_enabled"]) or any(
        t["password_sign_in_enabled"] for t in live_tenants)
    sms_anywhere = (has_config and (config["phone_sign_in_enabled"] or config["mfa_sms_enabled"])) or any(
        t["mfa_sms_enabled"] for t in live_tenants)
    if non_federated:
        only_federated = False
    elif not everything_read:
        only_federated = None
    else:
        only_federated = bool(federated)

    return {
        "identity_platform_api_readable": api_readable,
        "identity_platform_configured": configured,
        "subtype": config["subtype"] if has_config else None,
        "identity_providers_readable": (providers is not None) if has_config else None,
        "tenants_readable": tenants_read if has_config else None,
        "password_sign_in_enabled": config["password_sign_in_enabled"] if has_config else None,
        "email_link_sign_in_enabled": config["email_link_sign_in_enabled"] if has_config else None,
        "phone_sign_in_enabled": config["phone_sign_in_enabled"] if has_config else None,
        "anonymous_sign_in_enabled": config["anonymous_sign_in_enabled"] if has_config else None,
        "enabled_default_identity_providers": project_default,
        "enabled_saml_providers": enabled_ids("saml"),
        "enabled_oidc_providers": enabled_ids("oidc"),
        "multi_tenancy_enabled": config["multi_tenancy_enabled"] if has_config else None,
        "total_tenants": len(tenants or []),
        "tenants_with_authentication_disabled": sorted(t["tenant_id"] for t in tenants or [] if t["authentication_disabled"]),
        "tenants_with_password_sign_in": tenant_ids(lambda t: t["password_sign_in_enabled"]),
        "tenants_with_email_link_sign_in": tenant_ids(lambda t: t["email_link_sign_in_enabled"]),
        "tenants_with_anonymous_sign_in": tenant_ids(lambda t: t["anonymous_sign_in_enabled"]),
        "tenants_with_default_identity_providers": tenant_ids(lambda t: t["enabled_default_identity_providers"]),
        "tenants_without_federated_provider": tenant_ids(
            lambda t: t["providers_readable"] and not t["enabled_saml_providers"] and not t["enabled_oidc_providers"]),
        "saml_providers_enabled": sum(1 for p in federated if p["provider_type"] == "saml"),
        "oidc_providers_enabled": sum(1 for p in federated if p["provider_type"] == "oidc"),
        "federated_issuers": sorted({str(i) for p in federated for i in (p["oidc_issuer"], p["saml_idp_entity_id"]) if i}),
        "federated_sign_in_enabled": _known(bool(federated), everything_read),
        "password_sign_in_enabled_anywhere": _known(bool(password_anywhere), has_config and tenants is not None),
        "non_federated_sign_in_methods": sorted(non_federated),
        "only_federated_sign_in": only_federated,
        "mfa_enforcement": config["mfa_enforcement"] if has_config else None,
        "mfa_sms_enabled": config["mfa_sms_enabled"] if has_config else None,
        "mfa_totp_enabled": config["mfa_totp_enabled"] if has_config else None,
        "tenants_with_mfa_enforced": tenant_ids(lambda t: t["mfa_enforcement"] == "enforced"),
        "tenants_with_mfa_optional": tenant_ids(lambda t: t["mfa_enforcement"] == "optional"),
        "tenants_with_mfa_off": tenant_ids(lambda t: t["mfa_enforcement"] == "off"),
        "tenants_with_sms_second_factor": tenant_ids(lambda t: t["mfa_sms_enabled"]),
        "phone_or_sms_factor_enabled": _known(bool(sms_anywhere), has_config and tenants is not None),
    }


# --- collection ---

def _bad_request(exc: BaseException) -> bool:
    return getattr(exc, "status_code", None) == 400


def collect_providers(resources, parent: str, label: str, collector: Collector) -> list[dict] | None:
    """The built-in, SAML and OIDC provider configs under a project or tenant, or None when any of the three lists failed.

    A provider belongs to the tenant whose list returned it, whatever form its own name takes.
    """
    found: list[dict] = []
    tenant = tenant_id_of(parent)
    owner = {"scope": "tenant" if tenant else "project", "tenant_id": tenant}
    for collection, items_key, to_record in (
        ("defaultSupportedIdpConfigs", "defaultSupportedIdpConfigs", default_idp_record),
        ("inboundSamlConfigs", "inboundSamlConfigs", saml_record),
        ("oauthIdpConfigs", "oauthIdpConfigs", oidc_record),
    ):
        api = getattr(resources, collection)()
        scope = "tenants." if tenant else ""
        records = collector.guard(
            f"identitytoolkit.projects.{scope}{collection}.list{label}",
            lambda api=api, items_key=items_key, to_record=to_record: [
                {**to_record(c), **owner}
                for c in list_all(lambda token: api.list(parent=parent, pageToken=token), items_key)],
        )
        if records is None:
            return None
        found += records
    return found


def collect(project, creds, collector: Collector) -> dict:
    """What could be read. `config`, `providers` (the project's own) and `tenants` are each None when unreadable or
    not there; `tenant_providers` holds the providers of the tenants whose providers could be listed."""
    out = {"api_readable": False, "configured": None, "config": None, "providers": None, "tenants": None,
           "tenant_providers": []}
    projects = collector.guard("identitytoolkit (client)", lambda: rest_service("identitytoolkit", "v2", creds).projects())
    if projects is None:
        return out

    answers: dict[str, bool] = {}

    def no_configuration(exc: BaseException) -> bool:
        answers["disabled"] = service_disabled(exc)
        # Only this answer: another 404 (a project that does not exist) says nothing about Identity Platform being unused.
        answers["absent"] = not answers["disabled"] and not_found(exc) and NO_CONFIGURATION in str(exc)
        return answers["disabled"] or answers["absent"]

    raw = collector.guard(
        "identitytoolkit.projects.getConfig",
        lambda: execute(projects.getConfig(name=f"projects/{project}/config")),
        tolerate=no_configuration,
    )
    if raw is None:
        # Not enabled, or enabled with no configuration: the project does not use Identity Platform. Anything else failed.
        tolerated = answers.get("disabled") or answers.get("absent")
        out.update(api_readable=bool(answers.get("absent")), configured=False if tolerated else None)
        return out
    out.update(api_readable=True, configured=True, config=project_config_record(raw))

    parent = f"projects/{project}"
    out["providers"] = collect_providers(projects, parent, "", collector)

    def tenants_off(exc: BaseException) -> bool:
        # With multi-tenancy off there is nothing to list; a refusal to list is then the answer, not a failure.
        answers["tenants_off"] = not out["config"]["multi_tenancy_enabled"] and _bad_request(exc)
        return answers["tenants_off"]

    raw_tenants = collector.guard(
        "identitytoolkit.projects.tenants.list",
        lambda: list_all(
            lambda token: projects.tenants().list(parent=parent, pageSize=TENANT_PAGE_SIZE, pageToken=token), "tenants"),
        tolerate=tenants_off,
    )
    if raw_tenants is None:
        out["tenants"] = [] if answers.get("tenants_off") else None
        return out

    tenants = []
    for tenant in sorted(raw_tenants, key=lambda t: t.get("name") or ""):
        if tenant.get("name"):
            own = collect_providers(projects.tenants(), tenant["name"], f" ({basename(tenant['name'])})", collector)
        else:
            collector.record("identitytoolkit.projects.tenants.list", RuntimeError("a tenant came back with no name"))
            own = None
        out["tenant_providers"] += own or []
        tenants.append(tenant_record(tenant, own))
    out["tenants"] = tenants
    return out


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

    found = {"api_readable": False, "configured": None, "config": None, "providers": None, "tenants": None,
             "tenant_providers": []}
    if project and creds is not None:
        # Guarded as a whole too: an answer of a shape the record functions do not expect fails the run instead of ending it.
        found = collector.guard("identitytoolkit (read the answers)", lambda: collect(project, creds, collector), default=found)
    elif not project:
        collector.record(
            "resolve_project",
            RuntimeError("no project id (set GOOGLE_CLOUD_PROJECT or configure ADC)"),
        )

    evidence = build_payload(
        project=project,
        project_source=proj["project_source"],
        collector=collector,
        results={
            "project_config": found["config"],
            "identity_providers": sorted(
                (found["providers"] or []) + found["tenant_providers"],
                key=lambda p: (p["tenant_id"] or "", p["provider_type"], p["provider_id"] or "")),
            "tenants": found["tenants"] or [],
        },
        summary=summarize(
            found["config"], found["providers"], found["tenants"], found["tenant_providers"],
            api_readable=found["api_readable"], configured=found["configured"],
        ),
    )

    filename = f"gcp_identity_platform_configuration_{sanitize_for_filename(project or 'unknown')}.json"
    path = write_evidence(output_dir, filename, evidence)

    if not collector.ok:
        reason, code = collector.failure_report()
        report_failure(reason, code)
        return 1
    logger.info("Evidence saved to %s", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
