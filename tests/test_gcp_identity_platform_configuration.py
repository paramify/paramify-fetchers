"""gcp_identity_platform_configuration: sign-in, provider and multi-factor verdicts, and main() against a fake Identity Toolkit API."""

from __future__ import annotations

import json

from tests.gcp_fake import (
    ApiError,
    gcp_fake_fixture,  # noqa: F401
    load_fetcher,
    permission_denied,
    service_disabled,
    unknown_fields,
)

fetcher = load_fetcher("identity_platform_configuration")

API = ("identitytoolkit", "v2")
ADMIN = "GoogleCloudIdentitytoolkitAdminV2"

# Every value a record must never carry.
SECRETS = {
    "api_key": "AIzaSy-browser-key-000000000000000000000",
    "signer_key": "c2lnbmVyLWtleS1ieXRlcw==",
    "salt_separator": "Bw==SALT",
    "smtp_password": "smtp-pa55word",
    "smtp_username": "mailer-login",
    "test_code": "654321",
    "test_phone": "+15555550100",
    "google_client_secret": "GOCSPX-google-client-secret",
    "apple_private_key": "-----BEGIN PRIVATE KEY-----MIGTAgEAMBMG",
    "oidc_client_secret": "oidc-client-s3cret",
    "idp_certificate": "MIIC-IDP-CERT-BODY",
    "sp_certificate": "MIIC-SP-CERT-BODY",
    "tenant_test_code": "111222",
    "tenant_signer_key": "dGVuYW50LXNpZ25lcg==",
}

CONFIG = {
    "name": "projects/proj-a/config",
    "subtype": "IDENTITY_PLATFORM",
    "signIn": {
        "email": {"enabled": True, "passwordRequired": True},
        "phoneNumber": {"enabled": True, "testPhoneNumbers": {SECRETS["test_phone"]: SECRETS["test_code"]}},
        "anonymous": {"enabled": True},
        "allowDuplicateEmails": False,
        "hashConfig": {"algorithm": "SCRYPT", "signerKey": SECRETS["signer_key"],
                       "saltSeparator": SECRETS["salt_separator"], "rounds": 8, "memoryCost": 14},
    },
    "mfa": {
        "state": "ENABLED",
        "enabledProviders": ["PHONE_SMS"],
        "providerConfigs": [{"state": "ENABLED", "totpProviderConfig": {"adjacentIntervals": 5}}],
    },
    "multiTenant": {"allowTenants": True},
    "authorizedDomains": ["proj-a.firebaseapp.com", "localhost", "app.example.com"],
    "client": {"apiKey": SECRETS["api_key"], "firebaseSubdomain": "proj-a",
               "permissions": {"disabledUserSignup": True, "disabledUserDeletion": False}},
    "notification": {"sendEmail": {"method": "CUSTOM_SMTP", "smtp": {
        "host": "smtp.example.com", "port": 587, "username": SECRETS["smtp_username"],
        "password": SECRETS["smtp_password"], "senderEmail": "noreply@example.com", "securityMode": "START_TLS"}}},
    "blockingFunctions": {"triggers": {"beforeSignIn": {
        "functionUri": "https://us-east4-proj-a.cloudfunctions.net/beforeSignIn", "updateTime": "2026-11-01T10:00:00Z"}}},
    "passwordPolicyConfig": {
        "passwordPolicyEnforcementState": "ENFORCE",
        "forceUpgradeOnSignin": True,
        "passwordPolicyVersions": [{"customStrengthOptions": {
            "minPasswordLength": 14, "containsLowercaseCharacter": True, "containsNumericCharacter": True}}],
    },
    "emailPrivacyConfig": {"enableImprovedEmailPrivacy": True},
    "monitoring": {"requestLogging": {"enabled": True}},
}
# Sign-in only through tenants' own identity providers: every local method off, no multi-factor block at all.
HARDENED_CONFIG = {
    "name": "projects/proj-a/config",
    "subtype": "IDENTITY_PLATFORM",
    "signIn": {"email": {"passwordRequired": True}, "hashConfig": {"algorithm": "SCRYPT"}},
    "multiTenant": {"allowTenants": True},
    "authorizedDomains": ["app.example.com"],
}

GOOGLE = {
    "name": "projects/proj-a/defaultSupportedIdpConfigs/google.com",
    "enabled": True,
    "clientId": "1234-abc.apps.googleusercontent.com",
    "clientSecret": SECRETS["google_client_secret"],
}
APPLE = {
    "name": "projects/proj-a/defaultSupportedIdpConfigs/apple.com",
    "clientId": "com.example.app",
    "appleSignInConfig": {"bundleIds": ["com.example.app"], "codeFlowConfig": {
        "teamId": "TEAM123", "keyId": "KEY123", "privateKey": SECRETS["apple_private_key"]}},
}
SAML = {
    "name": "projects/proj-a/inboundSamlConfigs/saml.workforce",
    "displayName": "Workforce SSO",
    "enabled": True,
    "idpConfig": {
        "idpEntityId": "https://idp.example.com/entity",
        "ssoUrl": "https://idp.example.com/sso",
        "signRequest": True,
        "idpCertificates": [{"x509Certificate": SECRETS["idp_certificate"]}, {"x509Certificate": "MIIC-SECOND"}],
    },
    "spConfig": {
        "spEntityId": "proj-a-sp",
        "callbackUri": "https://proj-a.firebaseapp.com/__/auth/handler",
        "spCertificates": [{"x509Certificate": SECRETS["sp_certificate"], "expiresAt": "2030-01-01T00:00:00Z"}],
    },
}
OIDC = {
    "name": "projects/proj-a/oauthIdpConfigs/oidc.partner",
    "displayName": "Partner",
    "enabled": True,
    "issuer": "https://login.partner.example",
    "clientId": "partner-client",
    "clientSecret": SECRETS["oidc_client_secret"],
    "responseType": {"code": True},
}
OIDC_OFF = {"name": "projects/proj-a/oauthIdpConfigs/oidc.retired", "issuer": "https://old.example", "clientId": "old"}

TENANT_ACME = {
    "name": "projects/proj-a/tenants/acme-1a2b",
    "displayName": "acme",
    "mfaConfig": {"state": "MANDATORY", "enabledProviders": ["PHONE_SMS"]},
    "testPhoneNumbers": {"+15555550111": SECRETS["tenant_test_code"]},
    "hashConfig": {"algorithm": "SCRYPT", "signerKey": SECRETS["tenant_signer_key"]},
}
TENANT_BETA = {
    "name": "projects/proj-a/tenants/beta-9z8y",
    "displayName": "beta",
    "allowPasswordSignup": True,
    "enableEmailLinkSignin": True,
    "enableAnonymousUser": True,
    "mfaConfig": {"state": "ENABLED", "providerConfigs": [{"totpProviderConfig": {}}]},
}
TENANT_CLOSED = {
    "name": "projects/proj-a/tenants/closed-0x0x",
    "displayName": "closed",
    "disableAuth": True,
    "allowPasswordSignup": True,
}
ACME_SAML = {
    "name": "projects/proj-a/tenants/acme-1a2b/inboundSamlConfigs/saml.acme-piv",
    "displayName": "Acme PIV",
    "enabled": True,
    "idpConfig": {"idpEntityId": "https://sso.acme.example/entity", "ssoUrl": "https://sso.acme.example/sso",
                  "idpCertificates": [{"x509Certificate": "MIIC-ACME"}]},
    "spConfig": {"spEntityId": "proj-a-acme", "callbackUri": "https://app.example.com/__/auth/handler"},
}
ACME_OIDC = {
    "name": "projects/proj-a/tenants/acme-1a2b/oauthIdpConfigs/oidc.acme",
    "enabled": True,
    "issuer": "https://login.acme.example",
    "clientId": "acme-client",
    "responseType": {"idToken": True},
}
BETA_GOOGLE = {"name": "projects/proj-a/tenants/beta-9z8y/defaultSupportedIdpConfigs/google.com", "enabled": True,
               "clientId": "beta.apps.googleusercontent.com", "clientSecret": SECRETS["google_client_secret"]}
CLOSED_OIDC = {"name": "projects/proj-a/tenants/closed-0x0x/oauthIdpConfigs/oidc.closed", "enabled": True,
               "issuer": "https://login.closed.example", "clientId": "closed"}


def no_secret_in(value) -> bool:
    dumped = json.dumps(value)
    return not [name for name, secret in SECRETS.items() if secret in dumped]


def project_providers(*raw) -> list[dict]:
    by_collection = {"defaultSupportedIdpConfigs": fetcher.default_idp_record, "inboundSamlConfigs": fetcher.saml_record,
                     "oauthIdpConfigs": fetcher.oidc_record}
    return [by_collection[r["name"].split("/")[-2]](r) for r in raw]


# --- pure transforms (no SDK) ---

def test_the_project_record_reads_sign_in_methods_and_drops_every_secret():
    record = fetcher.project_config_record(CONFIG)
    assert record["subtype"] == "IDENTITY_PLATFORM" and record["resource_name"] == "projects/proj-a/config"
    assert (record["email_sign_in_enabled"], record["email_password_required"]) == (True, True)
    assert (record["password_sign_in_enabled"], record["email_link_sign_in_enabled"]) == (True, False)
    assert (record["phone_sign_in_enabled"], record["anonymous_sign_in_enabled"]) == (True, True)
    assert record["test_phone_number_count"] == 1 and record["password_hash_algorithm"] == "SCRYPT"
    assert record["multi_tenancy_enabled"] is True
    assert record["authorized_domains"] == ["app.example.com", "localhost", "proj-a.firebaseapp.com"]
    assert (record["user_signup_disabled"], record["user_deletion_disabled"]) == (True, False)
    assert record["blocking_function_events"] == ["beforeSignIn"]
    assert record["blocking_function_uris"] == ["https://us-east4-proj-a.cloudfunctions.net/beforeSignIn"]
    assert record["password_policy_enforcement_state"] == "ENFORCE" and record["password_policy_min_length"] == 14
    assert record["password_policy_required_characters"] == ["lowercase", "numeric"]
    assert record["password_policy_force_upgrade_on_signin"] is True
    assert record["email_enumeration_protection"] is True and record["request_logging_enabled"] is True
    assert no_secret_in(record)
    assert not {"client", "notification", "signIn", "hashConfig", "apiKey"} & set(record)


def test_email_sign_in_without_a_required_password_also_allows_email_links():
    record = fetcher.project_config_record({"signIn": {"email": {"enabled": True}}})
    assert (record["password_sign_in_enabled"], record["email_link_sign_in_enabled"]) == (True, True)
    off = fetcher.project_config_record({"signIn": {"email": {"passwordRequired": False}}})
    assert (off["password_sign_in_enabled"], off["email_link_sign_in_enabled"]) == (False, False)


def test_a_config_with_nothing_set_reads_as_everything_off():
    record = fetcher.project_config_record({})
    for key in ("email_sign_in_enabled", "password_sign_in_enabled", "email_link_sign_in_enabled", "phone_sign_in_enabled",
                "anonymous_sign_in_enabled", "multi_tenancy_enabled", "mfa_sms_enabled", "mfa_totp_enabled",
                "request_logging_enabled", "user_signup_disabled"):
        assert record[key] is False, key
    assert (record["mfa_state"], record["mfa_enforcement"]) == (None, "off")
    assert record["subtype"] is None and record["authorized_domains"] == [] and record["test_phone_number_count"] == 0
    assert record["password_policy_min_length"] is None and record["password_policy_required_characters"] == []
    hardened = fetcher.project_config_record(HARDENED_CONFIG)
    assert hardened["password_sign_in_enabled"] is False and hardened["mfa_enforcement"] == "off"


def test_mfa_is_read_from_the_top_level_state_and_from_each_factor():
    facts = fetcher.mfa_facts(CONFIG["mfa"])
    assert facts == {"mfa_state": "ENABLED", "mfa_enforcement": "optional", "mfa_enabled_providers": ["PHONE_SMS"],
                     "mfa_sms_enabled": True, "mfa_totp_states": ["ENABLED"], "mfa_totp_enabled": True}
    # Google's project example turns TOTP on with only the provider's own state.
    totp_only = fetcher.mfa_facts({"providerConfigs": [{"state": "ENABLED", "totpProviderConfig": {"adjacentIntervals": 5}}]})
    assert (totp_only["mfa_state"], totp_only["mfa_enforcement"]) == (None, "optional")
    assert (totp_only["mfa_totp_enabled"], totp_only["mfa_sms_enabled"]) == (True, False)
    # Its tenant example sets only the top-level state.
    tenant_style = fetcher.mfa_facts(TENANT_BETA["mfaConfig"])
    assert tenant_style["mfa_totp_enabled"] is True and tenant_style["mfa_totp_states"] == ["UNSET"]
    mandatory = fetcher.mfa_facts(TENANT_ACME["mfaConfig"])
    assert (mandatory["mfa_enforcement"], mandatory["mfa_sms_enabled"], mandatory["mfa_totp_enabled"]) == ("enforced", True, False)
    mandatory_totp = fetcher.mfa_facts({"state": "ENABLED", "providerConfigs": [{"state": "MANDATORY", "totpProviderConfig": {}}]})
    assert mandatory_totp["mfa_enforcement"] == "enforced"
    # A provider left in the list does nothing once multi-factor is disabled.
    disabled = fetcher.mfa_facts({"state": "DISABLED", "enabledProviders": ["PHONE_SMS"],
                                  "providerConfigs": [{"state": "DISABLED", "totpProviderConfig": {}}]})
    assert (disabled["mfa_enforcement"], disabled["mfa_sms_enabled"], disabled["mfa_totp_enabled"]) == ("off", False, False)
    assert fetcher.mfa_facts(None)["mfa_enforcement"] == "off"


def test_provider_records_keep_issuers_and_drop_secrets_and_certificates():
    google, apple = fetcher.default_idp_record(GOOGLE), fetcher.default_idp_record(APPLE)
    assert (google["provider_type"], google["provider_id"], google["enabled"]) == ("default_idp", "google.com", True)
    assert google["client_id"] == "1234-abc.apps.googleusercontent.com" and google["scope"] == "project"
    assert (apple["provider_id"], apple["enabled"]) == ("apple.com", False)

    saml = fetcher.saml_record(SAML)
    assert (saml["provider_type"], saml["provider_id"], saml["enabled"]) == ("saml", "saml.workforce", True)
    assert saml["saml_idp_entity_id"] == "https://idp.example.com/entity" and saml["saml_sso_url"] == "https://idp.example.com/sso"
    assert (saml["saml_sign_request"], saml["saml_idp_certificate_count"]) == (True, 2)
    assert saml["saml_sp_entity_id"] == "proj-a-sp" and saml["display_name"] == "Workforce SSO"
    assert saml["oidc_issuer"] is None and saml["client_id"] is None

    oidc = fetcher.oidc_record(OIDC)
    assert (oidc["provider_type"], oidc["provider_id"], oidc["enabled"]) == ("oidc", "oidc.partner", True)
    assert oidc["oidc_issuer"] == "https://login.partner.example" and oidc["client_id"] == "partner-client"
    assert (oidc["oidc_code_flow"], oidc["oidc_id_token_flow"]) == (True, False)
    assert fetcher.oidc_record(OIDC_OFF)["enabled"] is False

    tenant_saml = fetcher.saml_record(ACME_SAML)
    assert (tenant_saml["scope"], tenant_saml["tenant_id"], tenant_saml["provider_id"]) == ("tenant", "acme-1a2b", "saml.acme-piv")
    records = [google, apple, saml, oidc, tenant_saml, fetcher.default_idp_record(BETA_GOOGLE)]
    assert no_secret_in(records)
    assert set(google) == set(saml) == set(oidc), "every provider record has the same keys"
    assert not [k for r in records for k in r if "secret" in k.lower() or "private" in k.lower() or "x509" in k.lower()]


def test_the_tenant_record_names_its_enabled_providers_and_drops_test_codes():
    providers = project_providers(ACME_SAML, ACME_OIDC, BETA_GOOGLE) + [fetcher.oidc_record({**ACME_OIDC, "name": ACME_OIDC["name"] + "-off", "enabled": False})]
    acme = fetcher.tenant_record(TENANT_ACME, providers)
    assert (acme["tenant_id"], acme["display_name"], acme["authentication_disabled"]) == ("acme-1a2b", "acme", False)
    assert (acme["password_sign_in_enabled"], acme["email_link_sign_in_enabled"], acme["anonymous_sign_in_enabled"]) == (False, False, False)
    assert (acme["mfa_enforcement"], acme["mfa_sms_enabled"], acme["test_phone_number_count"]) == ("enforced", True, 1)
    assert acme["enabled_saml_providers"] == ["saml.acme-piv"] and acme["enabled_oidc_providers"] == ["oidc.acme"]
    assert acme["enabled_default_identity_providers"] == [] and acme["providers_readable"] is True

    beta = fetcher.tenant_record(TENANT_BETA, providers)
    assert (beta["password_sign_in_enabled"], beta["email_link_sign_in_enabled"], beta["anonymous_sign_in_enabled"]) == (True, True, True)
    assert beta["enabled_default_identity_providers"] == ["google.com"] and beta["enabled_saml_providers"] == []

    unread = fetcher.tenant_record(TENANT_ACME, None)
    assert unread["providers_readable"] is False and unread["enabled_saml_providers"] is None
    assert fetcher.tenant_record(TENANT_CLOSED, [])["authentication_disabled"] is True
    assert no_secret_in([acme, beta, unread]) and "hashConfig" not in acme


def _full_run():
    config = fetcher.project_config_record(CONFIG)
    providers = project_providers(GOOGLE, APPLE, SAML, OIDC, OIDC_OFF)
    tenant_providers = project_providers(ACME_SAML, ACME_OIDC, BETA_GOOGLE, CLOSED_OIDC)
    tenants = [fetcher.tenant_record(t, tenant_providers) for t in (TENANT_ACME, TENANT_BETA, TENANT_CLOSED)]
    return config, providers, tenants, tenant_providers


def test_summary_counts_and_is_documented(assert_summary_documented):
    summary = fetcher.summarize(*_full_run())
    assert summary == {
        "identity_platform_api_readable": True,
        "identity_platform_configured": True,
        "subtype": "IDENTITY_PLATFORM",
        "identity_providers_readable": True,
        "tenants_readable": True,
        "password_sign_in_enabled": True,
        "email_link_sign_in_enabled": False,
        "phone_sign_in_enabled": True,
        "anonymous_sign_in_enabled": True,
        "enabled_default_identity_providers": ["google.com"],
        "enabled_saml_providers": ["saml.workforce"],
        "enabled_oidc_providers": ["oidc.partner"],
        "multi_tenancy_enabled": True,
        "total_tenants": 3,
        "tenants_with_authentication_disabled": ["closed-0x0x"],
        "tenants_with_password_sign_in": ["beta-9z8y"],
        "tenants_with_email_link_sign_in": ["beta-9z8y"],
        "tenants_with_anonymous_sign_in": ["beta-9z8y"],
        "tenants_with_default_identity_providers": ["beta-9z8y"],
        "tenants_without_federated_provider": ["beta-9z8y"],
        "saml_providers_enabled": 2,
        "oidc_providers_enabled": 2,
        "federated_issuers": ["https://idp.example.com/entity", "https://login.acme.example",
                              "https://login.partner.example", "https://sso.acme.example/entity"],
        "federated_sign_in_enabled": True,
        "password_sign_in_enabled_anywhere": True,
        "non_federated_sign_in_methods": ["anonymous", "email_link", "google.com", "password", "phone"],
        "only_federated_sign_in": False,
        "mfa_enforcement": "optional",
        "mfa_sms_enabled": True,
        "mfa_totp_enabled": True,
        "tenants_with_mfa_enforced": ["acme-1a2b"],
        "tenants_with_mfa_optional": ["beta-9z8y"],
        "tenants_with_mfa_off": [],
        "tenants_with_sms_second_factor": ["acme-1a2b"],
        "phone_or_sms_factor_enabled": True,
    }
    assert_summary_documented("gcp/identity_platform_configuration", summary)


def test_a_setup_that_accepts_only_tenant_saml_and_oidc_passes():
    config = fetcher.project_config_record(HARDENED_CONFIG)
    tenant_providers = project_providers(ACME_SAML, ACME_OIDC)
    tenant = fetcher.tenant_record({"name": TENANT_ACME["name"]}, tenant_providers)
    summary = fetcher.summarize(config, [], [tenant], tenant_providers)
    assert summary["only_federated_sign_in"] is True and summary["non_federated_sign_in_methods"] == []
    assert (summary["federated_sign_in_enabled"], summary["password_sign_in_enabled_anywhere"]) == (True, False)
    assert (summary["phone_or_sms_factor_enabled"], summary["mfa_enforcement"]) == (False, "off")
    assert summary["tenants_with_mfa_off"] == ["acme-1a2b"] and summary["tenants_without_federated_provider"] == []
    assert (summary["saml_providers_enabled"], summary["oidc_providers_enabled"]) == (1, 1)


def test_a_disabled_tenant_does_not_count_as_a_way_to_sign_in():
    config = fetcher.project_config_record(HARDENED_CONFIG)
    tenant_providers = project_providers(CLOSED_OIDC)
    closed = fetcher.tenant_record(TENANT_CLOSED, tenant_providers)
    summary = fetcher.summarize(config, [], [closed], tenant_providers)
    assert summary["tenants_with_password_sign_in"] == [] and summary["password_sign_in_enabled_anywhere"] is False
    assert summary["oidc_providers_enabled"] == 0 and summary["federated_sign_in_enabled"] is False
    assert summary["only_federated_sign_in"] is False, "nothing federated is enabled, so sign-in is not federated"
    assert summary["tenants_with_authentication_disabled"] == ["closed-0x0x"]


def test_what_could_not_be_read_is_unknown_never_a_pass():
    config = fetcher.project_config_record(HARDENED_CONFIG)
    tenant_providers = project_providers(ACME_SAML)
    acme = fetcher.tenant_record({"name": TENANT_ACME["name"]}, tenant_providers)

    no_project_providers = fetcher.summarize(config, None, [acme], tenant_providers)
    assert no_project_providers["identity_providers_readable"] is False
    assert no_project_providers["only_federated_sign_in"] is None
    assert no_project_providers["federated_sign_in_enabled"] is True, "one was seen in a tenant"

    no_tenants = fetcher.summarize(config, [], None, [])
    assert no_tenants["tenants_readable"] is False and no_tenants["total_tenants"] == 0
    assert (no_tenants["only_federated_sign_in"], no_tenants["federated_sign_in_enabled"]) == (None, None)
    assert (no_tenants["password_sign_in_enabled_anywhere"], no_tenants["phone_or_sms_factor_enabled"]) == (None, None)

    unread_tenant = fetcher.tenant_record({"name": TENANT_BETA["name"]}, None)
    partly = fetcher.summarize(config, [], [acme, unread_tenant], tenant_providers)
    assert partly["tenants_readable"] is False and partly["only_federated_sign_in"] is None
    assert partly["tenants_without_federated_provider"] == []
    assert partly["password_sign_in_enabled_anywhere"] is False, "the tenant's own flags were read"

    # A method that is known to be on is a finding even when something else could not be read.
    seen = fetcher.summarize(fetcher.project_config_record(CONFIG), None, None, [])
    assert seen["only_federated_sign_in"] is False and seen["password_sign_in_enabled_anywhere"] is True
    assert seen["phone_or_sms_factor_enabled"] is True


def test_a_project_without_identity_platform_has_no_verdicts():
    summary = fetcher.summarize(None, None, None, [], api_readable=True, configured=False)
    assert (summary["identity_platform_api_readable"], summary["identity_platform_configured"]) == (True, False)
    for key in ("subtype", "identity_providers_readable", "tenants_readable", "password_sign_in_enabled",
                "phone_sign_in_enabled", "multi_tenancy_enabled", "federated_sign_in_enabled",
                "password_sign_in_enabled_anywhere", "only_federated_sign_in", "mfa_enforcement", "mfa_sms_enabled",
                "phone_or_sms_factor_enabled"):
        assert summary[key] is None, key
    assert summary["total_tenants"] == 0 and summary["non_federated_sign_in_methods"] == []


# --- main() through the discovery client (needs the gcp extra) ---

def test_fixtures_use_fields_the_api_defines(gcp_fake):
    for config in (CONFIG, HARDENED_CONFIG):
        assert unknown_fields(*API, f"{ADMIN}Config", config) == []
    for idp in (GOOGLE, APPLE, BETA_GOOGLE):
        assert unknown_fields(*API, f"{ADMIN}DefaultSupportedIdpConfig", idp) == []
    for saml in (SAML, ACME_SAML):
        assert unknown_fields(*API, f"{ADMIN}InboundSamlConfig", saml) == []
    for oidc in (OIDC, OIDC_OFF, ACME_OIDC, CLOSED_OIDC):
        assert unknown_fields(*API, f"{ADMIN}OAuthIdpConfig", oidc) == []
    for tenant in (TENANT_ACME, TENANT_BETA, TENANT_CLOSED):
        assert unknown_fields(*API, f"{ADMIN}Tenant", tenant) == []
    assert unknown_fields(*API, f"{ADMIN}ListTenantsResponse", {"tenants": [TENANT_ACME], "nextPageToken": "t"}) == []
    assert unknown_fields(*API, f"{ADMIN}ListDefaultSupportedIdpConfigsResponse", {"defaultSupportedIdpConfigs": [GOOGLE]}) == []
    assert unknown_fields(*API, f"{ADMIN}ListInboundSamlConfigsResponse", {"inboundSamlConfigs": [SAML]}) == []
    assert unknown_fields(*API, f"{ADMIN}ListOAuthIdpConfigsResponse", {"oauthIdpConfigs": [OIDC]}) == []


def _routes(gcp_fake, *, config=CONFIG, tenants=None, project_default=None, project_saml=None, beta_oidc=None):
    gcp_fake.on(r"/tenants/acme-1a2b/inboundSamlConfigs\?", {"inboundSamlConfigs": [ACME_SAML]})
    gcp_fake.on(r"/tenants/acme-1a2b/oauthIdpConfigs\?", {"oauthIdpConfigs": [ACME_OIDC]})
    gcp_fake.on(r"/tenants/beta-9z8y/defaultSupportedIdpConfigs\?", {"defaultSupportedIdpConfigs": [BETA_GOOGLE]})
    gcp_fake.on(r"/tenants/beta-9z8y/oauthIdpConfigs\?", beta_oidc or {})
    gcp_fake.on(r"/tenants/closed-0x0x/oauthIdpConfigs\?", {"oauthIdpConfigs": [CLOSED_OIDC]})
    gcp_fake.on(r"/tenants/[^/]+/(defaultSupportedIdpConfigs|inboundSamlConfigs|oauthIdpConfigs)\?", {})
    gcp_fake.on(r"/projects/proj-a/tenants\?", *(tenants or (
        {"tenants": [TENANT_BETA, TENANT_CLOSED], "nextPageToken": "t2"}, {"tenants": [TENANT_ACME]})))
    gcp_fake.on(r"/projects/proj-a/defaultSupportedIdpConfigs\?",
                {"defaultSupportedIdpConfigs": [GOOGLE, APPLE]} if project_default is None else project_default)
    gcp_fake.on(r"/projects/proj-a/inboundSamlConfigs\?", project_saml or {"inboundSamlConfigs": [SAML]})
    gcp_fake.on(r"/projects/proj-a/oauthIdpConfigs\?", {"oauthIdpConfigs": [OIDC], "nextPageToken": "o2"},
                {"oauthIdpConfigs": [OIDC_OFF]})
    gcp_fake.on(r"/projects/proj-a/config\?", config)
    return gcp_fake


def test_main_reads_every_page_and_writes_sorted_evidence(gcp_fake, monkeypatch, tmp_path, assert_summary_documented):
    _routes(gcp_fake)
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path, environment="prod")
    assert (code, status) == (0, None)
    project = "identitytoolkit.projects."
    tenant_lists = [project + f"tenants.{c}.list" for c in ("defaultSupportedIdpConfigs", "inboundSamlConfigs", "oauthIdpConfigs")]
    assert gcp_fake.method_ids == [
        project + "getConfig", project + "defaultSupportedIdpConfigs.list", project + "inboundSamlConfigs.list",
        project + "oauthIdpConfigs.list", project + "oauthIdpConfigs.list",
        project + "tenants.list", project + "tenants.list", *tenant_lists * 3,
    ]
    tenant_pages = [c for c in gcp_fake.calls if "/projects/proj-a/tenants?" in c]
    assert "pageSize=1000" in tenant_pages[0] and "pageToken=t2" in tenant_pages[1]

    results = evidence["results"]
    assert results["project_config"]["password_sign_in_enabled"] is True
    assert [t["tenant_id"] for t in results["tenants"]] == ["acme-1a2b", "beta-9z8y", "closed-0x0x"]
    assert [(p["tenant_id"], p["provider_id"]) for p in results["identity_providers"]] == [
        (None, "apple.com"), (None, "google.com"), (None, "oidc.partner"), (None, "oidc.retired"), (None, "saml.workforce"),
        ("acme-1a2b", "oidc.acme"), ("acme-1a2b", "saml.acme-piv"), ("beta-9z8y", "google.com"), ("closed-0x0x", "oidc.closed"),
    ]
    assert evidence["summary"] == fetcher.summarize(*_full_run())
    assert_summary_documented("gcp/identity_platform_configuration", evidence["summary"])

    metadata = evidence["metadata"]
    assert (metadata["project"], metadata["environment"]) == ("proj-a", "prod")
    assert metadata["partial_failure"] is False and metadata["api_failures"] == []
    assert "skipped_calls" not in metadata
    text = (tmp_path / "evidence" / "gcp_identity_platform_configuration_proj-a.json").read_text()
    assert not [name for name, secret in SECRETS.items() if secret in text]
    gcp_fake.assert_clean()


def test_an_api_that_was_never_enabled_is_evidence_not_a_failure(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/config", service_disabled("identitytoolkit.googleapis.com"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    summary = evidence["summary"]
    assert (summary["identity_platform_api_readable"], summary["identity_platform_configured"]) == (False, False)
    assert summary["only_federated_sign_in"] is None and summary["password_sign_in_enabled"] is None
    assert evidence["results"] == {"project_config": None, "identity_providers": [], "tenants": []}
    assert evidence["metadata"]["partial_failure"] is False
    assert [s["operation"] for s in evidence["metadata"]["skipped_calls"]] == ["identitytoolkit.projects.getConfig"]
    assert len(gcp_fake.calls) == 1
    gcp_fake.assert_clean()


def test_a_project_that_never_set_up_identity_platform_is_evidence_not_a_failure(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/config", ApiError(404, "CONFIGURATION_NOT_FOUND", grpc_status="NOT_FOUND"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    summary = evidence["summary"]
    assert (summary["identity_platform_api_readable"], summary["identity_platform_configured"]) == (True, False)
    assert summary["password_sign_in_enabled_anywhere"] is None and evidence["results"]["project_config"] is None
    assert [s["operation"] for s in evidence["metadata"]["skipped_calls"]] == ["identitytoolkit.projects.getConfig"]
    assert "CONFIGURATION_NOT_FOUND" in evidence["metadata"]["skipped_calls"][0]["message"]
    assert len(gcp_fake.calls) == 1


def test_a_denied_read_fails_the_run_and_says_why(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/config", permission_denied("firebaseauth.configs.get"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert status["code"] == "not_authorized" and "identitytoolkit.projects.getConfig" in status["error"]
    assert evidence["metadata"]["partial_failure"] is True
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == ["identitytoolkit.projects.getConfig"]
    summary = evidence["summary"]
    assert summary["identity_platform_api_readable"] is False and summary["identity_platform_configured"] is None
    assert summary["only_federated_sign_in"] is None


def test_a_provider_list_that_fails_keeps_no_partial_provider_list(gcp_fake, monkeypatch, tmp_path):
    _routes(gcp_fake, config=HARDENED_CONFIG, project_saml=permission_denied("firebaseauth.configs.get"),
            tenants=({"tenants": [{"name": TENANT_ACME["name"]}]},))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "not_authorized"
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == ["identitytoolkit.projects.inboundSamlConfigs.list"]
    assert [p["tenant_id"] for p in evidence["results"]["identity_providers"]] == ["acme-1a2b", "acme-1a2b"], \
        "the project's built-in providers, read before the failure, are not kept as if they were the whole list"
    summary = evidence["summary"]
    assert summary["identity_providers_readable"] is False and summary["tenants_readable"] is True
    assert summary["enabled_default_identity_providers"] == [], "google.com was on the list that was read first"
    assert summary["only_federated_sign_in"] is None, "everything kept is federated, but the project's providers are unknown"


def test_a_tenant_whose_providers_cannot_be_listed_is_marked_and_fails_the_run(gcp_fake, monkeypatch, tmp_path):
    _routes(gcp_fake, config=HARDENED_CONFIG, project_default={}, beta_oidc=permission_denied("firebaseauth.configs.get"),
            tenants=({"tenants": [{"name": TENANT_ACME["name"]}, {"name": TENANT_BETA["name"]}]},))
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == [
        "identitytoolkit.projects.tenants.oauthIdpConfigs.list (beta-9z8y)"]
    tenants = {t["tenant_id"]: t for t in evidence["results"]["tenants"]}
    assert tenants["acme-1a2b"]["providers_readable"] is True and tenants["beta-9z8y"]["providers_readable"] is False
    assert tenants["beta-9z8y"]["enabled_default_identity_providers"] is None
    assert not [p for p in evidence["results"]["identity_providers"] if p["tenant_id"] == "beta-9z8y"]
    summary = evidence["summary"]
    assert summary["tenants_readable"] is False and summary["only_federated_sign_in"] is None


def test_a_tenant_page_that_fails_part_way_keeps_no_partial_tenant_list(gcp_fake, monkeypatch, tmp_path):
    _routes(gcp_fake, config=HARDENED_CONFIG, project_default={},
            tenants=({"tenants": [TENANT_BETA], "nextPageToken": "t2"}, permission_denied("identitytoolkit.tenants.list")))
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert evidence["results"]["tenants"] == [] and evidence["summary"]["tenants_readable"] is False
    assert evidence["summary"]["password_sign_in_enabled_anywhere"] is None, "the tenant on the first page allowed passwords"
    assert evidence["summary"]["only_federated_sign_in"] is None and evidence["summary"]["non_federated_sign_in_methods"] == []


SINGLE_TENANT = {"name": "projects/proj-a/config", "subtype": "IDENTITY_PLATFORM", "signIn": {"email": {"enabled": True}}}
REFUSAL = ApiError(400, "made-up refusal: this project does not allow tenants", grpc_status="INVALID_ARGUMENT")


def test_a_refusal_to_list_tenants_is_an_answer_only_while_multi_tenancy_is_off(gcp_fake, monkeypatch, tmp_path):
    _routes(gcp_fake, config=SINGLE_TENANT, tenants=(REFUSAL,))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    assert [s["operation"] for s in evidence["metadata"]["skipped_calls"]] == ["identitytoolkit.projects.tenants.list"]
    summary = evidence["summary"]
    assert (summary["multi_tenancy_enabled"], summary["tenants_readable"], summary["total_tenants"]) == (False, True, 0)
    assert summary["password_sign_in_enabled_anywhere"] is True and summary["only_federated_sign_in"] is False
    gcp_fake.assert_clean()


def test_the_same_refusal_is_a_failure_when_the_project_allows_tenants(gcp_fake, monkeypatch, tmp_path):
    _routes(gcp_fake, config=HARDENED_CONFIG, project_default={}, tenants=(REFUSAL,))
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == ["identitytoolkit.projects.tenants.list"]
    assert evidence["summary"]["tenants_readable"] is False and evidence["summary"]["only_federated_sign_in"] is None


def test_a_single_tenant_project_lists_no_tenants_and_makes_no_tenant_calls(gcp_fake, monkeypatch, tmp_path):
    _routes(gcp_fake, config=SINGLE_TENANT, tenants=({},))
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 0 and evidence["results"]["tenants"] == []
    assert not [m for m in gcp_fake.method_ids if ".tenants." in m and m != "identitytoolkit.projects.tenants.list"]
    assert evidence["summary"]["tenants_readable"] is True and "skipped_calls" not in evidence["metadata"]
    gcp_fake.assert_clean()


# --- review r4 ---

def test_a_tenant_provider_belongs_to_the_tenant_that_was_asked_whatever_its_name_says(gcp_fake, monkeypatch, tmp_path):
    # If a tenant's list names its configs without the tenant part (or with the project number), the provider must
    # still count for that tenant: here it is a built-in provider, which is not federated sign-in.
    short_name = {"name": "projects/123456789012/defaultSupportedIdpConfigs/google.com", "enabled": True}
    gcp_fake.on(r"/tenants/acme-1a2b/defaultSupportedIdpConfigs\?", {"defaultSupportedIdpConfigs": [short_name]})
    _routes(gcp_fake, config=HARDENED_CONFIG, project_default={},
            tenants=({"tenants": [{"name": "projects/123456789012/tenants/acme-1a2b"}]},))
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 0
    google = next(p for p in evidence["results"]["identity_providers"] if p["provider_id"] == "google.com")
    assert (google["scope"], google["tenant_id"]) == ("tenant", "acme-1a2b")
    tenant = evidence["results"]["tenants"][0]
    assert tenant["enabled_default_identity_providers"] == ["google.com"]
    assert tenant["enabled_saml_providers"] == ["saml.acme-piv"] and tenant["enabled_oidc_providers"] == ["oidc.acme"]
    summary = evidence["summary"]
    assert summary["non_federated_sign_in_methods"] == ["google.com"]
    assert summary["tenants_with_default_identity_providers"] == ["acme-1a2b"]
    assert summary["enabled_default_identity_providers"] == [], "it is the tenant's provider, not the project's"
    assert summary["only_federated_sign_in"] is False
    assert summary["enabled_saml_providers"] == ["saml.workforce"] and summary["saml_providers_enabled"] == 2


def test_only_the_no_configuration_answer_reads_as_not_configured(gcp_fake, monkeypatch, tmp_path):
    # Another 404 (a project id that does not exist, a wrong path) says nothing about Identity Platform being unused.
    gcp_fake.on(r"/config", ApiError(404, "Requested entity was not found.", grpc_status="NOT_FOUND"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and "identitytoolkit.projects.getConfig" in status["error"]
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == ["identitytoolkit.projects.getConfig"]
    assert "skipped_calls" not in evidence["metadata"] and len(gcp_fake.calls) == 1
    summary = evidence["summary"]
    assert (summary["identity_platform_api_readable"], summary["identity_platform_configured"]) == (False, None)


def test_a_tenant_without_a_name_fails_its_own_calls_and_not_the_run(gcp_fake, monkeypatch, tmp_path):
    _routes(gcp_fake, config=HARDENED_CONFIG, project_default={}, tenants=({"tenants": [{"displayName": "nameless"}]},))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status is not None
    assert evidence["results"]["tenants"][0]["providers_readable"] is False
    assert evidence["summary"]["only_federated_sign_in"] is None


def test_an_unspecified_factor_state_follows_the_top_level_state():
    spelled_out = fetcher.mfa_facts({"state": "ENABLED", "providerConfigs": [{"state": "MFA_STATE_UNSPECIFIED", "totpProviderConfig": {}}]})
    left_out = fetcher.mfa_facts({"state": "ENABLED", "providerConfigs": [{"totpProviderConfig": {}}]})
    assert spelled_out["mfa_totp_enabled"] is True and left_out["mfa_totp_enabled"] is True
    assert fetcher.mfa_facts({"state": "DISABLED", "providerConfigs": [{"state": "MFA_STATE_UNSPECIFIED"}]})["mfa_totp_enabled"] is False
    unspecified = fetcher.mfa_facts({"state": "STATE_UNSPECIFIED", "enabledProviders": ["PHONE_SMS"]})
    assert (unspecified["mfa_enforcement"], unspecified["mfa_sms_enabled"]) == ("off", False)


def test_an_answer_of_the_wrong_shape_fails_the_run_and_still_writes_evidence(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/projects/proj-a/config\?", {**HARDENED_CONFIG, "blockingFunctions": {"triggers": ["not", "a", "map"]}})
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status is not None and evidence is not None
    assert evidence["metadata"]["partial_failure"] is True and evidence["results"]["project_config"] is None
    summary = evidence["summary"]
    assert summary["identity_platform_configured"] is None and summary["only_federated_sign_in"] is None
