"""gcp_workload_identity_pools: provider verdicts, and main() against a fake IAM API."""

from __future__ import annotations

import json

from tests.gcp_fake import (
    gcp_fake_fixture,  # noqa: F401
    load_fetcher,
    permission_denied,
    service_disabled,
    unknown_fields,
)

fetcher = load_fetcher("workload_identity_pools")

POOLS = "projects/123456789012/locations/global/workloadIdentityPools"
CI_POOL = {
    "name": f"{POOLS}/ci",
    "displayName": "CI pipelines",
    "description": "GitLab pipelines",
    "state": "ACTIVE",
    "mode": "FEDERATION_ONLY",
}
OLD_POOL = {"name": f"{POOLS}/old", "state": "ACTIVE", "disabled": True}
GITLAB_PROVIDER = {
    "name": f"{POOLS}/ci/providers/gitlab",
    "displayName": "GitLab",
    "state": "ACTIVE",
    "oidc": {"issuerUri": "https://gitlab.com", "allowedAudiences": ["https://gitlab.com/bitrip"]},
    "attributeMapping": {
        "google.subject": "assertion.sub",
        "attribute.namespace_id": "assertion.namespace_id",
        "attribute.ref": "assertion.ref",
    },
    "attributeCondition": "attribute.namespace_id == '4242' && assertion.ref_protected == 'true'",
}
OPEN_PROVIDER = {
    "name": f"{POOLS}/ci/providers/gitlab-open",
    "state": "ACTIVE",
    "oidc": {"issuerUri": "https://gitlab.com", "jwksJson": '{"keys": [{"kty": "RSA", "n": "abc", "e": "AQAB"}]}'},
    "attributeMapping": {"google.subject": "assertion.sub"},
}
AWS_PROVIDER = {"name": f"{POOLS}/old/providers/aws", "state": "ACTIVE", "aws": {"accountId": "111122223333"}}
SAML_PROVIDER = {
    "name": f"{POOLS}/ci/providers/saml",
    "saml": {"idpMetadataXml": "<EntityDescriptor>SECRET-LOOKING-CERT</EntityDescriptor>"},
    "attributeCondition": "'admins' in google.groups",
    "attributeMapping": {"google.subject": "assertion.subject", "google.groups": "assertion.attributes['groups']"},
}
X509_PROVIDER = {
    "name": f"{POOLS}/ci/providers/mtls",
    "x509": {"trustStore": {"trustAnchors": [{"pemCertificate": "-----BEGIN CERTIFICATE-----\nMIIB\n"}]}},
}


def _records(*pairs):
    """(pools, providers) records from (raw pool, [raw providers]) pairs."""
    pools, providers = [], []
    for raw_pool, raw_providers in pairs:
        pool = fetcher.pool_record(raw_pool, len(raw_providers))
        pools.append(pool)
        providers += [fetcher.provider_record(p, pool) for p in raw_providers]
    return pools, providers


# --- pure transforms (no SDK) ---

def test_a_gitlab_provider_with_a_group_condition_is_scoped():
    pool = fetcher.pool_record(CI_POOL, 2)
    record = fetcher.provider_record(GITLAB_PROVIDER, pool)
    assert (record["name"], record["pool"], record["type"]) == ("gitlab", "ci", "oidc")
    assert record["resource_name"] == f"{POOLS}/ci/providers/gitlab"
    assert (record["issuer_uri"], record["issuer_host"], record["issuer_kind"]) == ("https://gitlab.com", "gitlab.com", "gitlab")
    assert record["multi_tenant_issuer"] is True
    assert record["allowed_audiences"] == ["https://gitlab.com/bitrip"] and record["uses_default_audience"] is False
    assert record["has_attribute_condition"] is True
    assert record["attribute_condition"] == GITLAB_PROVIDER["attributeCondition"]
    # namespace_id is read through the mapped attribute, ref_protected directly.
    assert record["condition_assertion_claims"] == ["namespace_id", "ref_protected"]
    assert record["condition_names_tenant_scope"] is True
    assert record["usable"] is True and record["disabled"] is False and record["pool_disabled"] is False
    assert record["jwks_uploaded"] is False
    assert (pool["name"], pool["mode"], pool["provider_count"], pool["disabled"]) == ("ci", "FEDERATION_ONLY", 2, False)


def test_a_provider_without_a_condition_accepts_any_token_from_its_issuer():
    record = fetcher.provider_record(OPEN_PROVIDER, fetcher.pool_record(CI_POOL))
    assert record["has_attribute_condition"] is False and record["attribute_condition"] is None
    assert record["condition_assertion_claims"] == [] and record["condition_names_tenant_scope"] is False
    assert record["uses_default_audience"] is True and record["allowed_audiences"] == []
    empty = fetcher.provider_record({**OPEN_PROVIDER, "attributeCondition": ""}, fetcher.pool_record(CI_POOL))
    assert empty["has_attribute_condition"] is False


def test_a_condition_on_a_claim_that_names_no_tenant_is_not_scoped():
    provider = {**GITLAB_PROVIDER, "attributeCondition": "assertion['ref'] == 'main' && attribute.ref == 'main'"}
    record = fetcher.provider_record(provider, fetcher.pool_record(CI_POOL))
    assert record["condition_assertion_claims"] == ["ref"]
    assert record["has_attribute_condition"] is True and record["condition_names_tenant_scope"] is False


def test_issuer_kinds_and_which_are_shared_by_every_tenant():
    kinds = {
        "https://gitlab.com": ("gitlab", True),
        "https://gitlab.bitrip.example/": ("gitlab", False),
        "https://token.actions.githubusercontent.com": ("github", True),
        "https://app.terraform.io": ("terraform_cloud", True),
        "https://accounts.example.com/tenant": ("other", False),
    }
    for issuer, (kind, shared) in kinds.items():
        record = fetcher.provider_record({"name": "p", "oidc": {"issuerUri": issuer}}, fetcher.pool_record(CI_POOL))
        assert (record["issuer_kind"], record["multi_tenant_issuer"]) == (kind, shared), issuer
    other = fetcher.provider_record(
        {"name": "p", "oidc": {"issuerUri": "https://idp.example.com"}, "attributeCondition": "assertion.sub == 'x'"},
        fetcher.pool_record(CI_POOL))
    assert other["condition_names_tenant_scope"] is None
    github = fetcher.provider_record(
        {"name": "p", "oidc": {"issuerUri": "https://token.actions.githubusercontent.com"},
         "attributeCondition": "assertion.repository_owner == 'bitrip'"}, fetcher.pool_record(CI_POOL))
    assert github["condition_names_tenant_scope"] is True


def test_other_provider_types_and_a_disabled_pool():
    aws = fetcher.provider_record(AWS_PROVIDER, fetcher.pool_record(OLD_POOL, 1))
    assert (aws["type"], aws["aws_account_id"], aws["issuer_uri"], aws["issuer_kind"]) == ("aws", "111122223333", None, None)
    assert aws["multi_tenant_issuer"] is None and aws["uses_default_audience"] is None and aws["jwks_uploaded"] is None
    assert aws["pool_disabled"] is True and aws["usable"] is False
    x509 = fetcher.provider_record(X509_PROVIDER, fetcher.pool_record(CI_POOL))
    assert (x509["type"], x509["x509_trust_anchor_count"]) == ("x509", 1)
    saml = fetcher.provider_record(SAML_PROVIDER, fetcher.pool_record(CI_POOL))
    assert (saml["type"], saml["saml_metadata_present"]) == ("saml", True)
    assert saml["condition_assertion_claims"] == ["attributes"]
    disabled = fetcher.provider_record({**GITLAB_PROVIDER, "disabled": True}, fetcher.pool_record(CI_POOL))
    assert disabled["disabled"] is True and disabled["usable"] is False
    deleted = fetcher.provider_record({**GITLAB_PROVIDER, "state": "DELETED"}, fetcher.pool_record(CI_POOL))
    assert deleted["usable"] is False
    assert fetcher.provider_record({"name": "p"}, fetcher.pool_record(CI_POOL))["type"] == "unknown"


def test_key_material_and_metadata_are_not_copied():
    pool = fetcher.pool_record(CI_POOL)
    text = json.dumps([fetcher.provider_record(p, pool) for p in (OPEN_PROVIDER, SAML_PROVIDER, X509_PROVIDER)])
    assert "kty" not in text and "AQAB" not in text
    assert "SECRET-LOOKING-CERT" not in text and "BEGIN CERTIFICATE" not in text
    assert fetcher.provider_record(OPEN_PROVIDER, pool)["jwks_uploaded"] is True


def test_summary_counts_and_is_documented(assert_summary_documented):
    pools, providers = _records(
        (CI_POOL, [GITLAB_PROVIDER, OPEN_PROVIDER, SAML_PROVIDER, X509_PROVIDER, {**GITLAB_PROVIDER, "disabled": True}]),
        (OLD_POOL, [AWS_PROVIDER]),
    )
    summary = fetcher.summarize(pools, providers)
    assert summary == {
        "workload_identity_api_readable": True,
        "total_pools": 2,
        "disabled_pools": 1,
        "total_providers": 6,
        "usable_providers": 4,
        "providers_by_type": {"oidc": 3, "aws": 1, "saml": 1, "x509": 1, "unknown": 0},
        "issuers": ["https://gitlab.com"],
        "providers_with_attribute_condition": 2,
        "providers_without_attribute_condition": ["ci/gitlab-open", "ci/mtls"],
        "providers_with_condition_that_reads_no_claim": [],
        "all_usable_providers_have_attribute_condition": False,
        "multi_tenant_providers": 2,
        "multi_tenant_providers_without_tenant_condition": ["ci/gitlab-open"],
        "gitlab_providers": 2,
        "gitlab_providers_with_scoped_condition": 1,
    }
    assert_summary_documented("gcp/workload_identity_pools", summary)


def test_summary_verdict_is_null_without_a_usable_provider_or_a_readable_api():
    pools, providers = _records((OLD_POOL, [AWS_PROVIDER]))
    assert fetcher.summarize(pools, providers)["all_usable_providers_have_attribute_condition"] is None
    assert fetcher.summarize([], [])["all_usable_providers_have_attribute_condition"] is None
    unread = fetcher.summarize([], [], api_readable=False)
    assert unread["workload_identity_api_readable"] is False
    assert unread["all_usable_providers_have_attribute_condition"] is None
    pools, providers = _records((CI_POOL, [GITLAB_PROVIDER]))
    assert fetcher.summarize(pools, providers)["all_usable_providers_have_attribute_condition"] is True


# --- main() through the discovery client (needs the gcp extra) ---

def test_fixtures_use_fields_the_api_defines(gcp_fake):
    for pool in (CI_POOL, OLD_POOL):
        assert unknown_fields("iam", "v1", "WorkloadIdentityPool", pool) == []
    for provider in (GITLAB_PROVIDER, OPEN_PROVIDER, AWS_PROVIDER, SAML_PROVIDER, X509_PROVIDER):
        assert unknown_fields("iam", "v1", "WorkloadIdentityPoolProvider", provider) == []


def test_main_reads_every_page_and_writes_sorted_evidence(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/workloadIdentityPools/ci/providers", {"workloadIdentityPoolProviders": [OPEN_PROVIDER],
                                                          "nextPageToken": "page2"},
                {"workloadIdentityPoolProviders": [GITLAB_PROVIDER]})
    gcp_fake.on(r"/workloadIdentityPools/old/providers", {"workloadIdentityPoolProviders": [AWS_PROVIDER]})
    gcp_fake.on(r"/v1/projects/proj-a/locations/global/workloadIdentityPools\?",
                {"workloadIdentityPools": [OLD_POOL], "nextPageToken": "next"}, {"workloadIdentityPools": [CI_POOL]})
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path, environment="prod")
    assert (code, status) == (0, None)
    assert len(gcp_fake.calls) == 5
    assert "pageToken=next" in gcp_fake.calls[1] and "pageToken=page2" in gcp_fake.calls[3]
    assert not any("showDeleted" in call for call in gcp_fake.calls)
    assert [(p["name"], p["provider_count"]) for p in evidence["results"]["pools"]] == [("ci", 2), ("old", 1)]
    assert [f"{p['pool']}/{p['name']}" for p in evidence["results"]["providers"]] == ["ci/gitlab", "ci/gitlab-open", "old/aws"]
    summary = evidence["summary"]
    assert summary["workload_identity_api_readable"] is True
    assert (summary["total_pools"], summary["total_providers"], summary["usable_providers"]) == (2, 3, 2)
    assert summary["providers_without_attribute_condition"] == ["ci/gitlab-open"]
    metadata = evidence["metadata"]
    assert (metadata["project"], metadata["environment"]) == ("proj-a", "prod")
    assert metadata["partial_failure"] is False and metadata["api_failures"] == []
    assert "skipped_calls" not in metadata
    assert (tmp_path / "evidence" / "gcp_workload_identity_pools_proj-a.json").exists()
    gcp_fake.assert_clean()


def test_a_trust_domain_pool_is_listed_without_asking_for_providers(gcp_fake, monkeypatch, tmp_path):
    managed = {"name": f"{POOLS}/workloads", "state": "ACTIVE", "mode": "TRUST_DOMAIN"}
    assert unknown_fields("iam", "v1", "WorkloadIdentityPool", managed) == []
    gcp_fake.on(r"/workloadIdentityPools\?", {"workloadIdentityPools": [managed]})
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 0 and len(gcp_fake.calls) == 1
    assert [(p["name"], p["mode"], p["provider_count"]) for p in evidence["results"]["pools"]] == [("workloads", "TRUST_DOMAIN", 0)]
    assert evidence["summary"]["workload_identity_api_readable"] is True
    gcp_fake.assert_clean()


def test_an_api_that_was_never_enabled_is_evidence_not_a_failure(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/workloadIdentityPools", service_disabled("iam.googleapis.com"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    assert evidence["summary"]["workload_identity_api_readable"] is False and evidence["summary"]["total_pools"] == 0
    assert evidence["summary"]["all_usable_providers_have_attribute_condition"] is None
    assert evidence["metadata"]["partial_failure"] is False
    assert [s["operation"] for s in evidence["metadata"]["skipped_calls"]] == [
        "iam.projects.locations.workloadIdentityPools.list"]


def test_a_denied_list_fails_the_run_and_says_why(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/workloadIdentityPools", permission_denied("iam.workloadIdentityPools.list"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert status["code"] == "not_authorized" and "iam.projects.locations.workloadIdentityPools.list" in status["error"]
    assert evidence["metadata"]["partial_failure"] is True
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == [
        "iam.projects.locations.workloadIdentityPools.list"]
    assert evidence["summary"]["workload_identity_api_readable"] is False


def test_a_provider_list_that_fails_keeps_no_partial_data(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/workloadIdentityPools/ci/providers", {"workloadIdentityPoolProviders": [GITLAB_PROVIDER]})
    gcp_fake.on(r"/workloadIdentityPools/old/providers", permission_denied("iam.workloadIdentityPoolProviders.list"))
    gcp_fake.on(r"/workloadIdentityPools\?", {"workloadIdentityPools": [CI_POOL, OLD_POOL]})
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "not_authorized"
    assert evidence["results"] == {"pools": [], "providers": []}
    assert evidence["summary"]["workload_identity_api_readable"] is False
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == [
        "iam.projects.locations.workloadIdentityPools.providers.list (old)"]


def test_a_pool_page_that_fails_part_way_keeps_no_partial_list(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/workloadIdentityPools\?", {"workloadIdentityPools": [CI_POOL], "nextPageToken": "next"},
                permission_denied("iam.workloadIdentityPools.list"))
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert evidence["results"] == {"pools": [], "providers": []}
    assert evidence["summary"]["workload_identity_api_readable"] is False


# --- review r2: a condition that restricts nothing, and input that broke the run ---

def test_a_condition_that_reads_nothing_from_the_token_does_not_count_as_a_restriction():
    pool = fetcher.pool_record(CI_POOL)
    self_managed = {"name": f"{POOLS}/ci/providers/always", "state": "ACTIVE",
                    "oidc": {"issuerUri": "https://gitlab.bitrip.example"}, "attributeCondition": "true"}
    always = fetcher.provider_record(self_managed, pool)
    # The condition is set, so the raw fact stays true, but it lets every token through.
    assert always["has_attribute_condition"] is True and always["condition_reads_token"] is False
    for expression in ("1 == 1", "!false", "'a' == 'a' || false"):
        assert fetcher.provider_record({**self_managed, "attributeCondition": expression}, pool)["condition_reads_token"] is False
    for expression in ("assertion.namespace_id == '42'", "assertion['sub'].startsWith('project_path:bitrip/')",
                       "attribute.namespace_id == '42'", "google.subject == 'x'", "'admins' in google.groups"):
        assert fetcher.provider_record({**self_managed, "attributeCondition": expression}, pool)["condition_reads_token"] is True
    assert fetcher.provider_record(OPEN_PROVIDER, pool)["condition_reads_token"] is None

    summary = fetcher.summarize([pool], [always])
    assert summary["providers_with_attribute_condition"] == 1
    assert summary["providers_without_attribute_condition"] == []
    assert summary["providers_with_condition_that_reads_no_claim"] == ["ci/always"]
    assert summary["all_usable_providers_have_attribute_condition"] is False
    # A disabled provider with the same condition is listed nowhere and decides nothing.
    off = fetcher.provider_record({**self_managed, "disabled": True}, pool)
    assert fetcher.summarize([pool], [off])["providers_with_condition_that_reads_no_claim"] == []
    assert fetcher.summarize([pool], [off])["all_usable_providers_have_attribute_condition"] is None


def test_a_provider_the_api_sends_in_an_unexpected_shape_fails_the_run_and_still_writes_evidence(
        gcp_fake, monkeypatch, tmp_path):
    broken = {"name": f"{POOLS}/ci/providers/broken", "oidc": {"issuerUri": "https://[not-an-address"},
              "attributeMapping": ["google.subject=assertion.sub"]}
    gcp_fake.on(r"/workloadIdentityPools/ci/providers", {"workloadIdentityPoolProviders": [GITLAB_PROVIDER, broken]})
    gcp_fake.on(r"/workloadIdentityPools\?", {"workloadIdentityPools": [CI_POOL]})
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status is not None
    assert evidence["results"] == {"pools": [], "providers": []}
    assert evidence["summary"]["workload_identity_api_readable"] is False
    assert evidence["summary"]["all_usable_providers_have_attribute_condition"] is None


def test_a_soft_deleted_pool_or_provider_is_never_usable():
    deleted_pool = fetcher.pool_record({**CI_POOL, "state": "DELETED"}, 1)
    record = fetcher.provider_record(OPEN_PROVIDER, deleted_pool)
    assert record["usable"] is False
    summary = fetcher.summarize([deleted_pool], [record])
    assert summary["providers_without_attribute_condition"] == [] and summary["usable_providers"] == 0
    assert summary["all_usable_providers_have_attribute_condition"] is None
