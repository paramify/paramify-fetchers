"""gcp_binary_authorization_policy: rule and attestor verdicts, and main() against a fake Binary Authorization API."""

from __future__ import annotations

import json

from tests.gcp_fake import (
    gcp_fake_fixture,  # noqa: F401
    load_fetcher,
    permission_denied,
    service_disabled,
    unknown_fields,
)

fetcher = load_fetcher("binary_authorization_policy")

BUILT = "projects/proj-a/attestors/built-by-cloud-build"
QA = "projects/proj-a/attestors/qa"
ELSEWHERE = "projects/attestor-proj/attestors/security"

# What a project that never set a policy answers.
DEFAULT_POLICY = {
    "name": "projects/proj-a/policy",
    "globalPolicyEvaluationMode": "ENABLE",
    "defaultAdmissionRule": {"evaluationMode": "ALWAYS_ALLOW", "enforcementMode": "ENFORCED_BLOCK_AND_AUDIT_LOG"},
}
HARDENED_POLICY = {
    "name": "projects/proj-a/policy",
    "description": "Only attested images",
    "updateTime": "2026-11-02T10:00:00.123456Z",
    "etag": "abc",
    "globalPolicyEvaluationMode": "ENABLE",
    "defaultAdmissionRule": {
        "evaluationMode": "REQUIRE_ATTESTATION",
        "enforcementMode": "ENFORCED_BLOCK_AND_AUDIT_LOG",
        "requireAttestationsBy": [QA, BUILT, ELSEWHERE],
    },
    "clusterAdmissionRules": {
        "us-east4.staging": {"evaluationMode": "ALWAYS_ALLOW", "enforcementMode": "ENFORCED_BLOCK_AND_AUDIT_LOG"},
        "us-east4.prod": {"evaluationMode": "ALWAYS_DENY", "enforcementMode": "ENFORCED_BLOCK_AND_AUDIT_LOG"},
    },
    "kubernetesNamespaceAdmissionRules": {
        "sandbox": {"evaluationMode": "REQUIRE_ATTESTATION", "enforcementMode": "DRYRUN_AUDIT_LOG_ONLY",
                    "requireAttestationsBy": [BUILT]},
    },
    "admissionWhitelistPatterns": [
        {"namePattern": "us-east4-docker.pkg.dev/proj-a/cloud-run-source-deploy/**"},
        {"namePattern": "gcr.io/google-containers/pause@sha256:abc"},
    ],
}
PEM = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\n-----END PUBLIC KEY-----"
BUILT_ATTESTOR = {
    "name": BUILT,
    "description": "Signed by Cloud Build",
    "updateTime": "2026-10-01T00:00:00Z",
    "etag": "e1",
    "userOwnedGrafeasNote": {
        "noteReference": "projects/proj-a/notes/built-by-cloud-build",
        "delegationServiceAccountEmail": "service-123@gcp-sa-binaryauthorization.iam.gserviceaccount.com",
        "publicKeys": [
            {"id": "//cloudkms.googleapis.com/v1/projects/proj-a/locations/us/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1",
             "comment": "KMS key",
             "pkixPublicKey": {"publicKeyPem": PEM, "signatureAlgorithm": "ECDSA_P256_SHA256"}},
            {"id": "0638ATTESTORPGPFINGERPRINT", "asciiArmoredPgpPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nmQENBF\n"},
        ],
    },
}
QA_ATTESTOR = {"name": QA, "userOwnedGrafeasNote": {"noteReference": "projects/proj-a/notes/qa"}}


def _collected(policy, attestors=()):
    return (fetcher.policy_record(policy), fetcher.admission_rules(policy),
            [fetcher.attestor_record(a) for a in attestors])


# --- pure transforms (no SDK) ---

def test_googles_default_policy_is_read_as_not_enforcing():
    policy, rules, attestors = _collected(DEFAULT_POLICY)
    assert [(r["scope_type"], r["scope"]) for r in rules] == [("default", "default")]
    default = rules[0]
    assert (default["evaluation_mode"], default["enforcement_mode"]) == ("ALWAYS_ALLOW", "ENFORCED_BLOCK_AND_AUDIT_LOG")
    assert default["enforcing"] is False and default["requires_attestation"] is False and default["dry_run"] is False
    assert default["require_attestations_by"] == []
    assert policy["exempt_image_patterns"] == [] and policy["global_policy_evaluation_enabled"] is True
    summary = fetcher.summarize(policy, rules, attestors, project="proj-a")
    assert summary["binary_authorization_api_readable"] is True and summary["policy_enforcing"] is False
    assert summary["default_rule_evaluation_mode"] == "ALWAYS_ALLOW"


def test_a_rule_enforces_only_when_it_can_deny_and_denial_blocks():
    rule = fetcher.rule_record
    block, dry = "ENFORCED_BLOCK_AND_AUDIT_LOG", "DRYRUN_AUDIT_LOG_ONLY"
    attested = {"evaluationMode": "REQUIRE_ATTESTATION", "enforcementMode": block, "requireAttestationsBy": [QA]}
    assert rule("default", "default", attested)["enforcing"] is True
    # "every listed attestor attested" is true of any image when no attestor is listed
    unlisted = rule("default", "default", {"evaluationMode": "REQUIRE_ATTESTATION", "enforcementMode": block})
    assert unlisted["enforcing"] is False and unlisted["requires_attestation"] is True
    assert rule("default", "default", {"evaluationMode": "ALWAYS_DENY", "enforcementMode": block})["enforcing"] is True
    dry_run = rule("default", "default", {"evaluationMode": "REQUIRE_ATTESTATION", "enforcementMode": dry})
    assert dry_run["enforcing"] is False and dry_run["dry_run"] is True and dry_run["requires_attestation"] is True
    assert rule("default", "default", {"evaluationMode": "ALWAYS_ALLOW", "enforcementMode": block})["enforcing"] is False
    empty = rule("default", "default", {})
    assert empty["enforcing"] is False and empty["evaluation_mode"] is None and empty["enforcement_mode"] is None


def test_specific_rules_follow_the_default_rule_in_a_stable_order():
    rules = fetcher.admission_rules(HARDENED_POLICY)
    assert [(r["scope_type"], r["scope"]) for r in rules] == [
        ("default", "default"),
        ("cluster", "us-east4.prod"),
        ("cluster", "us-east4.staging"),
        ("kubernetes_namespace", "sandbox"),
    ]
    assert rules[0]["require_attestations_by"] == [ELSEWHERE, BUILT, QA]
    assert [r["enforcing"] for r in rules] == [True, True, False, False]


def test_policy_record_lists_the_exempt_patterns():
    policy = fetcher.policy_record(HARDENED_POLICY)
    assert policy["name"] == "projects/proj-a/policy" and policy["update_time"] == "2026-11-02T10:00:00.123456Z"
    assert policy["exempt_image_patterns"] == [
        "gcr.io/google-containers/pause@sha256:abc",
        "us-east4-docker.pkg.dev/proj-a/cloud-run-source-deploy/**",
    ]
    assert policy["wildcard_exempt_image_patterns"] == ["us-east4-docker.pkg.dev/proj-a/cloud-run-source-deploy/**"]
    unset = fetcher.policy_record({"defaultAdmissionRule": {}})
    assert unset["global_policy_evaluation_mode"] is None and unset["global_policy_evaluation_enabled"] is False


def test_an_attestor_keeps_key_ids_and_algorithms_but_no_key_text():
    record = fetcher.attestor_record(BUILT_ATTESTOR)
    assert (record["name"], record["resource_name"]) == ("built-by-cloud-build", BUILT)
    assert record["note_reference"] == "projects/proj-a/notes/built-by-cloud-build"
    assert record["delegation_service_account_email"].endswith("gcp-sa-binaryauthorization.iam.gserviceaccount.com")
    assert record["public_key_count"] == 2
    assert record["public_keys"] == [
        {"id": "//cloudkms.googleapis.com/v1/projects/proj-a/locations/us/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1",
         "type": "pkix", "signature_algorithm": "ECDSA_P256_SHA256"},
        {"id": "0638ATTESTORPGPFINGERPRINT", "type": "pgp", "signature_algorithm": None},
    ]
    assert record["public_key_ids"] == [k["id"] for k in record["public_keys"]]
    text = json.dumps(record)
    assert "BEGIN PUBLIC KEY" not in text and "BEGIN PGP" not in text and "MFkwEwYH" not in text
    bare = fetcher.attestor_record(QA_ATTESTOR)
    assert bare["public_key_count"] == 0 and bare["public_keys"] == [] and bare["update_time"] is None


def test_summary_counts_and_is_documented(assert_summary_documented):
    policy, rules, attestors = _collected(HARDENED_POLICY, [BUILT_ATTESTOR, QA_ATTESTOR])
    summary = fetcher.summarize(policy, rules, attestors, project="proj-a")
    assert summary == {
        "binary_authorization_api_readable": True,
        "policy_enforcing": True,
        "default_rule_evaluation_mode": "REQUIRE_ATTESTATION",
        "default_rule_enforcement_mode": "ENFORCED_BLOCK_AND_AUDIT_LOG",
        "default_rule_requires_attestation": True,
        "default_rule_dry_run": False,
        "default_rule_attestors": 3,
        "global_policy_evaluation_enabled": True,
        "specific_rules": 3,
        "specific_rules_not_enforcing": ["cluster:us-east4.staging", "kubernetes_namespace:sandbox"],
        "exempt_image_pattern_count": 2,
        "exempt_image_patterns": [
            "gcr.io/google-containers/pause@sha256:abc",
            "us-east4-docker.pkg.dev/proj-a/cloud-run-source-deploy/**",
        ],
        "total_attestors": 2,
        "attestors_without_public_keys": ["qa"],
        "required_attestors": [ELSEWHERE, BUILT, QA],
        "required_attestors_not_found": [ELSEWHERE],
        "required_attestors_without_public_keys": [QA],
    }
    assert_summary_documented("gcp/binary_authorization_policy", summary)


def test_summary_of_an_unread_policy_is_unknown_not_allowing():
    summary = fetcher.summarize(None, [], [], project="proj-a", api_readable=False)
    assert summary["binary_authorization_api_readable"] is False
    for field in ("policy_enforcing", "default_rule_evaluation_mode", "default_rule_enforcement_mode",
                  "default_rule_requires_attestation", "default_rule_dry_run", "global_policy_evaluation_enabled"):
        assert summary[field] is None, field
    assert summary["default_rule_attestors"] == 0 and summary["exempt_image_patterns"] == []


def test_an_attestor_listed_under_another_spelling_of_the_project_is_still_found():
    by_number = {**QA_ATTESTOR, "name": "projects/123456789012/attestors/qa"}
    policy, rules, attestors = _collected(HARDENED_POLICY, [by_number])
    summary = fetcher.summarize(policy, rules, attestors, project="proj-a")
    assert summary["required_attestors_not_found"] == [ELSEWHERE, BUILT]
    assert summary["required_attestors_without_public_keys"] == [QA]


# --- main() through the discovery client (needs the gcp extra) ---

def test_fixtures_use_fields_the_api_defines(gcp_fake):
    for policy in (DEFAULT_POLICY, HARDENED_POLICY):
        assert unknown_fields("binaryauthorization", "v1", "Policy", policy) == []
    for attestor in (BUILT_ATTESTOR, QA_ATTESTOR):
        assert unknown_fields("binaryauthorization", "v1", "Attestor", attestor) == []


def test_main_reads_every_page_and_writes_sorted_evidence(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/v1/projects/proj-a/policy", HARDENED_POLICY)
    gcp_fake.on(r"/v1/projects/proj-a/attestors", {"attestors": [QA_ATTESTOR], "nextPageToken": "page2"},
                {"attestors": [BUILT_ATTESTOR]})
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path, environment="prod")
    assert (code, status) == (0, None)
    assert len(gcp_fake.calls) == 3 and "pageToken=page2" in gcp_fake.calls[2]
    results = evidence["results"]
    assert results["policy"]["name"] == "projects/proj-a/policy"
    assert [a["name"] for a in results["attestors"]] == ["built-by-cloud-build", "qa"]
    assert [r["scope"] for r in results["admission_rules"]] == ["default", "us-east4.prod", "us-east4.staging", "sandbox"]
    summary = evidence["summary"]
    assert summary["policy_enforcing"] is True and summary["total_attestors"] == 2
    assert summary["required_attestors_not_found"] == [ELSEWHERE]
    assert "BEGIN PUBLIC KEY" not in json.dumps(evidence)
    metadata = evidence["metadata"]
    assert (metadata["project"], metadata["environment"]) == ("proj-a", "prod")
    assert metadata["partial_failure"] is False and metadata["api_failures"] == []
    assert "skipped_calls" not in metadata
    assert (tmp_path / "evidence" / "gcp_binary_authorization_policy_proj-a.json").exists()
    gcp_fake.assert_clean()


def test_a_project_that_never_set_a_policy_reports_not_enforcing(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/policy", DEFAULT_POLICY)
    gcp_fake.on(r"/attestors", {})
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    summary = evidence["summary"]
    assert summary["binary_authorization_api_readable"] is True and summary["policy_enforcing"] is False
    assert summary["total_attestors"] == 0 and evidence["results"]["attestors"] == []
    gcp_fake.assert_clean()


def test_an_api_that_was_never_enabled_is_evidence_not_a_failure(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/policy", service_disabled("binaryauthorization.googleapis.com"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    assert len(gcp_fake.calls) == 1
    assert evidence["summary"]["binary_authorization_api_readable"] is False
    assert evidence["summary"]["policy_enforcing"] is None and evidence["results"]["policy"] is None
    assert evidence["metadata"]["partial_failure"] is False
    assert [s["operation"] for s in evidence["metadata"]["skipped_calls"]] == ["binaryauthorization.projects.getPolicy"]


def test_a_denied_policy_read_fails_the_run_and_says_why(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/policy", permission_denied("binaryauthorization.policy.get"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert status["code"] == "not_authorized" and "binaryauthorization.projects.getPolicy" in status["error"]
    assert evidence["metadata"]["partial_failure"] is True
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == ["binaryauthorization.projects.getPolicy"]
    assert evidence["summary"]["binary_authorization_api_readable"] is False
    assert evidence["summary"]["policy_enforcing"] is None


def test_an_attestor_list_that_fails_part_way_keeps_no_partial_data(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/policy", HARDENED_POLICY)
    gcp_fake.on(r"/attestors", {"attestors": [QA_ATTESTOR], "nextPageToken": "page2"},
                permission_denied("binaryauthorization.attestors.list"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "not_authorized"
    assert evidence["results"] == {"policy": None, "admission_rules": [], "attestors": []}
    assert evidence["summary"]["binary_authorization_api_readable"] is False
    assert evidence["summary"]["policy_enforcing"] is None
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == ["binaryauthorization.projects.attestors.list"]


# --- review r1 ---

def test_requiring_attestation_by_no_attestor_is_not_enforcing():
    policy = {"defaultAdmissionRule": {"evaluationMode": "REQUIRE_ATTESTATION",
                                       "enforcementMode": "ENFORCED_BLOCK_AND_AUDIT_LOG", "requireAttestationsBy": []}}
    summary = fetcher.summarize(*_collected(policy), project="proj-a")
    assert summary["policy_enforcing"] is False and summary["default_rule_attestors"] == 0
    assert summary["default_rule_requires_attestation"] is True


def test_a_policy_the_code_cannot_normalize_fails_the_run_and_still_writes_evidence(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/policy", {**HARDENED_POLICY, "admissionWhitelistPatterns": ["gcr.io/*"]})
    gcp_fake.on(r"/attestors", {"attestors": [QA_ATTESTOR]})
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status is not None and evidence is not None
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == ["normalize policy and attestors"]
    assert evidence["results"] == {"policy": None, "admission_rules": [], "attestors": []}
    assert evidence["summary"]["binary_authorization_api_readable"] is False
    assert evidence["summary"]["policy_enforcing"] is None


def test_the_instructions_say_which_cloud_run_services_the_policy_covers():
    import yaml

    from tests.gcp_fake import GCP

    text = yaml.safe_load((GCP / "binary_authorization_policy" / "fetcher.yaml").read_text())["evidence_set"]["instructions"]
    assert "names a policy of its own" in text
