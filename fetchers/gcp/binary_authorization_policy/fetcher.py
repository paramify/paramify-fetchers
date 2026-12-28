#!/usr/bin/env python3
"""The Binary Authorization policy of one project: admission rules, exempt image patterns and attestors."""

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
    execute,
    first,
    list_all,
    resolve_project,
    rest_service,
    sanitize_for_filename,
    service_disabled,
    write_evidence,
    report_failure,
)

logger = logging.getLogger("gcp_binary_authorization_policy")

# Binary Authorization has no read-only scope: its methods accept only cloud-platform.
SCOPES = [CLOUD_PLATFORM_SCOPE]

BLOCKING = "ENFORCED_BLOCK_AND_AUDIT_LOG"
DRY_RUN = "DRYRUN_AUDIT_LOG_ONLY"
REQUIRE_ATTESTATION = "REQUIRE_ATTESTATION"

# Policy fields that hold rules for one cluster, namespace or service account. Cloud Run reads only the default rule.
SPECIFIC_RULE_MAPS = (
    ("cluster", "clusterAdmissionRules"),
    ("istio_service_identity", "istioServiceIdentityAdmissionRules"),
    ("kubernetes_namespace", "kubernetesNamespaceAdmissionRules"),
    ("kubernetes_service_account", "kubernetesServiceAccountAdmissionRules"),
)


# --- pure transforms ---

def rule_record(scope_type: str, scope: str, rule: dict) -> dict:
    """Normalize one AdmissionRule. It is enforcing when it can deny an image and denial blocks the deployment."""
    evaluation = first(rule, "evaluationMode")
    enforcement = first(rule, "enforcementMode")
    attestors = sorted(first(rule, "requireAttestationsBy") or [])
    # Requiring attestation by no attestor denies nothing: the API refuses such a rule, so it is not read as a pass.
    can_deny = evaluation == "ALWAYS_DENY" or (evaluation == REQUIRE_ATTESTATION and bool(attestors))
    return {
        "scope_type": scope_type,
        "scope": scope,
        "evaluation_mode": evaluation,
        "enforcement_mode": enforcement,
        "requires_attestation": evaluation == REQUIRE_ATTESTATION,
        "dry_run": enforcement == DRY_RUN,
        "enforcing": can_deny and enforcement == BLOCKING,
        "require_attestations_by": attestors,
    }


def admission_rules(policy: dict) -> list[dict]:
    """The default rule first, then every specific rule by type and scope."""
    rules = [rule_record("default", "default", first(policy, "defaultAdmissionRule") or {})]
    for scope_type, field in SPECIFIC_RULE_MAPS:
        specific = first(policy, field) or {}
        rules += [rule_record(scope_type, scope, specific[scope] or {}) for scope in sorted(specific)]
    return rules


def policy_record(policy: dict) -> dict:
    patterns = sorted(p.get("namePattern") for p in first(policy, "admissionWhitelistPatterns") or [] if p.get("namePattern"))
    mode = first(policy, "globalPolicyEvaluationMode")
    return {
        "name": first(policy, "name"),
        "description": first(policy, "description"),
        "update_time": first(policy, "updateTime"),
        "global_policy_evaluation_mode": mode,
        "global_policy_evaluation_enabled": mode == "ENABLE",
        "exempt_image_patterns": patterns,
        "wildcard_exempt_image_patterns": [p for p in patterns if p.endswith("*")],
    }


def public_key_record(key: dict) -> dict:
    """Id, type and algorithm of one attestor key. The key text itself is left out."""
    pkix = first(key, "pkixPublicKey")
    return {
        "id": first(key, "id"),
        "type": "pkix" if pkix is not None else "pgp" if first(key, "asciiArmoredPgpPublicKey") else "unknown",
        "signature_algorithm": first(pkix or {}, "signatureAlgorithm"),
    }


def attestor_record(attestor: dict) -> dict:
    note = first(attestor, "userOwnedGrafeasNote") or {}
    keys = sorted((public_key_record(k) for k in first(note, "publicKeys") or []), key=lambda k: k["id"] or "")
    return {
        "name": basename(first(attestor, "name")),
        "resource_name": first(attestor, "name"),
        "description": first(attestor, "description"),
        "update_time": first(attestor, "updateTime"),
        "note_reference": first(note, "noteReference"),
        "delegation_service_account_email": first(note, "delegationServiceAccountEmail"),
        "public_key_count": len(keys),
        "public_key_ids": [k["id"] for k in keys],
        "public_keys": keys,
    }


def summarize(policy: dict | None, rules: list[dict], attestors: list[dict], *, project: str | None = None,
              api_readable: bool = True) -> dict:
    default = next((r for r in rules if r["scope_type"] == "default"), None) if policy is not None else None
    specific = [r for r in rules if r["scope_type"] != "default"]
    required = sorted({name for r in rules for name in r["require_attestations_by"]})
    # A rule names an attestor by project id; also match the listed name in case the list answers with another spelling.
    by_name = {a["resource_name"]: a for a in attestors}
    by_name.update({f"projects/{project}/attestors/{a['name']}": a for a in attestors if project})
    return {
        "binary_authorization_api_readable": api_readable,
        "policy_enforcing": default["enforcing"] if default else None,
        "default_rule_evaluation_mode": default["evaluation_mode"] if default else None,
        "default_rule_enforcement_mode": default["enforcement_mode"] if default else None,
        "default_rule_requires_attestation": default["requires_attestation"] if default else None,
        "default_rule_dry_run": default["dry_run"] if default else None,
        "default_rule_attestors": len(default["require_attestations_by"]) if default else 0,
        "global_policy_evaluation_enabled": policy["global_policy_evaluation_enabled"] if policy is not None else None,
        "specific_rules": len(specific),
        "specific_rules_not_enforcing": sorted(f"{r['scope_type']}:{r['scope']}" for r in specific if not r["enforcing"]),
        "exempt_image_pattern_count": len(policy["exempt_image_patterns"]) if policy is not None else 0,
        "exempt_image_patterns": list(policy["exempt_image_patterns"]) if policy is not None else [],
        "total_attestors": len(attestors),
        "attestors_without_public_keys": sorted(a["name"] for a in attestors if not a["public_key_count"]),
        "required_attestors": required,
        "required_attestors_not_found": [name for name in required if name not in by_name],
        "required_attestors_without_public_keys": [
            name for name in required if name in by_name and not by_name[name]["public_key_count"]],
    }


# --- collection ---

def collect_policy(project, creds, collector: Collector) -> tuple[dict, list[dict], list[dict]] | None:
    """(policy, admission rules, attestors), or None when the policy or the attestors could not be read."""

    def _policy():
        projects = rest_service("binaryauthorization", "v1", creds).projects()
        request = projects.getPolicy(name=f"projects/{project}/policy")
        return projects, execute(request) or {}

    read = collector.guard("binaryauthorization.projects.getPolicy", _policy, tolerate=service_disabled)
    if read is None:
        return None
    projects, policy = read

    attestors = collector.guard(
        "binaryauthorization.projects.attestors.list",
        lambda: list_all(
            lambda token: projects.attestors().list(parent=f"projects/{project}", pageToken=token), "attestors"),
    )
    if attestors is None:
        return None

    def _normalize():
        records = sorted((attestor_record(a) for a in attestors), key=lambda r: r.get("resource_name") or "")
        return policy_record(policy), admission_rules(policy), records

    # A policy or attestor this code cannot normalize is a failure, never a crash.
    return collector.guard("normalize policy and attestors", _normalize)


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
        collected = collect_policy(project, creds, collector)
    elif not project:
        collector.record(
            "resolve_project",
            RuntimeError("no project id (set GOOGLE_CLOUD_PROJECT or configure ADC)"),
        )
    policy, rules, attestors = collected or (None, [], [])

    evidence = build_payload(
        project=project,
        project_source=proj["project_source"],
        collector=collector,
        results={"policy": policy, "admission_rules": rules, "attestors": attestors},
        summary=summarize(policy, rules, attestors, project=project, api_readable=collected is not None),
    )

    filename = f"gcp_binary_authorization_policy_{sanitize_for_filename(project or 'unknown')}.json"
    path = write_evidence(output_dir, filename, evidence)

    if not collector.ok:
        reason, code = collector.failure_report()
        report_failure(reason, code)
        return 1
    logger.info("Evidence saved to %s", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
