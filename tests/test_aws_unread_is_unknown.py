"""When a call fails, the evidence says null or UNKNOWN for what it would have answered, never "no"."""
from __future__ import annotations

import pytest

from tests import aws_parity
from tests.aws_fake import on


@pytest.mark.parametrize("fetcher, case, read, expected", [
    ("iam_mfa_status", "summary_denied", lambda r: r["root_account"], {"RootMFAEnabled": None, "RootHardwareMFA": None}),
    ("iam_mfa_status", "virtual_denied", lambda r: r["root_account"], {"RootMFAEnabled": True, "RootHardwareMFA": None}),
    ("ebs_snapshot_status", "snapshots_denied", lambda r: {(v["HasSnapshot"], v["Snapshots"]) for v in r}, {(None, None)}),
    ("ebs_snapshot_status", "volumes_denied", lambda r: r, None),
    ("ebs_snapshot_status", "public_denied", lambda r: {s["Public"] for v in r for s in v["Snapshots"]}, {None}),
    ("redshift_encryption_status", "denied", lambda r: {r["clusters"], *r["summary"].values()}, {None}),
    ("redshift_encryption_status", "parameters_second_page_fails", lambda r: {c["require_ssl"] for c in r["clusters"]}, {None}),
    ("cloudtrail_configuration", "list_denied",
     lambda r: [r["summary"][k] for k in ("health_status", "issues", "trail_count", "enabled_trails")], ["UNKNOWN", ["trails_not_read"], None, None]),
    ("cloudtrail_configuration", "everything_denied",
     lambda r: [r["summary"][k] for k in ("health_status", "issues", "enabled_trails")], ["UNKNOWN", ["trails_not_read"], None]),
    ("apigateway_tls_enforcement", "one_stage_list_denied", lambda r: None in [a["stages"] for a in r["rest_apis"]], True),
    ("apigateway_tls_enforcement", "everything_fails", lambda r: r, {"rest_apis": None, "custom_domain_names": None}),
    ("detect_new_aws_resource", "lists_denied", lambda r: {
        value for checks in r["validation_results"]["rule_checks"].values() for value in checks.values()} | {
        check["status"] for check in r["validation_results"]["interval_checks"].values()}, {"UNKNOWN"}),
    ("iam_users_groups", "lists_denied", lambda r: r, {"users": None, "groups": None}),
    ("iam_policies", "list_denied", lambda r: r, None),
    ("iam_policies", "details_denied", lambda r: [[p[k] for k in (
        "PolicyName", "PolicyDocument", "AttachedGroups", "AttachedUsers", "AttachedRoles", "BoundaryUsers", "BoundaryRoles")] for p in r],
     [["a", *[None] * 6]]),
    ("iam_mfa_status", "users_denied", lambda r: r["users"], None),
    ("secrets_manager_rotation", "list_denied", lambda r: r, None),
    ("kms_key_rotation", "list_denied", lambda r: [r["kms_keys"]["object"], *r["summary"].values()], [None] * 6),
    ("ec2_instance_inventory", "instances_denied", lambda r: [r["instances"], *r["summary"].values()], [None] * 4),
    ("shield_dos_protection", "protections_denied", lambda r: [r["subscription_active"], r["protections"]], [True, None]),
    ("shield_dos_protection", "state_denied", lambda r: [r["subscription_active"], r["protections"]], [None, None]),
    ("cloudformation_drift", "list_denied", lambda r: r, None),
    ("codepipeline_config", "list_denied", lambda r: r, None),
    ("codepipeline_config", "one_pipeline_denied", lambda r: {p["name"]: p["stages"] is None and p["encryption"] is None for p in r},
     {"app": False, "web": True}),
    ("codebuild_pipeline_config", "list_denied", lambda r: r, None),
    ("codebuild_pipeline_config", "batch_denied", lambda r: [(p["name"], p["source"], p["logsConfig"]) for p in r],
     [("full", None, None), ("off", None, None)]),
    ("codebuild_pipeline_config", "project_gone", lambda r: [(p["name"], p["arn"] is None) for p in r], [("gone", True), ("full", False)]),
    ("opensearch_encryption_status", "list_denied", lambda r: r, None),
    ("opensearch_encryption_status", "both_batches_denied", lambda r: [d["encryption_at_rest"] for d in r], [None] * 7),
    ("opensearch_encryption_status", "domain_not_answered", lambda r: [(d["name"], d["enforce_https"]) for d in r],
     [("here", False), ("gone", None)]),
    ("network_firewall_rules", "list_denied", lambda r: r, None),
    ("network_firewall_rules", "one_firewall_and_one_policy_denied",
     lambda r: {f["FirewallName"]: [f["VpcId"], f["FirewallPolicy"]] for f in r if f["FirewallName"] != "good"},
     {"denied": [None, None], "no-policy": ["vpc-1", None]}),
    ("s3_encryption_status", "list_denied", lambda r: [r["storage_inventory"]["object"], *r["summary"].values()], [None] * 4),
    ("eks_least_privilege", "list_denied", lambda r: r, None),
    ("eks_least_privilege", "cluster_denied", lambda r: r[0]["loggingConfig"], None),
    ("eks_least_privilege", "pods_and_addons_denied", lambda r: [r[0]["podIdentities"], r[0]["addons"]], [None, None]),
])
def test_what_was_not_read_is_not_a_no(tmp_path, fetcher, case, read, expected):
    run = aws_parity.run_python(fetcher, aws_parity.cases(fetcher)[case], tmp_path)
    (evidence,) = run["files"].values()
    assert run["exit"] == 1
    assert read(evidence["results"]) == expected


def test_an_api_without_a_stage_list_is_kept(tmp_path):
    run = aws_parity.run_python(
        "apigateway_tls_enforcement", aws_parity.cases("apigateway_tls_enforcement")["stage_list_absent"], tmp_path)
    (evidence,) = run["files"].values()
    assert [(a["id"], len(a["stages"])) for a in evidence["results"]["rest_apis"]] == [("a", 0), ("b", 1)]


@pytest.mark.parametrize("case, expected", [("list_denied", [None, None, None]), ("cluster_denied", [2, None, 1])])
def test_the_eks_counts_are_null_when_a_cluster_was_not_read(tmp_path, case, expected):
    run = aws_parity.run_python("eks_least_privilege", aws_parity.cases("eks_least_privilege")[case], tmp_path)
    (evidence,) = run["files"].values()
    assert (run["exit"], list(evidence["summary"]["clusters"].values())) == (1, expected)


@pytest.mark.parametrize("rules, expected", [
    (on("config", "describe_config_rules", {"ConfigRules": []}), {"ComplianceByConfigRules": []}),
    (on("config", "describe_config_rules", error="AccessDeniedException"), None),
    (on("config", "describe_config_rules", error="ThrottlingException"), None)])
def test_a_config_rule_that_was_not_read_is_not_an_absent_one(tmp_path, rules, expected):
    run = aws_parity.run_python("kms_key_rotation", aws_parity.case(
        rules,
        on("kms", "describe_custom_key_stores", {"CustomKeyStores": []}), on("kms", "list_keys", {"Keys": []})), tmp_path)
    (evidence,) = run["files"].values()
    assert (run["exit"], evidence["results"]["config_rule"]) == (0, expected)
