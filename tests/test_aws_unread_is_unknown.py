"""When a call fails, the evidence says null or UNKNOWN for what it would have answered, never "no"."""
from __future__ import annotations

import pytest

from tests import aws_parity


@pytest.mark.parametrize("fetcher, case, read, expected", [
    ("iam_mfa_status", "summary_denied", lambda r: r["root_account"], {"RootMFAEnabled": None, "RootHardwareMFA": None}),
    ("iam_mfa_status", "virtual_denied", lambda r: r["root_account"], {"RootMFAEnabled": True, "RootHardwareMFA": None}),
    ("ebs_snapshot_status", "snapshots_denied", lambda r: {(v["HasSnapshot"], v["Snapshots"]) for v in r}, {(None, None)}),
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
