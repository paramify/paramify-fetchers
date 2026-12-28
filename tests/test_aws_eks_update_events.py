"""aws_eks_update_events carries EKS change history out of CloudTrail before it expires.

CloudTrail event history holds 90 days, so an audit covering a year can only be
proved from evidence captured along the way. The test holds the fetcher to what
makes that evidence usable: the fields the claim needs are dug out of the
CloudTrailEvent JSON string rather than the envelope; a truncated page walk
fails the run instead of passing off a partial window as a quiet one; the source
IP address is never stored, only whether the call came from an AWS service; and
the principal is a role and session name, not an ARN carrying the account.
"""
from __future__ import annotations

import json
import shutil

import pytest

from tests.aws_cli_fake import IDENTITY_RULE, run_fetcher

pytestmark = [pytest.mark.shell_only, pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("jq")), reason="requires bash and jq"
)]

FETCHER = "eks_update_events"
EVENT_NAMES = ["UpdateClusterVersion", "UpdateNodegroupVersion", "UpdateNodegroupConfig",
               "CreateAddon", "UpdateAddon", "DeleteAddon"]


def _event(name, *, event_id="e-1", when="2026-11-02T03:04:05Z", params=None,
           identity=None, source_ip="203.0.113.10"):
    detail = {
        "eventID": event_id,
        "eventTime": when,
        "eventName": name,
        "sourceIPAddress": source_ip,
        "userIdentity": identity if identity is not None else {
            "type": "AssumedRole",
            "arn": "arn:aws:sts::111122223333:assumed-role/platform-deploy/ci-run-9931",
            "sessionContext": {"sessionIssuer": {"userName": "platform-deploy"}},
        },
        "requestParameters": params or {},
    }
    return {"EventId": event_id, "EventName": name, "EventTime": when,
            "CloudTrailEvent": json.dumps(detail)}


def _rules(by_name=None, *, errors=(), pages=None):
    """pages: {event_name: [ {Events, NextToken?}, ... ]} to drive the page walk."""
    by_name = by_name or {}
    rules = [IDENTITY_RULE, *errors]
    for name in EVENT_NAMES:
        if pages and name in pages:
            first, *rest = pages[name]
            for i, page in enumerate(rest):
                rules.append({"match": [f"AttributeValue={name}", f"--starting-token tok{i}"], "body": page})
            rules.append({"match": [f"AttributeValue={name}"], "body": first})
        else:
            rules.append({"match": [f"AttributeValue={name}"], "body": {"Events": by_name.get(name, [])}})
    return rules


def test_the_fields_the_claim_needs_come_out_of_the_cloudtrail_event_string(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules({"UpdateClusterVersion": [
        _event("UpdateClusterVersion", event_id="e-cluster",
               params={"name": "platform-prod", "version": "1.31"})]}))
    assert run.proc.returncode == 0, run.proc.stderr
    (row,) = run.evidence["results"]
    assert row == {
        "event_id": "e-cluster", "event_time": "2026-11-02T03:04:05Z",
        "event_name": "UpdateClusterVersion", "cluster": "platform-prod",
        "nodegroup": None, "addon": None, "requested_version": "1.31",
        "requested_release_version": None,
        "principal": "platform-deploy/ci-run-9931", "principal_type": "AssumedRole",
        "source_ip_type": "public",
    }
    assert run.summary["events"] == 1 and run.summary["clusters"] == 1
    assert run.summary["events_by_name"]["UpdateClusterVersion"] == 1
    assert run.summary["events_by_name"]["DeleteAddon"] == 0


def test_no_source_address_reaches_the_output(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules({"UpdateAddon": [
        _event("UpdateAddon", source_ip="198.51.100.77",
               params={"clusterName": "c1", "addonName": "vpc-cni", "addonVersion": "v1.19.2-eksbuild.1"})]}))
    assert run.proc.returncode == 0, run.proc.stderr
    assert "198.51.100.77" not in json.dumps(run.evidence)
    assert run.evidence["results"][0]["source_ip_type"] == "public"


def test_an_aws_service_principal_is_marked_internal(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules({"UpdateNodegroupConfig": [
        _event("UpdateNodegroupConfig", source_ip="eks.amazonaws.com",
               params={"clusterName": "c1", "nodegroupName": "ng-a"})]}))
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.evidence["results"][0]["source_ip_type"] == "aws-internal"


def test_a_nodegroup_version_change_records_both_versions(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules({"UpdateNodegroupVersion": [
        _event("UpdateNodegroupVersion",
               params={"clusterName": "c1", "nodegroupName": "ng-a",
                       "version": "1.31", "releaseVersion": "1.31.0-20261101"})]}))
    assert run.proc.returncode == 0, run.proc.stderr
    (row,) = run.evidence["results"]
    assert row["nodegroup"] == "ng-a"
    assert row["requested_version"] == "1.31"
    assert row["requested_release_version"] == "1.31.0-20261101"


def test_an_iam_user_principal_is_its_user_name(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules({"CreateAddon": [
        _event("CreateAddon", identity={"type": "IAMUser", "userName": "break-glass",
                                        "arn": "arn:aws:iam::111122223333:user/break-glass"},
               params={"clusterName": "c1", "addonName": "coredns"})]}))
    assert run.proc.returncode == 0, run.proc.stderr
    (row,) = run.evidence["results"]
    assert row["principal"] == "break-glass" and row["principal_type"] == "IAMUser"
    assert "111122223333" not in row["principal"]


def test_every_event_name_is_looked_up_and_counted_even_at_zero(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules())
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.evidence["results"] == []
    assert set(run.summary["events_by_name"]) == set(EVENT_NAMES)
    assert set(run.summary["events_by_name"].values()) == {0}
    for name in EVENT_NAMES:
        assert run.called(f"AttributeValue={name}"), name


def test_events_come_back_newest_first(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules({"UpdateAddon": [
        _event("UpdateAddon", event_id="old", when="2026-10-01T00:00:00Z", params={"clusterName": "c1"}),
        _event("UpdateAddon", event_id="new", when="2026-11-20T00:00:00Z", params={"clusterName": "c1"}),
    ]}))
    assert run.proc.returncode == 0, run.proc.stderr
    assert [r["event_id"] for r in run.evidence["results"]] == ["new", "old"]


def test_the_page_walk_follows_next_token(tmp_path):
    pages = {"UpdateAddon": [
        {"Events": [_event("UpdateAddon", event_id="p1", params={"clusterName": "c1"})], "NextToken": "tok0"},
        {"Events": [_event("UpdateAddon", event_id="p2", params={"clusterName": "c1"})]},
    ]}
    run = run_fetcher(FETCHER, tmp_path, _rules(pages=pages))
    assert run.proc.returncode == 0, run.proc.stderr
    assert {r["event_id"] for r in run.evidence["results"]} == {"p1", "p2"}
    assert run.called("--starting-token tok0")


def test_hitting_the_page_cap_fails_the_run_rather_than_passing_a_partial_window(tmp_path):
    """A truncated window and a quiet one look identical downstream; only this keeps them apart."""
    pages = {"UpdateAddon": [
        {"Events": [_event("UpdateAddon", event_id="p1", params={"clusterName": "c1"})], "NextToken": "tok0"},
        {"Events": [_event("UpdateAddon", event_id="p2", params={"clusterName": "c1"})], "NextToken": "tok1"},
    ]}
    run = run_fetcher(FETCHER, tmp_path, _rules(pages=pages), env={"EKS_EVENTS_MAX_PAGES": "1"})
    assert run.proc.returncode == 1
    assert run.summary["truncated_event_names"] == ["UpdateAddon"]
    assert run.metadata["partial_failure"] is True
    assert "page cap" in run.status["error"]
    assert run.status["code"] in {"partial_failure", "internal_error"}


def test_the_cluster_filter_drops_other_clusters_and_counts_them(tmp_path):
    run = run_fetcher(
        FETCHER, tmp_path,
        _rules({"UpdateAddon": [
            _event("UpdateAddon", event_id="keep", params={"clusterName": "platform-prod"}),
            _event("UpdateAddon", event_id="drop", params={"clusterName": "sandbox"})]}),
        env={"EKS_EVENTS_CLUSTER_NAMES": "platform-prod"})
    assert run.proc.returncode == 0, run.proc.stderr
    assert [r["event_id"] for r in run.evidence["results"]] == ["keep"]
    assert run.summary["filtered_out"] == 1 and run.summary["events"] == 1
    assert run.metadata["cluster_names"] == ["platform-prod"]


def test_a_denied_lookup_fails_the_run_and_keeps_the_other_event_names(tmp_path):
    denied = ("An error occurred (AccessDeniedException) when calling the LookupEvents operation: "
              "not authorized to perform: cloudtrail:LookupEvents")
    rules = _rules({"UpdateAddon": [_event("UpdateAddon", event_id="kept", params={"clusterName": "c1"})]},
                   errors=[{"match": ["AttributeValue=UpdateClusterVersion"], "error": denied}])
    run = run_fetcher(FETCHER, tmp_path, rules)
    assert run.proc.returncode == 1
    assert [r["event_id"] for r in run.evidence["results"]] == ["kept"]
    assert run.metadata["api_failures"][0]["operation"] == "cloudtrail:LookupEvents"
    assert run.status["code"] == "not_authorized"


def test_a_window_past_cloudtrail_retention_is_bad_config(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, [IDENTITY_RULE],
                      env={"EKS_EVENTS_LOOKBACK_DAYS": "365"}, expect_evidence=False)
    assert run.proc.returncode == 1
    assert run.status["code"] == "bad_config"
    assert "90" in run.status["error"]


def test_the_window_is_recorded_so_overlapping_runs_can_be_deduplicated(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules(), env={"EKS_EVENTS_LOOKBACK_DAYS": "7"})
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.summary["lookback_days"] == 7
    assert run.summary["window_start"] < run.summary["window_end"]
    assert run.metadata["window_start"] == run.summary["window_start"]
    assert run.called(f"--start-time {run.summary['window_start']}")


def test_summary_fields_match_the_instructions(tmp_path, assert_summary_documented):
    run = run_fetcher(FETCHER, tmp_path, _rules({
        "UpdateClusterVersion": [_event("UpdateClusterVersion", params={"name": "c1", "version": "1.31"})],
        "UpdateAddon": [_event("UpdateAddon", event_id="e-2", params={"clusterName": "c1", "addonName": "coredns"})],
    }))
    assert_summary_documented("aws/eks_update_events", run.summary)
