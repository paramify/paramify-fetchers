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

import pytest

pytest.importorskip("boto3")

from tests import aws_parity  # noqa: E402
from tests.aws_fake import on  # noqa: E402

FETCHER = "eks_update_events"
EVENT_NAMES = ["UpdateClusterVersion", "UpdateNodegroupVersion", "UpdateNodegroupConfig",
               "CreateAddon", "UpdateAddon", "DeleteAddon"]


def _run(tmp_path, rules, **env):
    tmp_path.mkdir(exist_ok=True)
    run = aws_parity.run_python(FETCHER, aws_parity.case(*rules, env=env), tmp_path)
    assert run["unexpected"] == []
    # A run that stops before it collects anything writes no evidence.
    return run | {"evidence": next(iter(run["files"].values()), None)}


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
    """pages: {event_name: [[event, ...], ...]} to drive the page walk."""
    pages = {name: [events] for name, events in (by_name or {}).items()} | (pages or {})
    return [*errors, *(on("cloudtrail", "lookup_events", *({"Events": page} for page in pages.get(name, [[]])), when=_asking(name))
                       for name in EVENT_NAMES)]


def _asking(name):
    return {"LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": name}]}


def _full_page(prefix):
    """50 events, the most that one page holds."""
    return [_event("UpdateAddon", event_id=f"{prefix}-{i}", params={"clusterName": "c1"}) for i in range(50)]


def test_the_fields_the_claim_needs_come_out_of_the_cloudtrail_event_string(tmp_path):
    run = _run(tmp_path, _rules({"UpdateClusterVersion": [
        _event("UpdateClusterVersion", event_id="e-cluster",
               params={"name": "platform-prod", "version": "1.31"})]}))
    assert run["exit"] == 0, run["stderr"]
    (row,) = run["evidence"]["results"]
    assert row == {
        "event_id": "e-cluster", "event_time": "2026-11-02T03:04:05Z",
        "event_name": "UpdateClusterVersion", "cluster": "platform-prod",
        "nodegroup": None, "addon": None, "requested_version": "1.31",
        "requested_release_version": None,
        "principal": "platform-deploy/ci-run-9931", "principal_type": "AssumedRole",
        "source_ip_type": "public",
    }
    assert run["evidence"]["summary"]["events"] == 1 and run["evidence"]["summary"]["clusters"] == 1
    assert run["evidence"]["summary"]["events_by_name"]["UpdateClusterVersion"] == 1
    assert run["evidence"]["summary"]["events_by_name"]["DeleteAddon"] == 0


def test_no_source_address_reaches_the_output(tmp_path):
    run = _run(tmp_path, _rules({"UpdateAddon": [
        _event("UpdateAddon", source_ip="198.51.100.77",
               params={"clusterName": "c1", "addonName": "vpc-cni", "addonVersion": "v1.19.2-eksbuild.1"})]}))
    assert run["exit"] == 0, run["stderr"]
    assert "198.51.100.77" not in json.dumps(run["evidence"])
    assert run["evidence"]["results"][0]["source_ip_type"] == "public"


def test_an_aws_service_principal_is_marked_internal(tmp_path):
    run = _run(tmp_path, _rules({"UpdateNodegroupConfig": [
        _event("UpdateNodegroupConfig", source_ip="eks.amazonaws.com",
               params={"clusterName": "c1", "nodegroupName": "ng-a"})]}))
    assert run["exit"] == 0, run["stderr"]
    assert run["evidence"]["results"][0]["source_ip_type"] == "aws-internal"


def test_a_nodegroup_version_change_records_both_versions(tmp_path):
    run = _run(tmp_path, _rules({"UpdateNodegroupVersion": [
        _event("UpdateNodegroupVersion",
               params={"clusterName": "c1", "nodegroupName": "ng-a",
                       "version": "1.31", "releaseVersion": "1.31.0-20261101"})]}))
    assert run["exit"] == 0, run["stderr"]
    (row,) = run["evidence"]["results"]
    assert row["nodegroup"] == "ng-a"
    assert row["requested_version"] == "1.31"
    assert row["requested_release_version"] == "1.31.0-20261101"


def test_an_iam_user_principal_is_its_user_name(tmp_path):
    run = _run(tmp_path, _rules({"CreateAddon": [
        _event("CreateAddon", identity={"type": "IAMUser", "userName": "break-glass",
                                        "arn": "arn:aws:iam::111122223333:user/break-glass"},
               params={"clusterName": "c1", "addonName": "coredns"})]}))
    assert run["exit"] == 0, run["stderr"]
    (row,) = run["evidence"]["results"]
    assert row["principal"] == "break-glass" and row["principal_type"] == "IAMUser"
    assert "111122223333" not in row["principal"]


def test_every_event_name_is_looked_up_and_counted_even_at_zero(tmp_path):
    run = _run(tmp_path, _rules())
    assert run["exit"] == 0, run["stderr"]
    assert run["evidence"]["results"] == []
    assert set(run["evidence"]["summary"]["events_by_name"]) == set(EVENT_NAMES)
    assert set(run["evidence"]["summary"]["events_by_name"].values()) == {0}
    asked = [r[3]["LookupAttributes"] for r in run["requests"] if r[1] == "lookup_events"]
    for name in EVENT_NAMES:
        assert _asking(name)["LookupAttributes"] in asked, name


def test_events_come_back_newest_first(tmp_path):
    run = _run(tmp_path, _rules({"UpdateAddon": [
        _event("UpdateAddon", event_id="old", when="2026-10-01T00:00:00Z", params={"clusterName": "c1"}),
        _event("UpdateAddon", event_id="new", when="2026-11-20T00:00:00Z", params={"clusterName": "c1"}),
    ]}))
    assert run["exit"] == 0, run["stderr"]
    assert [r["event_id"] for r in run["evidence"]["results"]] == ["new", "old"]


def test_the_page_walk_follows_next_token(tmp_path):
    pages = {"UpdateAddon": [_full_page("p1"), _full_page("p2")]}
    run = _run(tmp_path, _rules(pages=pages))
    assert run["exit"] == 0, run["stderr"]
    # The second page can only be reached with the token of the first.
    assert {r["event_id"] for r in run["evidence"]["results"]} == {f"{p}-{i}" for p in ("p1", "p2") for i in range(50)}


def test_hitting_the_page_cap_fails_the_run_rather_than_passing_a_partial_window(tmp_path):
    """A truncated window and a quiet one look identical downstream; only this keeps them apart."""
    pages = {"UpdateAddon": [_full_page("p1"), _full_page("p2"), _full_page("p3")]}
    run = _run(tmp_path, _rules(pages=pages), EKS_EVENTS_MAX_PAGES="1")
    assert run["exit"] == 1
    assert run["evidence"]["summary"]["truncated_event_names"] == ["UpdateAddon"]
    assert run["evidence"]["metadata"]["partial_failure"] is True
    assert "page cap" in run["failure"]["error"]
    assert run["failure"]["code"] in {"partial_failure", "internal_error"}


def test_the_cluster_filter_drops_other_clusters_and_counts_them(tmp_path):
    run = _run(
        tmp_path,
        _rules({"UpdateAddon": [
            _event("UpdateAddon", event_id="keep", params={"clusterName": "platform-prod"}),
            _event("UpdateAddon", event_id="drop", params={"clusterName": "sandbox"})]}),
        EKS_EVENTS_CLUSTER_NAMES="platform-prod")
    assert run["exit"] == 0, run["stderr"]
    assert [r["event_id"] for r in run["evidence"]["results"]] == ["keep"]
    assert run["evidence"]["summary"]["filtered_out"] == 1 and run["evidence"]["summary"]["events"] == 1
    assert run["evidence"]["metadata"]["cluster_names"] == ["platform-prod"]


def test_a_denied_lookup_fails_the_run_and_keeps_the_other_event_names(tmp_path):
    denied = on("cloudtrail", "lookup_events", when=_asking("UpdateClusterVersion"), error="AccessDeniedException",
                message="not authorized to perform: cloudtrail:LookupEvents")
    rules = _rules({"UpdateAddon": [_event("UpdateAddon", event_id="kept", params={"clusterName": "c1"})]},
                   errors=[denied])
    run = _run(tmp_path, rules)
    assert run["exit"] == 1
    assert [r["event_id"] for r in run["evidence"]["results"]] == ["kept"]
    assert run["evidence"]["metadata"]["api_failures"][0]["operation"] == "cloudtrail:LookupEvents"
    assert run["failure"]["code"] == "not_authorized"


def test_a_window_past_cloudtrail_retention_is_bad_config(tmp_path):
    run = _run(tmp_path, [],
                      EKS_EVENTS_LOOKBACK_DAYS="365")
    assert run["exit"] == 1
    assert run["failure"]["code"] == "bad_config"
    assert "90" in run["failure"]["error"]


def test_a_window_written_as_08_is_eight_days(tmp_path):
    """The bash stopped its own arithmetic on 08 and 09: a leading 0 means octal there."""
    run = _run(tmp_path, _rules(), EKS_EVENTS_LOOKBACK_DAYS="08")
    assert run["exit"] == 0, run["stderr"]
    assert run["evidence"]["summary"]["window_start"] == "2026-11-23T12:00:00Z"


def test_the_window_is_recorded_so_overlapping_runs_can_be_deduplicated(tmp_path):
    run = _run(tmp_path, _rules(), EKS_EVENTS_LOOKBACK_DAYS="7")
    assert run["exit"] == 0, run["stderr"]
    assert run["evidence"]["summary"]["lookback_days"] == 7
    assert run["evidence"]["summary"]["window_start"] < run["evidence"]["summary"]["window_end"]
    assert run["evidence"]["metadata"]["window_start"] == run["evidence"]["summary"]["window_start"]
    assert {r[3]["StartTime"] for r in run["requests"] if r[1] == "lookup_events"} == {run["evidence"]["summary"]["window_start"]}


def test_summary_fields_match_the_instructions(tmp_path, assert_summary_documented):
    run = _run(tmp_path, _rules({
        "UpdateClusterVersion": [_event("UpdateClusterVersion", params={"name": "c1", "version": "1.31"})],
        "UpdateAddon": [_event("UpdateAddon", event_id="e-2", params={"clusterName": "c1", "addonName": "coredns"})],
    }))
    assert_summary_documented("aws/eks_update_events", run["evidence"]["summary"])
