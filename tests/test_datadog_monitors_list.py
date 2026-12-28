"""datadog_monitors_list: drafts, muting, alert targets, notification rules and policies. No network, made-up data."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

import pytest

MONITORS = "GET /api/v1/monitor"
DOWNTIMES = "GET /api/v2/downtime"
RULES = "GET /api/v2/monitor/notification_rule"
POLICIES = "GET /api/v2/monitor/policy"
MUTE_FIELDS = ("monitors_by_mute_state", "muted_monitors", "monitors_muted_without_end")
RULE_FIELDS = ("monitors_by_alert_target", "monitors_without_alert_target", "total_notification_rules",
               "notification_rules_without_recipients")
POLICY_FIELDS = ("total_monitor_policies", "monitor_policies_by_type")
SOON = int((datetime.now(timezone.utc) + timedelta(days=2)).timestamp())
PAST = int((datetime.now(timezone.utc) - timedelta(days=2)).timestamp())


def days_ago(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()


def monitor(mid: int, message: str = "@slack-ops", tags: Any = (), options: Any = None, **extra: Any) -> Dict[str, Any]:
    return {"id": mid, "name": f"m{mid}", "type": "query alert", "query": "q", "message": message, "overall_state": "OK",
            "tags": list(tags), "options": options or {}, "multi": False, "draft_status": "published",
            "created": days_ago(400), "modified": days_ago(200), **extra}


def downtime(did: str, scope: str = "*", schedule: Any = None, **target: Any) -> Dict[str, Any]:
    return {"id": did, "type": "downtime", "attributes": {
        "status": "active", "scope": scope, "monitor_identifier": target,
        "schedule": schedule or {"start": "2026-12-01T00:00:00+00:00", "end": None}}}


def rule(name: str, match: Dict[str, Any], **who: Any) -> Dict[str, Any]:
    return {"id": f"id-{name}", "type": "monitor-notification-rule", "attributes": {"name": name, "filter": match, **who}}


def listed(items: List[Dict[str, Any]], total: Any = None) -> Dict[str, Any]:
    return {"data": items, "meta": {"page": {"total_filtered_count": len(items) if total is None else total}}}


def routes(monitors: List[Dict[str, Any]], downtimes: Any = None, rules: Any = None, policies: Any = None) -> Dict[str, Any]:
    return {MONITORS: monitors, DOWNTIMES: listed([]) if downtimes is None else downtimes,
            RULES: {"data": []} if rules is None else rules, POLICIES: {"data": []} if policies is None else policies}


def by_id(evidence: Dict[str, Any], field: str) -> Dict[int, Any]:
    return {m["id"]: m[field] for m in evidence["data"]}


def test_the_whole_summary(run_datadog, assert_summary_documented):
    policies = {"data": [
        {"id": "p1", "attributes": {"policy_type": "tag", "policy": {"tag_key": "team", "tag_key_required": True, "valid_tag_values": ["a"]}}},
        {"id": "p2", "attributes": {"policy_type": "downtime", "policy": {"max_duration_ms": 7_200_000}}}]}
    monitors = [monitor(1), monitor(2, "nobody", modified=days_ago(3)), monitor(3, draft_status="draft")]
    del monitors[0]["draft_status"]
    code, evidence, status, _ = run_datadog("monitors_list", routes(monitors, policies=policies))
    summary = evidence["summary"]

    assert (code, status, evidence["metadata"]) == (0, None, {"partial_failure": False, "api_failures": []})
    assert summary["monitors_by_draft_status"] == {"published": 1, "draft": 1, "unknown": 1}
    assert summary["monitors_by_alert_target"] == {"message": 2, "notification_rule": 0, "possible_rule": 0, "none": 1}
    assert summary["monitors_without_alert_target"] == ["m2"]
    assert summary["monitors_modified_last_90_days"] == 1
    assert (summary["total_monitor_policies"], summary["monitor_policies_by_type"]) == (2, {"tag": 1, "downtime": 1})
    assert evidence["monitor_policies"][1]["max_downtime_hours"] == 2
    assert_summary_documented("datadog/monitors_list", summary)


def test_downtimes_mute_by_id_by_tag_and_by_scope(run_datadog):
    until = {"start": "2026-12-01T00:00:00+00:00", "end": "2027-01-05T02:00:00+02:00"}
    recurring = {"recurrences": [], "current_downtime": {"start": "2026-12-28T00:00:00Z", "end": "2027-01-04T00:00:00Z"}}
    downtimes = listed([
        downtime("by-id", monitor_id=1), downtime("by-tag", schedule=until, monitor_tags=["team:a", "env:prod"]),
        downtime("scoped", scope="env:dev", monitor_id=3), downtime("again", schedule=recurring, monitor_id=5)])
    monitors = [monitor(1), monitor(2, tags=["team:a", "env:prod"]), monitor(3), monitor(4, tags=["team:a"]),
                monitor(5, tags=["team:a", "env:prod", "x:y"])]
    _, evidence, _, _ = run_datadog("monitors_list", routes(monitors, downtimes))
    summary = evidence["summary"]

    assert by_id(evidence, "mute_state") == {1: "muted", 2: "muted", 3: "scoped_downtime", 4: "not_muted", 5: "muted"}
    # Monitor 5 has two downtimes: the later end counts.
    assert by_id(evidence, "muted_until") == {
        1: "no_end", 2: "2027-01-05T00:00:00Z", 3: None, 4: None, 5: "2027-01-05T00:00:00Z"}
    assert summary["monitors_by_mute_state"] == {"muted": 3, "scoped_downtime": 1, "not_muted": 1}
    assert summary["monitors_muted_without_end"] == 1
    assert [m["id"] for m in summary["muted_monitors"]] == [1, 2, 5]


def test_a_downtime_on_every_monitor_mutes_them_all(run_datadog):
    _, evidence, _, _ = run_datadog("monitors_list", routes([monitor(1), monitor(2)], listed([downtime("all", monitor_tags=["*"])])))
    assert evidence["summary"]["monitors_by_mute_state"]["muted"] == 2


def test_older_v1_downtimes_count_and_expired_ones_do_not(run_datadog):
    monitors = [monitor(1, options={"silenced": {"*": None}}), monitor(2, options={"silenced": {"*": PAST}}),
                monitor(3, options={"silenced": {"host:a": SOON}}),
                monitor(4, matching_downtimes=[{"id": 9, "scope": ["*"], "end": SOON}])]
    _, evidence, _, sent = run_datadog("monitors_list", routes(monitors))
    assert by_id(evidence, "mute_state") == {1: "muted", 2: "not_muted", 3: "scoped_downtime", 4: "muted"}
    assert sent[0][1]["with_downtimes"] == "true"


def test_a_refused_downtime_read_is_a_named_gap_and_passes(run_datadog):
    monitors = [monitor(1, options={"silenced": {"*": None}}), monitor(2)]
    code, evidence, status, _ = run_datadog("monitors_list", routes(monitors, (403, {"errors": ["Forbidden"]})))

    assert (code, status, evidence["status"]) == (0, None, "success")
    assert evidence["metadata"]["not_readable"] == [
        {"operation": "Datadog list active downtimes", "status_code": 403, "permission": "monitors_downtime"}]
    assert evidence["metadata"]["api_failures"] == []
    assert evidence["summary"]["downtimes_read"] == "not_permitted"
    assert [evidence["summary"][f] for f in MUTE_FIELDS] == [None] * 3
    assert by_id(evidence, "mute_state") == {1: "muted", 2: None}  # 1 is muted by a v1 downtime; 2 isn't known
    assert evidence["downtimes"] is None
    assert evidence["summary"]["total_monitors"] == 2


@pytest.mark.parametrize("reply", [
    (401, {}), (500, {}), {"data": None}, listed([], total=3), listed([downtime("odd")]),
], ids=["unauthorized", "server-error", "no-list", "short-of-its-total", "no-monitor-named"])
def test_any_other_failed_downtime_read_fails_the_run(reply, run_datadog):
    code, evidence, status, sent = run_datadog("monitors_list", routes([monitor(1)], reply))
    assert (code, evidence["status"], status["code"]) == (1, "partial_failure", "partial_failure")
    assert sum(route == DOWNTIMES for route, _, _ in sent) == 1  # an empty page ends the walk
    assert evidence["summary"]["downtimes_read"] == "failed"
    assert [evidence["summary"][f] for f in MUTE_FIELDS] == [None] * 3
    assert by_id(evidence, "mute_state") == {1: None}
    assert evidence["summary"]["total_monitors"] == 1


def test_downtimes_are_read_to_the_total_the_api_reports(run_datadog):
    everything = [downtime(f"d{i}", monitor_id=i) for i in range(70)]

    def reply(params, _body):  # a server that caps the page below the limit asked for
        start = params["page[offset]"]
        return listed(everything[start:start + 30], total=70)

    _, evidence, _, sent = run_datadog("monitors_list", routes([monitor(i) for i in range(70)], reply))
    assert evidence["summary"]["monitors_by_mute_state"]["muted"] == 70
    assert [p["page[offset]"] for route, p, _ in sent if route == DOWNTIMES] == [0, 30, 60]


def test_a_later_downtime_page_that_fails_is_a_failure_even_when_it_is_a_403(run_datadog):
    def reply(params, _body):
        return (403, {}) if params["page[offset]"] else listed([downtime("d", monitor_id=1)], total=2)

    code, evidence, _, _ = run_datadog("monitors_list", routes([monitor(1), monitor(2)], reply))
    assert (code, evidence["summary"]["downtimes_read"]) == (1, "failed")
    assert by_id(evidence, "mute_state") == {1: "muted", 2: None}


TO_OPS = {"recipients": ["slack-ops"]}


@pytest.mark.parametrize("match, who, extra, target", [
    ({"tags": ["team:a"]}, TO_OPS, {}, "notification_rule"),
    ({"tags": ["team:a", "env:prod"]}, TO_OPS, {}, "none"),
    ({"tags": ["team:a", "env:prod"]}, TO_OPS, {"multi": True}, "possible_rule"),
    ({"scope": "team:a"}, TO_OPS, {}, "notification_rule"),
    ({"scope": "team:a AND app:web"}, TO_OPS, {}, "notification_rule"),
    ({"scope": "team:*"}, TO_OPS, {}, "notification_rule"),
    ({"scope": "env:*"}, TO_OPS, {}, "none"),
    ({"scope": "team:a AND NOT app:web"}, TO_OPS, {}, "possible_rule"),
    ({"scope": "team:(a OR b)"}, TO_OPS, {}, "possible_rule"),
    ({"tags": ["team:a"]}, {}, {}, "none"),
    ({"tags": ["team:a"]}, {"conditional_recipients": {"conditions": [{"scope": "env:x", "recipients": ["r"]}]}}, {}, "possible_rule"),
    ({"tags": ["team:a"]}, {"conditional_recipients": {"conditions": [], "fallback_recipients": ["r"]}}, {}, "notification_rule"),
    ({"tags": ["team:a"]}, {"dynamic_recipients": {"type": "team", "fallback_recipients": []}}, {}, "possible_rule"),
])
def test_a_monitor_that_names_nobody_can_be_covered_by_a_rule(match, who, extra, target, run_datadog):
    quiet = monitor(1, "nobody", tags=["team:a", "app:web"], **extra)
    _, evidence, _, _ = run_datadog("monitors_list", routes([quiet], rules={"data": [rule("r", match, **who)]}))
    assert by_id(evidence, "alert_target") == {1: target}
    assert by_id(evidence, "matching_notification_rules") == {1: ["r"] if target == "notification_rule" else []}
    assert evidence["summary"]["monitors_without_alert_target"] == (["m1"] if target == "none" else [])
    assert evidence["summary"]["notification_rules_without_recipients"] == ([] if who else ["r"])


def test_an_escalation_message_counts_as_a_target(run_datadog):
    quiet = monitor(1, "nobody", options={"escalation_message": "still down @pagerduty-ops"})
    _, evidence, _, _ = run_datadog("monitors_list", routes([quiet]))
    assert by_id(evidence, "escalation_targets") == {1: ["pagerduty-ops"]}
    assert by_id(evidence, "alert_target") == {1: "message"}


@pytest.mark.parametrize("reply", [(403, {}), (500, {}), {"data": None}], ids=["refused", "server-error", "no-list"])
def test_unread_rules_or_policies_are_null_and_fail_the_run(reply, run_datadog):
    monitors = [monitor(1), monitor(2, "nobody")]
    code, evidence, _, _ = run_datadog("monitors_list", routes(monitors, rules=reply))
    assert (code, evidence["status"]) == (1, "partial_failure")
    assert [evidence["summary"][f] for f in RULE_FIELDS] == [None] * 4
    assert by_id(evidence, "alert_target") == {1: "message", 2: None}  # never "none"
    assert evidence["summary"]["monitors_by_mute_state"]["not_muted"] == 2

    code, evidence, _, _ = run_datadog("monitors_list", routes(monitors, policies=reply))
    assert (code, evidence["monitor_policies"]) == (1, None)
    assert [evidence["summary"][f] for f in POLICY_FIELDS] == [None] * 2
    assert evidence["summary"]["total_notification_rules"] == 0


def test_a_rule_read_twice_counts_once(run_datadog):
    first = [rule(f"r{i}", {"tags": ["a:b"]}, **TO_OPS) for i in range(100)]
    pages = {0: first, 1: [first[-1]]}
    _, evidence, _, _ = run_datadog("monitors_list", routes([monitor(1)], rules=lambda p, _b: {"data": pages[p["page"]]}))
    assert evidence["summary"]["total_notification_rules"] == 100


def test_a_monitor_without_a_modified_date_makes_the_count_unknown(run_datadog):
    _, evidence, _, _ = run_datadog("monitors_list", routes([monitor(1), monitor(2, modified=None)]))
    assert evidence["summary"]["monitors_modified_last_90_days"] is None


def test_the_fields_that_were_there_did_not_change(run_datadog):
    options = {"thresholds": {"critical": 9}, "notify_no_data": True, "no_data_timeframe": 10}
    _, evidence, _, _ = run_datadog("monitors_list", routes([monitor(1, tags=["a:b"], options=options)]))
    before = {"id": 1, "name": "m1", "type": "query alert", "overall_state": "OK", "query": "q", "message": "@slack-ops",
              "notification_targets": ["slack-ops"], "tags": ["a:b"], **options}
    assert {k: evidence["data"][0][k] for k in before} == before
    assert {k: evidence["summary"][k] for k in ("total_monitors", "monitors_by_status", "monitors_by_type",
                                               "monitors_in_alert_count")} == {
        "total_monitors": 1, "monitors_by_status": {"OK": 1}, "monitors_by_type": {"query alert": 1},
        "monitors_in_alert_count": 0}
