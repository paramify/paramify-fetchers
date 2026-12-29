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


def monitor(mid: Any, message: str = "@slack-ops", tags: Any = (), options: Any = None, **extra: Any) -> Dict[str, Any]:
    return {"id": mid, "name": f"m{mid}", "type": "query alert", "query": "q", "message": message, "overall_state": "OK",
            "tags": None if tags is None else list(tags), "options": options or {}, "multi": False, "draft_status": "published",
            "created": days_ago(400), "modified": days_ago(200), **extra}


def downtime(did: str, scope: str = "*", schedule: Any = None, **target: Any) -> Dict[str, Any]:
    return {"id": did, "type": "downtime", "attributes": {
        "status": "active", "scope": scope, "monitor_identifier": target,
        "schedule": schedule or {"start": "2026-12-01T00:00:00+00:00", "end": None}}}


def rule(name: str, match: Dict[str, Any], **who: Any) -> Dict[str, Any]:
    return {"id": f"id-{name}", "type": "monitor-notification-rule", "attributes": {"name": name, "filter": match, **who}}


def listed(items: List[Dict[str, Any]], total: Any = None) -> Dict[str, Any]:
    return {"data": items, "meta": {"page": {"total_filtered_count": len(items) if total is None else total}}}


def monitor_page(monitors: List[Dict[str, Any]], params: Dict[str, Any]) -> List[Dict[str, Any]]:
    """A page as Datadog documents it: by page number, or the monitors after `id_offset` in the order of their ids."""
    if "page" in params:
        return monitors[params["page"] * params["page_size"]:][:params["page_size"]]
    return sorted((m for m in monitors if m["id"] > params["id_offset"]), key=lambda m: m["id"])[:params["page_size"]]


def routes(monitors: Any, downtimes: Any = None, rules: Any = None, policies: Any = None) -> Dict[str, Any]:
    """`monitors` is the organization's list, or a function that answers in its place."""
    return {MONITORS: monitors if callable(monitors) else lambda params, _body: monitor_page(monitors, params), DOWNTIMES: listed([]) if downtimes is None else downtimes,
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
    assert summary["monitors_by_alert_target"] == {"message": 2, "notification_rule": 0, "possible_rule": 0,
                                                   "escalation_only": 0, "none": 1}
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
    listed([downtime("odd", monitor_id="1")]), listed([downtime("odd", monitor_tags="team:a")]),
], ids=["unauthorized", "server-error", "no-list", "short-of-its-total", "no-monitor-named", "id-as-text", "tags-as-text"])
def test_any_other_failed_downtime_read_fails_the_run(reply, run_datadog):
    code, evidence, status, sent = run_datadog("monitors_list", routes([monitor(1)], reply))
    assert (code, evidence["status"], status["code"]) == (1, "partial_failure", "partial_failure")
    assert sum(route == DOWNTIMES for route, _, _ in sent) == 1  # an empty page ends the walk
    assert evidence["summary"]["downtimes_read"] == "failed"
    assert [evidence["summary"][f] for f in MUTE_FIELDS] == [None] * 3
    assert by_id(evidence, "mute_state") == {1: None}
    assert evidence["summary"]["total_monitors"] == 1


def test_downtimes_are_read_to_the_total_the_api_reports(run_datadog):
    everything = [downtime(f"d{i}", monitor_id=i) for i in range(1, 71)]

    def reply(params, _body):  # a server that caps the page below the limit asked for
        start = params["page[offset]"]
        return listed(everything[start:start + 30], total=70)

    _, evidence, _, sent = run_datadog("monitors_list", routes([monitor(i) for i in range(1, 71)], reply))
    assert evidence["summary"]["monitors_by_mute_state"]["muted"] == 70
    # Three pages, and then the same three again to see that the list held still.
    assert [p["page[offset]"] for route, p, _ in sent if route == DOWNTIMES] == [0, 30, 60] * 2
    assert {p["current_only"] for route, p, _ in sent if route == DOWNTIMES} == {"true"}


def test_a_later_downtime_page_that_fails_is_a_failure_even_when_it_is_a_403(run_datadog):
    def reply(params, _body):
        return (403, {}) if params["page[offset]"] else listed([downtime("d", monitor_id=1)], total=2)

    code, evidence, _, sent = run_datadog("monitors_list", routes([monitor(1), monitor(2)], reply))
    assert (code, evidence["summary"]["downtimes_read"]) == (1, "failed")
    assert sum(route == DOWNTIMES for route, _, _ in sent) == 2  # a failed page is not read again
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
    ({"tags": ["team:a"]}, {"recipients": []}, {}, "none"),
    ({"tags": ["team:a"]}, TO_OPS, {"tags": None}, "possible_rule"),
    ({"tags": ["team:a"]}, {"conditional_recipients": {"conditions": [{"scope": "env:x", "recipients": ["r"]}]}}, {}, "possible_rule"),
    ({"tags": ["team:a"]}, {"conditional_recipients": {"conditions": [], "fallback_recipients": ["r"]}}, {}, "notification_rule"),
    ({"tags": ["team:a"]}, {"dynamic_recipients": {"type": "team", "fallback_recipients": []}}, {}, "possible_rule"),
])
def test_a_monitor_that_names_nobody_can_be_covered_by_a_rule(match, who, extra, target, run_datadog):
    quiet = monitor(1, "nobody", **{"tags": ["team:a", "app:web"], **extra})
    _, evidence, _, _ = run_datadog("monitors_list", routes([quiet], rules={"data": [rule("r", match, **who)]}))
    assert by_id(evidence, "alert_target") == {1: target}
    assert by_id(evidence, "matching_notification_rules") == {1: ["r"] if target == "notification_rule" else []}
    assert evidence["summary"]["monitors_without_alert_target"] == (["m1"] if target == "none" else [])
    assert evidence["summary"]["notification_rules_without_recipients"] == ([] if who != {"recipients": []} else ["r"])


ESCALATES = {"escalation_message": "still down @pagerduty-ops"}
AGAIN = "{{#is_renotify}}still down @pagerduty-ops{{/is_renotify}}"


@pytest.mark.parametrize("message, options, target, later", [
    ("nobody", ESCALATES, "none", ["pagerduty-ops"]),
    ("nobody", {**ESCALATES, "renotify_interval": None}, "none", ["pagerduty-ops"]),
    ("nobody", {**ESCALATES, "renotify_interval": 0}, "none", ["pagerduty-ops"]),
    ("nobody", {**ESCALATES, "renotify_interval": 60}, "escalation_only", ["pagerduty-ops"]),
    ("@slack-ops", {**ESCALATES, "renotify_interval": 60}, "message", ["pagerduty-ops"]),
    ("nobody", {"escalation_message": "", "renotify_interval": 60}, "none", []),
    (AGAIN, {}, "none", ["pagerduty-ops"]),
    (AGAIN, {"renotify_interval": 60}, "escalation_only", ["pagerduty-ops"]),
    ("{{#is_recovery}}fixed @slack-ops{{/is_recovery}}", {"renotify_interval": 60}, "none", []),
    ("{{#is_alert_recovery}}@a{{/is_alert_recovery}} {{#is_alert}}@b{{/is_alert}}", {}, "message", []),
    ("{{^is_recovery}}@slack-ops{{/is_recovery}}", {}, "message", []),
])
def test_someone_named_only_after_the_first_alert_is_not_its_target(message, options, target, later, run_datadog):
    _, evidence, _, _ = run_datadog("monitors_list", routes([monitor(1, message, options=options)]))
    assert by_id(evidence, "alert_target") == {1: target}
    assert by_id(evidence, "escalation_targets") == {1: later}
    assert evidence["summary"]["monitors_by_alert_target"][target] == 1
    assert evidence["summary"]["monitors_without_alert_target"] == (["m1"] if target == "none" else [])


def test_a_rule_that_covers_the_first_alert_comes_before_the_escalation(run_datadog):
    quiet = monitor(1, "nobody", tags=["team:a"], options={**ESCALATES, "renotify_interval": 60})
    _, evidence, _, _ = run_datadog("monitors_list", routes([quiet], rules={"data": [rule("r", {"tags": ["team:a"]}, **TO_OPS)]}))
    assert by_id(evidence, "alert_target") == {1: "notification_rule"}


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


def paged(reads: List[List[Dict[str, Any]]], size: int, start: Any, total: bool = True) -> Any:
    """Serve a list that changes: the nth page asked for comes from reads[n], or from the last one."""
    asked = iter([*reads, *[reads[-1]] * 50])

    def reply(params, _body):
        items = next(asked)
        first = start(params)
        return listed(items[first:first + size], len(items)) if total else {"data": items[first:first + size]}

    return reply


def by_offset(params: Dict[str, Any]) -> int:
    return params["page[offset]"]


def by_page(params: Dict[str, Any]) -> int:
    return params["page"] * params["per_page"]


ALL = [downtime(f"d{i}", monitor_id=i) for i in range(150)]


@pytest.mark.parametrize("second", [ALL[1:], [*ALL[1:], downtime("new", monitor_id=500)], [downtime("new", monitor_id=500), *ALL]],
                         ids=["one-ended", "one-ended-and-one-began", "one-began-first"])
def test_downtimes_that_change_between_pages_are_read_again(second, run_datadog):
    code, evidence, _, sent = run_datadog(
        "monitors_list", routes([monitor(i) for i in range(1, 150)], paged([ALL, second], 100, by_offset)))
    assert (code, evidence["summary"]["downtimes_read"]) == (0, "read")
    assert evidence["summary"]["monitors_by_mute_state"] == {"muted": 149, "scoped_downtime": 0, "not_muted": 0}
    assert sum(route == DOWNTIMES for route, _, _ in sent) == 6


def fixed_pages(*pages: Any) -> Any:
    return lambda params, _body: pages[0] if not params["page[offset]"] else pages[1]


@pytest.mark.parametrize("reply", [
    fixed_pages(listed(ALL[:100], 150), listed(ALL[50:100], 150)),
    fixed_pages(listed(ALL[:100], 150), listed(ALL[101:], 149)),
    fixed_pages({"data": ALL[:30]}, {"data": []}),
    fixed_pages(listed(ALL[:30], 70), {"data": ALL[30:70]}),
    paged([ALL[:100 + i] for i in range(40, 0, -1)], 100, by_offset),
], ids=["repeats", "total-changes", "no-total-and-a-cap", "a-later-page-without-a-total", "never-settles"])
def test_a_downtime_list_that_does_not_hold_together_mutes_nobody_by_omission(reply, run_datadog):
    code, evidence, _, _ = run_datadog("monitors_list", routes([monitor(i) for i in range(1, 151)], reply))
    assert (code, evidence["summary"]["downtimes_read"]) == (1, "failed")
    assert [evidence["summary"][f] for f in MUTE_FIELDS] == [None] * 3
    assert "not_muted" not in by_id(evidence, "mute_state").values()


def test_no_downtimes_rules_or_policies_is_a_complete_answer(run_datadog):
    code, evidence, status, _ = run_datadog("monitors_list", routes([monitor(1), monitor(2, "nobody")]))
    summary = evidence["summary"]
    assert (code, status, evidence["status"]) == (0, None, "success")
    assert evidence["metadata"] == {"partial_failure": False, "api_failures": []}
    assert [evidence[k] for k in ("downtimes", "notification_rules", "monitor_policies")] == [[], [], []]
    assert None not in summary.values()
    assert (summary["total_notification_rules"], summary["total_monitor_policies"]) == (0, 0)
    assert summary["monitors_without_alert_target"] == ["m2"]


def test_no_downtimes_and_no_total_is_none_active(run_datadog):
    code, evidence, _, sent = run_datadog("monitors_list", routes([monitor(1)], {"data": []}))
    assert (code, evidence["summary"]["monitors_by_mute_state"]["not_muted"]) == (0, 1)
    assert sum(route == DOWNTIMES for route, _, _ in sent) == 1


def test_a_downtime_read_refused_the_second_time_is_a_failure(run_datadog):
    replies = iter([listed(ALL[:100], 150), listed(ALL[100:], 150), (403, {})])
    code, evidence, _, _ = run_datadog("monitors_list", routes([monitor(1)], lambda _p, _b: next(replies)))
    assert (code, evidence["summary"]["downtimes_read"]) == (1, "failed")
    assert evidence["metadata"].get("not_readable") is None


RULES_LISTED = [rule(f"r{i}", {"tags": ["a:b"]}, **TO_OPS) for i in range(1200)]


@pytest.mark.parametrize("cap, count, requests", [(1000, 40, 1), (1000, 1150, 4), (100, 250, 6), (1000, 100, 2)])
def test_every_notification_rule_is_read(cap, count, requests, run_datadog):
    def reply(params, _body):
        size = min(params["per_page"], cap)
        return {"data": RULES_LISTED[:count][params["page"] * size:(params["page"] + 1) * size]}

    _, evidence, _, sent = run_datadog("monitors_list", routes([monitor(1)], rules=reply))
    assert evidence["summary"]["total_notification_rules"] == count
    assert [p["per_page"] for route, p, _ in sent if route == RULES] == [1000] * requests


def test_rules_that_change_between_pages_are_read_again(run_datadog):
    reply = paged([RULES_LISTED, RULES_LISTED[1:]], 1000, by_page, total=False)
    code, evidence, _, _ = run_datadog("monitors_list", routes([monitor(1)], rules=reply))
    assert (code, evidence["summary"]["total_notification_rules"]) == (0, 1199)


@pytest.mark.parametrize("second", [(500, {}), {"data": None}, {"data": RULES_LISTED[:10]}],
                         ids=["server-error", "no-list", "repeats"])
def test_a_later_page_of_rules_that_fails_leaves_the_rule_figures_unknown(second, run_datadog):
    code, evidence, _, _ = run_datadog("monitors_list", routes(
        [monitor(1, "nobody", tags=["x:y"]), monitor(2, "nobody", tags=["a:b"])],
        rules=lambda params, _b: {"data": RULES_LISTED[:1000]} if params["page"] == 0 else second))
    assert (code, evidence["status"]) == (1, "partial_failure")
    assert [evidence["summary"][f] for f in RULE_FIELDS] == [None] * 4
    assert by_id(evidence, "alert_target") == {1: None, 2: "notification_rule"}  # a rule that was read covers 2
    assert by_id(evidence, "matching_notification_rules") == {1: None, 2: None}


@pytest.mark.parametrize("where, fields", [("downtimes", MUTE_FIELDS), ("rules", RULE_FIELDS), ("policies", POLICY_FIELDS)])
@pytest.mark.parametrize("odd", [None, {"attributes": ["PRIVATE-TEXT"]}, "PRIVATE-TEXT"], ids=["null", "list", "text"])
def test_one_odd_record_fails_the_run_and_keeps_the_rest(where, fields, odd, run_datadog):
    good = {"downtimes": downtime("d", monitor_id=1), "rules": rule("r", {"tags": ["a:b"]}, **TO_OPS),
            "policies": {"id": "p", "attributes": {"policy_type": "tag", "policy": {}}}}[where]
    code, evidence, _, _ = run_datadog("monitors_list", routes([monitor(1), monitor(2)], **{where: listed([good, odd])}))
    kept = evidence[{"rules": "notification_rules", "policies": "monitor_policies"}.get(where, where)]

    assert (code, evidence["status"]) == (1, "partial_failure")
    assert [r["id"] for r in kept] == [good["id"]]
    assert [evidence["summary"][f] for f in fields] == [None] * len(fields)
    assert evidence["summary"]["total_monitors"] == 2
    [failure] = evidence["metadata"]["api_failures"]
    assert failure["message"].startswith("1 of 2 records can't be read (record 2: ")
    assert "PRIVATE-TEXT" not in str(evidence)


def test_a_time_that_cannot_be_read_is_not_quoted(run_datadog):
    bad = downtime("d", schedule={"start": "PRIVATE-TEXT", "end": None}, monitor_id=1)
    code, evidence, status, _ = run_datadog("monitors_list", routes([monitor(1)], listed([bad])))
    assert (code, evidence["summary"]["downtimes_read"]) == (1, "failed")
    assert "record 1: a time can't be read" in evidence["message"]
    assert "PRIVATE-TEXT" not in str(evidence) + str(status)


def test_an_odd_option_on_one_monitor_keeps_every_monitor(run_datadog):
    monitors = [monitor(1), monitor(2, options={"silenced": ["*"]}), monitor(3, options={"escalation_message": 5}),
                monitor(4, matching_downtimes=[{"id": 9, "scope": "env:dev"}])]
    code, evidence, _, _ = run_datadog("monitors_list", routes(monitors))
    assert (code, evidence["summary"]["total_monitors"]) == (1, 4)
    assert by_id(evidence, "mute_state") == {1: "not_muted", 2: None, 3: None, 4: None}
    assert by_id(evidence, "alert_target") == {1: "message", 2: None, 3: None, 4: None}
    assert [evidence["summary"][f] for f in (*MUTE_FIELDS, *RULE_FIELDS[:2])] == [None] * 5
    assert evidence["summary"]["total_notification_rules"] == 0


@pytest.mark.parametrize("schedule, scope, state, until, endless", [
    ({"start": "2026-12-01T00:00:00Z"}, "*", "muted", "no_end", 1),
    ({}, "*", "muted", "unknown", None),
    ({"recurrences": []}, "*", "muted", "unknown", None),
    ({"recurrences": [], "current_downtime": {"start": "2026-12-28T00:00:00Z"}}, "*", "muted", "unknown", None),
    (None, None, None, None, None),
    (None, "", None, None, None),
], ids=["no-end", "no-schedule", "no-current", "current-without-end", "no-scope", "empty-scope"])
def test_what_a_downtime_leaves_out_is_unknown(schedule, scope, state, until, endless, run_datadog):
    record = downtime("d", scope=scope, monitor_id=1)
    if schedule is not None:
        record["attributes"]["schedule"] = schedule
    code, evidence, _, _ = run_datadog("monitors_list", routes([monitor(1)], listed([record])))
    assert (code, by_id(evidence, "mute_state"), by_id(evidence, "muted_until")) == (0, {1: state}, {1: until})
    assert evidence["summary"]["monitors_muted_without_end"] == endless
    assert (evidence["summary"]["monitors_by_mute_state"] is None) == (state is None)


def test_a_monitor_without_its_tags_or_message_is_unknown(run_datadog):
    bare = monitor(1, "nobody")
    del bare["tags"], bare["message"]
    code, evidence, _, _ = run_datadog("monitors_list", routes([bare], listed([downtime("d", monitor_tags=["team:a"])])))
    assert code == 0
    assert (by_id(evidence, "mute_state"), by_id(evidence, "alert_target")) == ({1: None}, {1: None})
    assert evidence["summary"]["monitors_by_mute_state"] is None
    assert evidence["summary"]["monitors_without_alert_target"] is None


EVERYONE = [monitor(i) for i in range(1, 251)]


def changing(before: List[Dict[str, Any]], after: List[Dict[str, Any]]) -> Any:
    """The first page comes from one list of monitors, and every later one from another."""
    asked: List[int] = []

    def reply(params, _body):
        asked.append(1)
        return monitor_page(before if len(asked) == 1 else after, params)

    return reply


@pytest.mark.parametrize("before, after, read", [
    (EVERYONE, EVERYONE[1:], range(1, 251)),
    (EVERYONE, [m for m in EVERYONE if m["id"] != 100], range(1, 251)),
    (EVERYONE, [monitor(900), *EVERYONE], [*range(1, 251), 900]),
    (EVERYONE[1:], EVERYONE, range(2, 251)),
], ids=["a-read-one-deleted", "the-last-read-one-deleted", "one-added", "one-added-before-the-page"])
def test_a_list_that_changes_between_pages_skips_and_repeats_no_monitor(before, after, read, run_datadog):
    code, evidence, status, sent = run_datadog("monitors_list", routes(changing(before, after)))
    assert (code, status, evidence["status"]) == (0, None, "success")
    assert [m["id"] for m in evidence["data"]] == list(read)
    assert evidence["summary"]["total_monitors"] == evidence["record_count"] == len(read)
    assert [p["id_offset"] for route, p, _ in sent if route == MONITORS][:2] == [0, before[99]["id"]]


@pytest.mark.parametrize("cap", [40, 1000])
def test_only_an_empty_page_ends_the_monitor_list(cap, run_datadog):
    """A server that sends fewer than asked, or all of them, still gives the whole list."""
    _, evidence, _, _ = run_datadog(
        "monitors_list", routes(lambda params, _b: monitor_page(EVERYONE, {**params, "page_size": cap})))
    assert evidence["summary"]["total_monitors"] == 250


@pytest.mark.parametrize("bad", [
    EVERYONE[:100], [monitor(102), monitor(101)], [monitor(101), monitor(101)], [monitor(None)], [monitor("101")],
    [None], None,
], ids=["the-same-page", "out-of-order", "twice", "no-id", "id-as-text", "null", "no-list"])
def test_a_monitor_page_that_could_hide_a_monitor_fails_the_run(bad, run_datadog):
    code, evidence, status, _ = run_datadog(
        "monitors_list", routes(lambda params, _b: bad if params["id_offset"] else EVERYONE[:100]))
    assert (code, evidence["status"], status["code"]) == (1, "partial_failure", "partial_failure")
    assert evidence["record_count"] == 100
    assert set(evidence["summary"].values()) == {None}
    assert "id_offset=100" in evidence["message"]


def test_a_first_page_out_of_order_is_an_error(run_datadog):
    code, evidence, _, _ = run_datadog("monitors_list", routes(lambda _p, _b: [monitor(2), monitor(1)]))
    assert (code, evidence["status"]) == (1, "error")
    assert "did not come back in the order of their ids" in evidence["message"]


@pytest.mark.parametrize("message, named", [
    ("{{#is_alert}}@slack-ops{{/is_alert}} {{#is_recovery}}@slack-fyi{{/is_recovery}}", ["slack-ops"]),
    ("@slack-ops {{#is_renotify}}@pagerduty-ops{{/is_renotify}}", ["slack-ops"]),
    ("@slack-ops {{#is_no_data_recovery}}@slack-fyi @slack-ops{{/is_no_data_recovery}}", ["slack-ops"]),
    ("{{#is_renotify}}@pagerduty-ops{{/is_renotify}}{{#is_warning_recovery}}@slack-fyi{{/is_warning_recovery}}", []),
    ("{{^is_renotify}}@slack-ops{{/is_renotify}}", ["slack-ops"]),
])
def test_notification_targets_are_the_ones_the_first_alert_reaches(message, named, run_datadog):
    _, evidence, _, _ = run_datadog("monitors_list", routes([monitor(1, message)]))
    [record] = evidence["data"]
    assert (record["notification_targets"], record["message"]) == (named, message)


def test_an_older_downtime_without_its_scope_or_end_is_unknown(run_datadog):
    monitors = [monitor(1, matching_downtimes=[{"id": 9}]), monitor(2, matching_downtimes=[{"id": 9, "scope": ["*"]}]),
                monitor(3, matching_downtimes=[{"id": 9, "scope": [], "end": None}])]
    _, evidence, _, _ = run_datadog("monitors_list", routes(monitors))
    assert by_id(evidence, "mute_state") == {1: None, 2: "muted", 3: "muted"}
    assert by_id(evidence, "muted_until") == {1: None, 2: "unknown", 3: "no_end"}


def test_a_rule_that_does_not_state_its_recipients_is_not_called_empty(run_datadog):
    _, evidence, _, _ = run_datadog("monitors_list", routes(
        [monitor(1, "nobody", tags=["a:b"])], rules={"data": [rule("r", {"tags": ["a:b"]})]}))
    assert by_id(evidence, "alert_target") == {1: "possible_rule"}
    assert evidence["summary"]["notification_rules_without_recipients"] is None


def test_a_policy_of_another_type_is_counted(run_datadog):
    policies = {"data": [{"id": "p", "attributes": {"policy_type": "new_kind"}}, {"id": "q", "attributes": {}}]}
    _, evidence, _, _ = run_datadog("monitors_list", routes([monitor(1)], policies=policies))
    assert evidence["summary"]["monitor_policies_by_type"] == {"tag": 0, "downtime": 0, "new_kind": 1, "unknown": 1}


@pytest.mark.parametrize("sent, created, modified", [
    ({"created_at": "2026-05-01T00:00:00+00:00", "modified_at": "2026-06-01T00:00:00+00:00"}, "2026-05-01T00:00:00+00:00", "2026-06-01T00:00:00+00:00"),
    ({"created": "2026-05-01T00:00:00+00:00", "modified": "2026-06-01T00:00:00+00:00"}, "2026-05-01T00:00:00+00:00", "2026-06-01T00:00:00+00:00"),
    ({"created_at": "2026-05-01T00:00:00+00:00", "modified_at": "1970-01-01T00:00:00+00:00"}, "2026-05-01T00:00:00+00:00", None),
], ids=["as-the-api-sends-them", "as-the-spec-names-them", "never-modified"])
def test_a_rule_says_when_it_was_created_and_modified(sent, created, modified, run_datadog):
    rules = {"data": [rule("r", {"tags": ["a:b"]}, recipients=["x"], **sent)]}
    _, evidence, _, _ = run_datadog("monitors_list", routes([monitor(1)], rules=rules))
    assert (evidence["notification_rules"][0]["created"], evidence["notification_rules"][0]["modified"]) == (created, modified)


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
