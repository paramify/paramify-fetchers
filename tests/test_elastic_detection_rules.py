"""elastic_detection_rules: spaces, paging, last runs, actions, and lists that Kibana shortens in silence."""

from __future__ import annotations

import json

import pytest
from tests.elastic_fake import REFUSED, FakeClient, load

fetcher = load("detection_rules")


def rule(id_, enabled=True, outcome="succeeded", kind="siem.queryRule", **extra):
    ran = {"last_run": {"outcome": outcome}, "execution_status": {"status": "ok", "last_execution_date": "2026-01-01T00:00:00Z"}}
    return {"id": id_, "name": id_, "enabled": enabled, "rule_type_id": kind, "consumer": "siem", "schedule": {"interval": "5m"},
            **(ran if outcome else {"execution_status": {"status": "pending", "last_execution_date": "2026-01-01T00:00:00Z"}}), **extra}


def action(connector, type_):
    return {"id": connector, "connector_type_id": type_, "params": {"message": "SECRET-TEXT"}}


DEFAULT = [
    rule("notifies", actions=[action("c1", ".slack")]),
    rule("records", actions=[action("c2", ".index")]),
    rule("deleted-connector", actions=[action("gone", ".email")]),
    rule("muted", mute_all=True),
    rule("warns", outcome="warning"),
    rule("fails", outcome="failed"),
    rule("waits", outcome=None),
    rule("off", enabled=False, outcome=None),
    rule("stack", kind=".es-query"),
]
FILLER = [rule(f"filler-{i:03d}", enabled=False, outcome=None) for i in range(150)]
TYPES = [{"authorized_consumers": {"siem": {"read": True}, "stackAlerts": {"read": True}, "ml": {"read": False}}}]
CONNECTORS = [{"id": "c1", "name": "chat", "connector_type_id": ".slack", "is_missing_secrets": True, "config": {"url": "SECRET-URL"}},
              {"id": "c2", "name": "log", "connector_type_id": ".index", "is_missing_secrets": False}]


def pages(rules, total=None):
    def reply(params):
        start = (params["page"] - 1) * params["per_page"]
        return {"total": len(rules) if total is None else total, "data": rules[start:start + params["per_page"]]}
    return reply


def detections(rules):
    return [{"id": r["id"], "severity": "high", "immutable": r["id"] == "notifies", "risk_score": 70, "index": ["logs-*"],
             "query": "SECRET-QUERY", "threat": [{"tactic": {"name": "Execution"}}]}
            for r in rules if r["rule_type_id"].startswith("siem.")]


def space(prefix, rules):
    return {f"{prefix}/api/alerting/rule_types": TYPES, f"{prefix}/api/alerting/rules/_find": pages(rules),
            f"{prefix}/api/detection_engine/rules/_find": pages(detections(rules)), f"{prefix}/api/actions/connectors": CONNECTORS}


def collect(expected=None, **changes):
    client = FakeClient({"/api/spaces/space": [{"id": "team-a"}, {"id": "default"}], **space("", DEFAULT + FILLER),
                         **space("/s/team-a", [rule("other-space")]), **changes})
    return client, fetcher.collect(client, {"expected_spaces": expected})


def test_a_full_run(assert_summary_documented):
    client, result = collect()
    summary = result["summary"]
    assert not client.failures
    assert summary["spaces_read"] == ["default", "team-a"] and summary["rule_areas_read"] == ["siem", "stackAlerts"]
    assert summary["detection_rules_total"] == 8 + 150 + 1 and summary["detection_rules_enabled"] == 8
    assert summary["detection_rules_enabled_by_severity"] == {"low": 0, "medium": 0, "high": 8, "critical": 0}
    assert summary["other_rules_total"] == summary["other_rules_enabled"] == 1
    assert summary["enabled_rules_last_run_warning"] == ["default: warns"]
    assert summary["enabled_rules_last_run_failed"] == ["default: fails"] and summary["enabled_rules_not_run"] == ["default: waits"]
    assert summary["enabled_rules_with_action"] == 3 and summary["enabled_rules_with_action_outside"] == 2
    assert summary["enabled_rules_muted"] == ["default: muted"]
    assert summary["enabled_rules_with_deleted_connector"] == ["default: deleted-connector"]
    assert summary["connectors_missing_secrets"] == ["default: chat", "team-a: chat"]
    assert_summary_documented("elastic/detection_rules", summary)


def test_a_snooze_is_not_in_the_answer_of_kibana_so_the_evidence_claims_nothing_about_it():
    assert not any("snooz" in field for row in collect()[1]["rules"] for field in row)


def test_no_query_message_or_connector_setting_is_copied():
    assert "SECRET" not in json.dumps(collect()[1])


def test_a_total_that_does_not_match_the_rules_read_fails_the_run():
    client, result = collect(**{"/api/alerting/rules/_find": pages(DEFAULT, total=900)})
    assert client.failures[0]["type"] == "IncompleteCollection" and result["summary"]["detection_rules_total"] is None


def test_the_two_rule_lists_must_agree():
    client, result = collect(**{"/api/detection_engine/rules/_find": pages(detections(DEFAULT[:2]))})
    assert client.failures and result["rules"] is None


def test_a_rule_area_kibana_hides_fails_the_run():
    client, result = collect(**{"/api/alerting/rule_types": [{"authorized_consumers": {"siem": {"read": True}}}]})
    assert "stackAlerts" in client.failures[0]["message"] and client.failure_code() == "not_authorized"
    assert result["summary"]["other_rules_total"] is None


@pytest.mark.parametrize("path", ["/api/spaces/space", "/s/team-a/api/detection_engine/rules/_find", "/api/alerting/rules/_find"])
def test_a_refused_read_gives_null_and_a_failure(path):
    client, result = collect(**{path: REFUSED})
    assert client.failures and result["rules"] is None
    assert all(result["summary"][k] is None for k in ("detection_rules_total", "enabled_rules_last_run_failed", "enabled_rules_with_action"))


def test_without_the_connector_privilege_the_run_succeeds_and_says_what_is_missing():
    client, result = collect(**{"/api/actions/connectors": REFUSED})
    summary = result["summary"]
    assert not client.failures and summary["detection_rules_enabled"] == 8
    assert summary["enabled_rules_with_action"] == 3 and summary["enabled_rules_with_action_outside"] == 2
    assert all(summary[k] is None for k in ("connectors_total", "connectors_missing_secrets", "enabled_rules_with_deleted_connector"))
    assert client.not_available[0]["item"] == "connectors of space default"
    assert "connectors" not in client.not_available[0]["reason"] and "run a connector" in client.not_available[0]["reason"]


def test_a_failure_other_than_a_missing_privilege_on_connectors_fails_the_run():
    client = FakeClient({"/x": (500, "broken")})
    assert client.get_optional("/x", "item", "reason") is None and client.failures and not client.not_available


@pytest.mark.parametrize("expected, read", [(None, None), (["default"], True), (["default", "security"], False)])
def test_whether_the_spaces_are_complete_is_known_only_with_the_setting(expected, read):
    assert collect(expected=expected)[1]["summary"]["expected_spaces_read"] is read


def test_an_expected_space_that_is_hidden_fails_the_run():
    client, result = collect(expected=["default", "security"])
    assert "security" in client.failures[0]["message"] and result["summary"]["detection_rules_total"] is None
