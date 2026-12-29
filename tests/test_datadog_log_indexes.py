"""datadog_log_indexes: exclusion filters. No network, made-up data."""

from __future__ import annotations

from typing import Any, Dict

import pytest

INDEXES = "GET /api/v1/logs/config/indexes"
FILTER_FIELDS = ("total_exclusion_filters", "active_exclusion_filters", "inactive_exclusion_filters",
                 "active_filters_dropping_every_match", "indexes_with_active_exclusion_filters",
                 "indexes_with_catch_all_exclusion", "exclusion_filters_summary")


def exclusion(name: str, on: Any, query: Any, rate: float, **extra: Any) -> Dict[str, Any]:
    return {"name": name, "is_enabled": on, "filter": {"query": query, "sample_rate": rate, **extra}}


RETENTION = ("min_retention_days", "max_retention_days", "indexes_below_90_days",
             "min_retention_days_audit_indexes", "audit_indexes_below_90_days")


def kept(name: str, days: Any, flex: Any = None) -> Dict[str, Any]:
    """An index with this retention; None leaves the field out, as Datadog may."""
    given = {"num_retention_days": days, "num_flex_logs_retention_days": flex}
    return {"name": name, "filter": {"query": "*"}, "exclusion_filters": [], **{k: v for k, v in given.items() if v is not None}}


def index(name: str, *filters: Dict[str, Any]) -> Dict[str, Any]:
    return {"name": name, "filter": {"query": "*"}, "num_retention_days": 15, "daily_limit": 300000000,
            "is_rate_limited": False, "tags": [], "exclusion_filters": list(filters)}


BODY = {"indexes": [
    index("main", exclusion("health", True, "@url:health", 1.0), exclusion("debug", False, "status:debug", 1),
          exclusion("traces", True, "*", 0.9, sample_attribute="@trace_id")),
    index("off", exclusion("everything", True, "*", 1.0)),
    index("off by default query", exclusion("everything", True, None, 1)),
    index("audit"),
]}


def test_exclusion_filters_are_read_and_counted(run_datadog, assert_summary_documented):
    code, evidence, status, _ = run_datadog("log_indexes", {INDEXES: BODY})
    summary = evidence["summary"]

    assert (code, status) == (0, None)
    assert evidence["data"][0]["exclusion_filters"][2] == {
        "name": "traces", "is_enabled": True, "query": "*", "sample_rate": 0.9, "sample_attribute": "@trace_id"}
    assert evidence["data"][3]["exclusion_filters"] == []
    assert [summary[f] for f in FILTER_FIELDS[:4]] == [5, 4, 1, 3]
    assert summary["indexes_with_active_exclusion_filters"] == ["main", "off", "off by default query"]
    assert summary["indexes_with_catch_all_exclusion"] == ["off", "off by default query"]
    assert summary["exclusion_filters_summary"][0]["index"] == "main"
    assert_summary_documented("datadog/log_indexes", summary)


def test_an_index_without_its_filters_makes_the_counts_unknown(run_datadog):
    bare = index("bare")
    del bare["exclusion_filters"]
    code, evidence, _, _ = run_datadog("log_indexes", {INDEXES: {"indexes": [*BODY["indexes"], bare]}})
    assert code == 0
    assert evidence["data"][-1]["exclusion_filters"] is None
    assert [evidence["summary"][f] for f in FILTER_FIELDS] == [None] * 7
    assert evidence["summary"]["total_indexes"] == 5


@pytest.mark.parametrize("switch", [None, "false"])
def test_a_filter_without_its_switch_is_unknown_not_off(switch, run_datadog):
    body = {"indexes": [index("main", exclusion("no switch", switch, "*", 1.0))]}
    code, evidence, _, _ = run_datadog("log_indexes", {INDEXES: body})
    assert (code, evidence["summary"]["total_exclusion_filters"]) == (0, 1)
    assert [evidence["summary"][f] for f in FILTER_FIELDS[1:6]] == [None] * 5
    assert evidence["summary"]["exclusion_filters_summary"][0]["is_enabled"] is None


@pytest.mark.parametrize("rate", [{}, {"filter": {"sample_rate": None}}, {"filter": {"sample_rate": "1"}}])
@pytest.mark.parametrize("on, known", [(True, False), (False, True)])
def test_a_filter_that_is_on_without_its_sample_rate_is_not_called_partial(rate, on, known, run_datadog):
    body = {"indexes": [index("main", {"name": "no rate", "is_enabled": on, **rate})]}
    _, evidence, _, _ = run_datadog("log_indexes", {INDEXES: body})
    summary = evidence["summary"]
    assert (summary["active_exclusion_filters"], summary["inactive_exclusion_filters"]) == (int(on), int(not on))
    assert summary["active_filters_dropping_every_match"] == (0 if known else None)
    assert summary["indexes_with_catch_all_exclusion"] == ([] if known else None)


@pytest.mark.parametrize("odd", [None, "PRIVATE-TEXT", {"name": "x", "filter": ["PRIVATE-TEXT"]}], ids=["null", "text", "list"])
def test_one_odd_filter_fails_the_run_and_keeps_the_indexes(odd, run_datadog):
    code, evidence, _, _ = run_datadog("log_indexes", {INDEXES: {"indexes": [*BODY["indexes"], index("odd", odd)]}})
    assert (code, evidence["status"]) == (1, "partial_failure")
    assert (len(evidence["data"][0]["exclusion_filters"]), evidence["data"][-1]["exclusion_filters"]) == (3, None)
    assert [evidence["summary"][f] for f in FILTER_FIELDS] == [None] * 7
    assert (evidence["summary"]["total_indexes"], evidence["summary"]["min_retention_days"]) == (5, 15)
    assert "PRIVATE-TEXT" not in str(evidence)


@pytest.mark.parametrize("indexes, figures", [
    ([kept("a", 90), kept("b", 15)], [15, 90, 1, 15, 1]),
    ([kept("a", 90), kept("flex", 0, 360)], [0, 90, 1, 0, 1]),
    ([kept("a", 90), kept("flex", None, 360)], [0, 90, 1, 0, 1]),
    ([kept("a", 90), kept("both", 90, 360)], [90, 90, 0, 90, 0]),
    ([kept("a", 90), kept("unknown", None)], [None] * 5),
    ([kept("a", 90), kept("unknown", None, 0)], [None] * 5),
    ([kept("unknown", None)], [None] * 5),
    ([], [None, None, 0, None, None]),
], ids=["standard", "flex-only-as-0", "flex-only-left-out", "both-tiers", "one-unknown", "no-flex-either", "all-unknown", "none"])
def test_an_index_without_standard_tier_retention_is_not_left_out(indexes, figures, run_datadog):
    code, evidence, status, _ = run_datadog("log_indexes", {INDEXES: {"indexes": indexes}})
    assert (code, status) == (0, None)
    assert [evidence["summary"][f] for f in RETENTION] == figures


def test_only_the_named_audit_indexes_need_a_known_retention(run_datadog):
    body = {"indexes": [kept("audit", 90), kept("unknown", None), kept("flex", 0, 360)]}
    for names, figures in (("audit", [90, 0]), ("flex", [0, 1]), ("audit unknown", [None, None])):
        _, evidence, _, _ = run_datadog("log_indexes", {INDEXES: body}, {"DATADOG_AUDIT_INDEXES": names})
        assert [evidence["summary"][f] for f in RETENTION] == [None, None, None, *figures]


def test_a_null_in_one_index_keeps_every_index(run_datadog):
    odd = {**kept("null", 30), "filter": None, "num_flex_logs_retention_days": None, "exclusion_filters": None}
    code, evidence, status, _ = run_datadog("log_indexes", {INDEXES: {"indexes": [kept("a", 90), odd]}})
    assert (code, status, evidence["data"][1]["filter_query"]) == (0, None, None)
    assert [evidence["summary"][f] for f in RETENTION] == [30, 90, 1, 30, 1]


def test_a_retention_of_0_days_is_shown_as_sent(run_datadog):
    _, evidence, _, _ = run_datadog("log_indexes", {INDEXES: {"indexes": [kept("flex", 0, 360), kept("bare", None, 0)]}})
    assert [(i["numRetentionDays"], i["numFlexLogsRetentionDays"]) for i in evidence["data"]] == [(0, 360), (None, 0)]
    assert [(i["retention_days"], i["flex_retention_days"]) for i in evidence["summary"]["indexes_summary"]] == [(0, 360), (None, 0)]


def test_the_fields_that_were_there_did_not_change(run_datadog):
    _, evidence, _, _ = run_datadog("log_indexes", {INDEXES: BODY})
    record = {k: v for k, v in evidence["data"][3].items() if k != "exclusion_filters"}
    assert record == {"name": "audit", "numRetentionDays": 15, "numFlexLogsRetentionDays": None, "filter_query": "*",
                      "dailyLimit": 300000000, "isRateLimited": False, "tags": [], "is_audit_index": True}
    assert evidence["summary"]["indexes_summary"][3] == {
        "name": "audit", "retention_days": 15, "flex_retention_days": None, "filter": "*", "daily_limit_gb": 0.3,
        "is_audit_index": True}
