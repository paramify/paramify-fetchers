"""datadog_log_indexes: exclusion filters. No network, made-up data."""

from __future__ import annotations

from typing import Any, Dict

INDEXES = "GET /api/v1/logs/config/indexes"
FILTER_FIELDS = ("total_exclusion_filters", "active_exclusion_filters", "inactive_exclusion_filters",
                 "active_filters_dropping_every_match", "indexes_with_active_exclusion_filters",
                 "indexes_with_catch_all_exclusion", "exclusion_filters_summary")


def exclusion(name: str, on: Any, query: Any, rate: float, **extra: Any) -> Dict[str, Any]:
    return {"name": name, "is_enabled": on, "filter": {"query": query, "sample_rate": rate, **extra}}


def index(name: str, *filters: Dict[str, Any]) -> Dict[str, Any]:
    return {"name": name, "filter": {"query": "*"}, "num_retention_days": 15, "daily_limit": 300000000,
            "is_rate_limited": False, "tags": [], "exclusion_filters": list(filters)}


BODY = {"indexes": [
    index("main", exclusion("health", True, "@url:health", 1.0), exclusion("debug", False, "status:debug", 1),
          exclusion("traces", True, "*", 0.9, sample_attribute="@trace_id")),
    index("off", exclusion("everything", True, "*", 1.0)),
    index("off by default query", exclusion("everything", True, None, 1)),
    index("audit"),
    index("odd", exclusion("no switch", None, "*", 1.0)),
]}


def test_exclusion_filters_are_read_and_counted(run_datadog, assert_summary_documented):
    code, evidence, status, _ = run_datadog("log_indexes", {INDEXES: BODY})
    summary = evidence["summary"]

    assert (code, status) == (0, None)
    assert evidence["data"][0]["exclusion_filters"][2] == {
        "name": "traces", "is_enabled": True, "query": "*", "sample_rate": 0.9, "sample_attribute": "@trace_id"}
    assert evidence["data"][3]["exclusion_filters"] == []
    # The filter with no switch is in the total, and neither on nor off.
    assert [summary[f] for f in FILTER_FIELDS[:4]] == [6, 4, 1, 3]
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
    assert evidence["summary"]["total_indexes"] == 6


def test_the_fields_that_were_there_did_not_change(run_datadog):
    _, evidence, _, _ = run_datadog("log_indexes", {INDEXES: BODY})
    record = {k: v for k, v in evidence["data"][3].items() if k != "exclusion_filters"}
    assert record == {"name": "audit", "numRetentionDays": 15, "numFlexLogsRetentionDays": None, "filter_query": "*",
                      "dailyLimit": 300000000, "isRateLimited": False, "tags": [], "is_audit_index": True}
    assert evidence["summary"]["indexes_summary"][3] == {
        "name": "audit", "retention_days": 15, "filter": "*", "daily_limit_gb": 0.3, "is_audit_index": True}
