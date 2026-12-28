"""datadog_log_sources: sources, integrations and indexes against a fake Datadog. No network, made-up data."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

import pytest

INTEGRATIONS = "GET /api/v2/integrations"
AGGREGATE = "POST /api/v2/logs/analytics/aggregate"
INDEXES = "GET /api/v1/logs/config/indexes"
LOGS_FIELDS = ("log_management_state", "total_log_events", "total_sources", "log_events_without_source",
               "quiet_sources")
INTEGRATION_FIELDS = ("integrations_listed", "integrations_installed", "installed_integrations_collecting_logs")
INDEX_FIELDS = ("total_indexes", "indexes_rate_limited", "indexes_not_fully_counted")


def hours_ago(hours: float) -> str:
    moment = datetime.now(timezone.utc) - timedelta(hours=hours)
    return moment.replace(minute=0, second=0, microsecond=0).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def bucket(source: str, counts: Dict[float, int]) -> Dict[str, Any]:
    """One source, with {hours ago: logs}; hours with no log come back as 0."""
    series = [{"time": hours_ago(h), "value": n} for h, n in {**counts, 150: 0}.items()]
    return {"by": {"source": source}, "computes": {"c0": sum(counts.values()), "c1": series}}


def page(buckets: List[Dict[str, Any]], **meta: Any) -> Dict[str, Any]:
    return {"data": {"buckets": buckets}, "meta": {"status": "done", **meta}}


def integration(name: str, installed: Any, *categories: str) -> Dict[str, Any]:
    return {"type": "integration", "id": name, "attributes": {
        "title": name.title(), "installed": installed, "description": "d", "categories": list(categories)}}


def index(name: str, days: Any, flex: Any = None, limited: bool = False) -> Dict[str, Any]:
    return {"name": name, "filter": {"query": "*"}, "num_retention_days": days,
            "num_flex_logs_retention_days": flex, "is_rate_limited": limited}


def routes(**changed: Any) -> Dict[str, Any]:
    good = {
        INTEGRATIONS: {"data": [integration("nginx", True, "Category::Web", "Category::Log Collection"),
                                integration("pagerduty", True, "Category::Notifications"),
                                integration("calico", False, "Category::Log Collection")]},
        AGGREGATE: page([bucket("nginx", {1: 90, 5: 10}), bucket("cloudtrail", {60: 7}), bucket("(no source)", {2: 3})]),
        INDEXES: {"indexes": [index("main", 15), index("debug", 3, limited=True), index("flex-only", 0, flex=90)]},
    }
    return {**good, **{{"integrations": INTEGRATIONS, "logs": AGGREGATE, "indexes": INDEXES}[k]: v
                       for k, v in changed.items()}}


def test_sources_integrations_and_indexes_are_summarized(run_datadog, assert_summary_documented):
    code, evidence, status, _ = run_datadog("log_sources", routes())
    summary = evidence["summary"]

    assert (code, status, evidence["status"]) == (0, None, "success")
    assert summary["log_management_state"] == "receiving_logs"
    assert (summary["total_log_events"], summary["total_sources"], summary["log_events_without_source"]) == (110, 2, 3)
    assert summary["quiet_sources"] == ["cloudtrail"]
    assert (summary["integrations_listed"], summary["integrations_installed"],
            summary["installed_integrations_collecting_logs"]) == (3, 2, 1)
    assert summary["indexes_rate_limited"] == ["debug"]
    assert summary["indexes_not_fully_counted"] == ["debug", "flex-only"]
    assert summary["expected_sources_missing"] is None
    nginx, cloudtrail, _ = evidence["data"]["log_sources"]
    assert (nginx["log_events"], nginx["hours_with_logs"], nginx["quiet"]) == (100, 2, False)
    assert cloudtrail["last_log_hour"] == hours_ago(60).replace(".000Z", "Z")
    assert cloudtrail["hours_since_last_log"] in (59, 60)
    assert [i["id"] for i in evidence["data"]["integrations"]] == ["nginx", "pagerduty"]
    assert_summary_documented("datadog/log_sources", summary)


def test_the_window_and_the_grouping_are_sent(run_datadog):
    _, evidence, _, sent = run_datadog("log_sources", routes(), {"DATADOG_LOG_SOURCES_LOOKBACK_DAYS": "3"})
    [body] = [json for route, _, json in sent if route == AGGREGATE]
    start, end = (datetime.fromisoformat(body["filter"][k]) for k in ("from", "to"))

    assert end - start == timedelta(days=3)
    assert (body["filter"]["from"], body["filter"]["to"]) == (
        evidence["summary"]["window_start"], evidence["summary"]["window_end"])
    assert body["group_by"][0]["facet"] == "source"
    assert body["group_by"][0]["limit"] == 1000
    assert evidence["summary"]["indexes_not_fully_counted"] == ["flex-only"]


def test_no_logs_is_a_normal_answer_that_claims_no_coverage(run_datadog):
    code, evidence, status, _ = run_datadog(
        "log_sources", routes(logs=page([])), {"DATADOG_EXPECTED_LOG_SOURCES": "nginx"})
    summary = evidence["summary"]

    assert (code, status) == (0, None)
    assert summary["log_management_state"] == "no_logs_in_window"
    assert (summary["total_log_events"], summary["total_sources"]) == (0, 0)
    assert summary["quiet_sources"] is None  # not an empty list, which would read as "none has gone quiet"
    assert summary["expected_sources_missing"] == ["nginx"]
    assert "doesn't use Datadog Log Management" in evidence["message"]
    assert "shows no log coverage" in evidence["message"]


def test_expected_sources_ignore_case_and_name_the_missing(run_datadog):
    _, evidence, _, _ = run_datadog("log_sources", routes(), {"DATADOG_EXPECTED_LOG_SOURCES": "NGINX, okta cloudtrail"})
    assert evidence["summary"]["expected_sources"] == ["NGINX", "okta", "cloudtrail"]
    assert evidence["summary"]["expected_sources_missing"] == ["okta"]


def test_pages_are_followed_and_a_repeated_page_ends_the_walk(run_datadog):
    pages = {None: page([bucket("a", {1: 1})], page={"after": "c1"}), "c1": page([bucket("b", {1: 2})], page={"after": "c1"})}
    code, evidence, _, sent = run_datadog(
        "log_sources", routes(logs=lambda _p, body: pages[(body.get("page") or {}).get("cursor")]))

    assert code == 0
    assert [s["source"] for s in evidence["data"]["log_sources"]] == ["a", "b"]
    assert sum(route == AGGREGATE for route, _, _ in sent) == 3


@pytest.mark.parametrize("bad", [
    page([bucket("nginx", {1: 1})], status="timeout"),
    page([bucket("nginx", {1: 1})], warnings=[{"code": "unknown_index", "title": "results are partial"}]),
    {"data": {}, "meta": {"status": "done"}},
    {"data": None},
    {"errors": ["sent with a 200"]},
    page([{"by": {"source": "nginx"}, "computes": {"c0": 5}}]),
    page([{"by": {"source": "nginx"}, "computes": {"c0": 5, "c1": []}}]),
    page([{"by": {}, "computes": {"c0": 5, "c1": [{"time": hours_ago(1), "value": 5}]}}]),
    page([bucket(f"s{i}", {1: 1}) for i in range(1000)]),
    (403, {"errors": ["Forbidden"]}),
    (500, {}),
], ids=["timeout", "warning", "no-buckets", "null-data", "error-body", "no-hours", "empty-hours", "no-name", "limit",
        "refused", "server-error"])
def test_a_partial_or_failed_count_is_never_a_number(bad, run_datadog):
    code, evidence, status, _ = run_datadog("log_sources", routes(logs=bad), {"DATADOG_EXPECTED_LOG_SOURCES": "okta"})

    assert (code, evidence["status"], status["code"]) == (1, "partial_failure", "partial_failure")
    assert [evidence["summary"][f] for f in (*LOGS_FIELDS, "expected_sources_missing")] == [None] * 6
    assert evidence["summary"]["integrations_installed"] == 2  # the other reads still count
    [failure] = evidence["metadata"]["api_failures"]
    assert failure["operation"] == "Datadog count logs by source"


def test_a_failed_later_page_keeps_its_records_but_no_counts(run_datadog):
    def reply(_params, body):
        return (500, {}) if body.get("page") else page([bucket("a", {1: 1})], page={"after": "c1"})

    code, evidence, _, _ = run_datadog("log_sources", routes(logs=reply))
    assert code == 1
    assert [s["source"] for s in evidence["data"]["log_sources"]] == ["a"]
    assert [evidence["summary"][f] for f in LOGS_FIELDS] == [None] * 5


@pytest.mark.parametrize("bad", [
    (403, {}), {"data": None}, {"data": []}, {"data": [integration("nginx", None)]},
], ids=["refused", "null", "empty-catalog", "no-installed-flag"])
def test_an_unreadable_catalog_is_never_no_integrations(bad, run_datadog):
    code, evidence, _, _ = run_datadog("log_sources", routes(integrations=bad))
    assert code == 1
    assert [evidence["summary"][f] for f in INTEGRATION_FIELDS] == [None] * 3
    assert evidence["data"]["integrations"] is None
    assert evidence["summary"]["total_log_events"] == 110


def test_unreadable_indexes_are_null_not_fully_counted(run_datadog):
    code, evidence, _, _ = run_datadog("log_sources", routes(indexes=(403, {})))
    assert code == 1
    assert [evidence["summary"][f] for f in INDEX_FIELDS] == [None] * 3


def test_every_read_refused_is_an_error_with_its_code(run_datadog):
    refused = (403, {"errors": ["Forbidden"]})
    code, evidence, status, _ = run_datadog(
        "log_sources", routes(logs=refused, integrations=refused, indexes=refused))
    assert (code, evidence["status"], status["code"]) == (1, "error", "not_authorized")
    assert len(evidence["metadata"]["api_failures"]) == 3


@pytest.mark.parametrize("env", [
    {"DATADOG_LOG_SOURCES_LOOKBACK_DAYS": "0"},
    {"DATADOG_LOG_SOURCES_LOOKBACK_DAYS": "a week"},
    {"DATADOG_LOG_SOURCES_QUIET_HOURS": "168"},
], ids=["zero", "words", "quiet-as-long-as-the-window"])
def test_a_bad_setting_fails_before_any_request(env, run_datadog):
    code, evidence, status, sent = run_datadog("log_sources", routes(), env)
    assert (code, status["code"], sent) == (1, "bad_config", [])
