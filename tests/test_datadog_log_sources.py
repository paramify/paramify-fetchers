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
INTEGRATION_FIELDS = ("integrations_listed", "integrations_installed", "installed_integrations_able_to_collect_logs")
INDEX_FIELDS = ("total_indexes", "indexes_rate_limited", "indexes_not_fully_counted")


def hours_ago(hours: float) -> str:
    moment = datetime.now(timezone.utc) - timedelta(hours=hours)
    return moment.replace(minute=0, second=0, microsecond=0).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def bucket(source: Any, counts: Dict[float, int]) -> Dict[str, Any]:
    """One source, with {hours ago: logs}; hours with no log come back as 0."""
    series = [{"time": hours_ago(h), "value": counts.get(h, 0)} for h in range(167, -1, -1)]
    return {"by": {"source": source}, "computes": {"c0": sum(counts.values()), "c1": series}}


def stepped(source: str, hours: float) -> Dict[str, Any]:
    """A source whose counts come `hours` apart instead of hourly."""
    start = datetime(2026, 12, 1, tzinfo=timezone.utc)
    return {"by": {"source": source}, "computes": {"c0": 12, "c1": [
        {"time": (start + timedelta(hours=hours * n)).isoformat(), "value": 2} for n in range(6)]}}


def page(buckets: List[Dict[str, Any]], **meta: Any) -> Dict[str, Any]:
    return {"data": {"buckets": buckets}, "meta": {"status": "done", **meta}}


def integration(name: str, installed: Any, *categories: str) -> Dict[str, Any]:
    return {"type": "integration", "id": name, "attributes": {
        "title": name.title(), "installed": installed, "description": "d", "categories": list(categories)}}


def index(name: str, days: Any, flex: Any = None, limited: Any = False) -> Dict[str, Any]:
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
    assert summary["log_management_state"] == "logs_in_window"
    assert (summary["total_log_events"], summary["total_sources"], summary["log_events_without_source"]) == (110, 2, 3)
    assert summary["quiet_sources"] == ["cloudtrail"]
    assert (summary["integrations_listed"], summary["integrations_installed"],
            summary["installed_integrations_able_to_collect_logs"]) == (3, 2, 1)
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

    assert (start.minute, start.second) == (0, 0)
    assert timedelta(days=3) - timedelta(hours=1) < end - start <= timedelta(days=3)
    assert (body["filter"]["from"], body["filter"]["to"]) == (
        evidence["summary"]["window_start"], evidence["summary"]["window_end"])
    assert body["group_by"] == [{"facet": "source", "limit": 1000, "missing": "(no source)"}]
    assert body["compute"] == [{"aggregation": "count", "type": "total"},
                               {"aggregation": "count", "type": "timeseries", "interval": "1h"}]
    assert (body["filter"]["query"], body["filter"]["indexes"]) == ("*", ["*"])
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


def by_cursor(pages: Dict[Any, Any]) -> Any:
    return lambda _params, body: pages[(body.get("page") or {}).get("cursor")]


@pytest.mark.parametrize("last", [page([bucket("b", {1: 2})]), page([])], ids=["no-cursor", "empty-and-no-cursor"])
def test_pages_are_followed_to_the_one_without_a_cursor(last, run_datadog):
    pages = {None: page([bucket("a", {1: 1})], page={"after": "c1"}), "c1": last}
    code, evidence, _, sent = run_datadog("log_sources", routes(logs=by_cursor(pages)))
    assert code == 0
    assert evidence["summary"]["total_sources"] == 1 + len(last["data"]["buckets"])
    assert sum(route == AGGREGATE for route, _, _ in sent) == 2


@pytest.mark.parametrize("second", [
    page([bucket("a", {1: 1})], page={"after": "c1"}),
    page([bucket("a", {1: 4}), bucket("b", {1: 2})]),
    page([], page={"after": "c1"}),
    page([bucket("b", {1: 2})], status="timeout"),
], ids=["the-same-page", "a-source-split-over-two", "empty-with-a-cursor", "timeout"])
def test_a_later_page_that_repeats_or_stops_short_gives_no_counts(second, run_datadog):
    pages = {None: page([bucket("a", {1: 1})], page={"after": "c1"}), "c1": second}
    code, evidence, _, sent = run_datadog(
        "log_sources", routes(logs=by_cursor(pages)), {"DATADOG_EXPECTED_LOG_SOURCES": "okta"})

    assert (code, evidence["status"]) == (1, "partial_failure")
    assert [evidence["summary"][f] for f in (*LOGS_FIELDS, "expected_sources_missing")] == [None] * 6
    assert [s["source"] for s in evidence["data"]["log_sources"]] == ["a"]
    assert sum(route == AGGREGATE for route, _, _ in sent) == 2


@pytest.mark.parametrize("quiet_hours, quiet", [("24", False), ("23", True), ("22", True)])
def test_a_source_is_quiet_from_exactly_the_hours_set(quiet_hours, quiet, run_datadog):
    def reply(_params, body):  # the last log is in the hour that ended between 23 and 24 hours before the window's end
        end = datetime.fromisoformat(body["filter"]["to"]).replace(minute=0, second=0)
        return page([{"by": {"source": "nginx"}, "computes": {"c0": 1, "c1": [
            {"time": (end - timedelta(hours=h)).isoformat(), "value": int(h == 24)} for h in range(30, -1, -1)]}}])

    _, evidence, _, _ = run_datadog("log_sources", routes(logs=reply), {"DATADOG_LOG_SOURCES_QUIET_HOURS": quiet_hours})
    [nginx] = evidence["data"]["log_sources"]
    assert (nginx["hours_since_last_log"], nginx["quiet"]) == (23, quiet)
    assert evidence["summary"]["quiet_sources"] == (["nginx"] if quiet else [])


HOURLY = ("last_log_hour", "hours_since_last_log", "hours_with_logs", "quiet")


@pytest.mark.parametrize("nginx, vault_quiet, quiet_with_vault", [
    ({"by": {"source": "nginx"}, "computes": {"c0": 3, "c1": [{"time": hours_ago(h), "value": 1} for h in (50, 26, 2)]}}, True, ["vault"]),
    (stepped("nginx", 24), True, ["nginx", "vault"]),
    (stepped("nginx", 1.5), None, None),
    ({"by": {"source": "nginx"}, "computes": {"c0": 103, "c1": [{"time": hours_ago(1), "value": 100}]}}, True, None),
], ids=["empty-hours-left-out", "daily", "ninety-minutes", "short-of-the-total"])
def test_hourly_counts_that_do_not_fit_cost_only_the_hourly_figures(nginx, vault_quiet, quiet_with_vault, run_datadog):
    code, evidence, status, _ = run_datadog(
        "log_sources", routes(logs=page([nginx])), {"DATADOG_EXPECTED_LOG_SOURCES": "nginx okta"})
    summary, [source] = evidence["summary"], evidence["data"]["log_sources"]

    assert (code, status, evidence["status"]) == (0, None, "success")
    assert (summary["log_management_state"], summary["total_log_events"]) == ("logs_in_window", nginx["computes"]["c0"])
    assert summary["expected_sources_missing"] == ["okta"]
    assert summary["quiet_sources"] is None  # not an empty list, which would read as "none has gone quiet"
    assert [source[f] for f in HOURLY] == [None] * 4
    assert "unknown for at least one" in evidence["message"]

    # Another source's hourly counts show that the interval was an hour, so the wider steps are empty hours.
    _, evidence, _, _ = run_datadog("log_sources", routes(logs=page([nginx, bucket("vault", {60: 7})])))
    assert evidence["data"]["log_sources"][1]["quiet"] is vault_quiet
    assert evidence["summary"]["quiet_sources"] == quiet_with_vault


def test_an_hour_that_cannot_be_read_is_named_not_quoted(run_datadog):
    bad = {"by": {"source": "nginx"}, "computes": {"c0": 5, "c1": [{"time": "PRIVATE-TEXT", "value": 5}]}}
    _, evidence, _, _ = run_datadog("log_sources", routes(logs=page([bad])))
    assert "record 1: an hourly count has no time that can be read" in evidence["message"]


def test_one_odd_source_keeps_the_others_but_no_counts(run_datadog):
    _, evidence, _, _ = run_datadog("log_sources", routes(logs=page([bucket("a", {1: 1}), None, bucket("b", {1: 1})])))
    assert [s["source"] for s in evidence["data"]["log_sources"]] == ["a", "b"]
    assert [evidence["summary"][f] for f in LOGS_FIELDS] == [None] * 5


@pytest.mark.parametrize("bad", [
    page([bucket("nginx", {1: 1})], status="timeout"),
    page([bucket("nginx", {1: 1})], warnings=[{"code": "unknown_index", "title": "results are partial"}]),
    {"data": {}, "meta": {"status": "done"}},
    {"data": None},
    {"errors": ["sent with a 200"]},
    page([{"by": {"source": "nginx"}, "computes": {"c0": 5}}]),
    page([{"by": {"source": "nginx"}, "computes": {"c0": 5, "c1": []}}]),
    page([{"by": {}, "computes": {"c0": 5, "c1": [{"time": hours_ago(1), "value": 5}]}}]),
    page([{"by": {"source": "nginx"}, "computes": {"c0": 5, "c1": [{"time": "PRIVATE-TEXT", "value": 5}]}}]),
    page([bucket("nginx", {1: 1}), bucket("nginx", {1: 4})]),
    page([bucket("nginx", {1: 1}), None]),
    page([bucket(["PRIVATE-TEXT"], {1: 1})]),
    page([], page={"after": "c1"}),
    page([bucket("nginx", {1: 1})], status=None),
    {"data": {"buckets": []}, "meta": {}},
    {"data": {"buckets": []}, "meta": ["PRIVATE-TEXT"]},
    page([bucket(f"s{i}", {1: 1}) for i in range(1000)]),
    (403, {"errors": ["Forbidden"]}),
    (500, {}),
], ids=["timeout", "warning", "no-buckets", "null-data", "error-body", "no-hours", "empty-hours", "no-name",
        "unreadable-time", "twice-on-a-page", "null-source", "odd-name", "empty-page-with-a-next-one",
        "null-status", "no-status", "odd-meta", "limit", "refused", "server-error"])
def test_a_partial_or_failed_count_is_never_a_number(bad, run_datadog):
    code, evidence, status, _ = run_datadog("log_sources", routes(logs=bad), {"DATADOG_EXPECTED_LOG_SOURCES": "okta"})

    assert (code, evidence["status"], status["code"]) == (1, "partial_failure", "partial_failure")
    assert [evidence["summary"][f] for f in (*LOGS_FIELDS, "expected_sources_missing")] == [None] * 6
    assert evidence["summary"]["integrations_installed"] == 2  # the other reads still count
    [failure] = evidence["metadata"]["api_failures"]
    assert failure["operation"] == "Datadog count logs by source"
    assert "PRIVATE-TEXT" not in str(evidence) + str(status)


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


@pytest.mark.parametrize("bad", [(403, {}), {"indexes": None}, {"indexes": [None]}, ["PRIVATE-TEXT"]],
                         ids=["refused", "null", "null-index", "list"])
def test_unreadable_indexes_are_null_not_fully_counted(bad, run_datadog):
    code, evidence, _, _ = run_datadog("log_sources", routes(indexes=bad))
    assert code == 1
    assert [evidence["summary"][f] for f in INDEX_FIELDS] == [None] * 3
    assert evidence["data"]["indexes"] is None
    assert evidence["summary"]["total_log_events"] == 110


@pytest.mark.parametrize("odd", [None, {"id": "x", "attributes": {"installed": True, "categories": "Category::Log Collection"}}])
def test_one_odd_integration_or_index_keeps_the_others(odd, run_datadog):
    code, evidence, _, _ = run_datadog("log_sources", routes(
        integrations={"data": [integration("nginx", True), odd]}, indexes={"indexes": [index("main", 15), None]}))
    assert code == 1
    assert [i["id"] for i in evidence["data"]["integrations"]] == ["nginx"]
    assert [i["name"] for i in evidence["data"]["indexes"]] == ["main"]
    assert [evidence["summary"][f] for f in (*INTEGRATION_FIELDS, *INDEX_FIELDS)] == [None] * 6
    assert len(evidence["metadata"]["api_failures"]) == 2


@pytest.mark.parametrize("limited", [None, "false"])
def test_what_an_integration_or_index_leaves_out_is_unknown(limited, run_datadog):
    no_labels, no_limit = integration("nginx", True), index("main", None, limited=limited)
    del no_labels["attributes"]["categories"]
    code, evidence, _, _ = run_datadog(
        "log_sources", routes(integrations={"data": [no_labels]}, indexes={"indexes": [no_limit]}))
    summary = evidence["summary"]
    assert (code, evidence["data"]["integrations"][0]["able_to_collect_logs"]) == (0, None)
    assert (summary["integrations_installed"], summary["installed_integrations_able_to_collect_logs"]) == (1, None)
    assert (summary["total_indexes"], summary["indexes_rate_limited"]) == (1, None)
    assert summary["indexes_not_fully_counted"] == ["main"]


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
