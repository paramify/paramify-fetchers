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


def by_hour(body: Dict[str, Any]) -> bool:
    return body["compute"][0]["type"] == "timeseries"


def log_counts(logs: Any, hourly: Any = None) -> Any:
    """Datadog's two answers from one page: the totals, then the hourly counts, or `hourly` in their place."""
    def reply(params: Any, body: Dict[str, Any]) -> Any:
        answer = logs if hourly is None or not by_hour(body) else hourly
        answer = answer(params, body) if callable(answer) else answer
        data = answer.get("data") if isinstance(answer, dict) else None
        if not isinstance(data, dict) or "buckets" not in data:
            return answer
        kind = list if by_hour(body) else int
        return {**answer, "data": {"buckets": [
            {**b, "computes": {"c0": v for v in b["computes"].values() if isinstance(v, kind)}} if b else b
            for b in data["buckets"]]}}
    return reply


def page(buckets: List[Dict[str, Any]], **meta: Any) -> Dict[str, Any]:
    return {"data": {"buckets": buckets}, "meta": {"status": "done", **meta}}


def integration(name: str, installed: Any, *categories: str) -> Dict[str, Any]:
    return {"type": "integration", "id": name, "attributes": {
        "title": name.title(), "installed": installed, "description": "d", "categories": list(categories)}}


def index(name: str, days: Any, flex: Any = None, limited: Any = False) -> Dict[str, Any]:
    return {"name": name, "filter": {"query": "*"}, "num_retention_days": days,
            "num_flex_logs_retention_days": flex, "is_rate_limited": limited}


def routes(hourly: Any = None, **changed: Any) -> Dict[str, Any]:
    good = {
        INTEGRATIONS: {"data": [integration("nginx", True, "Category::Web", "Category::Log Collection"),
                                integration("pagerduty", True, "Category::Notifications"),
                                integration("calico", False, "Category::Log Collection")]},
        AGGREGATE: page([bucket("nginx", {1: 90, 5: 10}), bucket("cloudtrail", {60: 7}), bucket("(no source)", {2: 3})]),
        INDEXES: {"indexes": [index("main", 15), index("debug", 3, limited=True), index("flex-only", 0, flex=90)]},
    }
    served = {**good, **{{"integrations": INTEGRATIONS, "logs": AGGREGATE, "indexes": INDEXES}[k]: v
                         for k, v in changed.items()}}
    return {**served, AGGREGATE: log_counts(served[AGGREGATE], hourly)}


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
    body, hourly = (json for route, _, json in sent if route == AGGREGATE)
    start, end = (datetime.fromisoformat(body["filter"][k]) for k in ("from", "to"))

    assert (start.minute, start.second) == (0, 0)
    assert timedelta(days=3) - timedelta(hours=1) < end - start <= timedelta(days=3)
    assert (body["filter"]["from"], body["filter"]["to"]) == (
        evidence["summary"]["window_start"], evidence["summary"]["window_end"])
    assert body["group_by"] == [{"facet": "source", "limit": 1000, "missing": "(no source)"}]
    assert body["compute"] == [{"aggregation": "count", "type": "total"}]
    assert hourly == {**body, "compute": [{"aggregation": "count", "type": "timeseries", "interval": "1h"}]}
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
    assert evidence["summary"]["quiet_sources"] == []
    assert [((json.get("page") or {}).get("cursor"), by_hour(json)) for route, _, json in sent if route == AGGREGATE] == [
        (None, False), ("c1", False), (None, True), ("c1", True)]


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
    assert sum(route == AGGREGATE for route, _, _ in sent) == 4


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


@pytest.mark.parametrize("computes, problem", [
    ({"c0": 5, "c1": [{"time": "PRIVATE-TEXT", "value": 5}]}, "an hourly count has no time that can be read"),
    ({"c0": 5}, "a source came back without its name or its hourly counts"),
    ({"c1": []}, "a source came back without its name or its count)"),
], ids=["unreadable-hour", "no-hourly-counts", "no-count"])
def test_what_a_source_lacks_is_named_not_quoted(computes, problem, run_datadog):
    _, evidence, _, _ = run_datadog("log_sources", routes(logs=page([{"by": {"source": "nginx"}, "computes": computes}])))
    assert f"record 1: {problem}" in evidence["message"]


def test_one_odd_source_keeps_the_others_but_no_counts(run_datadog):
    _, evidence, _, _ = run_datadog("log_sources", routes(logs=page([bucket("a", {1: 1}), None, bucket("b", {1: 1})])))
    assert [s["source"] for s in evidence["data"]["log_sources"]] == ["a", "b"]
    assert [evidence["summary"][f] for f in LOGS_FIELDS] == [None] * 5


BAD_ANSWERS = {
    "timeout": page([bucket("nginx", {1: 1})], status="timeout"),
    "warning": page([bucket("nginx", {1: 1})], warnings=[{"code": "unknown_index", "title": "results are partial"}]),
    "no-buckets": {"data": {}, "meta": {"status": "done"}},
    "null-data": {"data": None},
    "error-body": {"errors": ["sent with a 200"]},
    "no-counts": page([{"by": {"source": "nginx"}, "computes": {}}]),
    "no-name": page([{"by": {}, "computes": {"c0": 5, "c1": [{"time": hours_ago(1), "value": 5}]}}]),
    "twice-on-a-page": page([bucket("nginx", {1: 1}), bucket("nginx", {1: 4})]),
    "null-source": page([bucket("nginx", {1: 1}), None]),
    "odd-name": page([bucket(["PRIVATE-TEXT"], {1: 1})]),
    "empty-page-with-a-next-one": page([], page={"after": "c1"}),
    "null-status": page([bucket("nginx", {1: 1})], status=None),
    "no-status": {"data": {"buckets": []}, "meta": {}},
    "odd-meta": {"data": {"buckets": []}, "meta": ["PRIVATE-TEXT"]},
    "refused": (403, {"errors": ["Forbidden"]}),
    "server-error": (500, {}),
}


@pytest.mark.parametrize("bad", [*BAD_ANSWERS.values(), page([bucket(f"s{i}", {1: 1}) for i in range(1000)])],
                         ids=[*BAD_ANSWERS, "limit"])
def test_a_partial_or_failed_count_is_never_a_number(bad, run_datadog):
    code, evidence, status, _ = run_datadog(
        "log_sources", routes(logs=bad, hourly=page([bucket("nginx", {1: 1})])), {"DATADOG_EXPECTED_LOG_SOURCES": "okta"})

    assert (code, evidence["status"], status["code"]) == (1, "partial_failure", "partial_failure")
    assert [evidence["summary"][f] for f in (*LOGS_FIELDS, "expected_sources_missing")] == [None] * 6
    assert evidence["summary"]["integrations_installed"] == 2  # the other reads still count
    [failure] = evidence["metadata"]["api_failures"]
    assert failure["operation"] == "Datadog count logs by source"
    assert "PRIVATE-TEXT" not in str(evidence) + str(status)


UNREADABLE_TIME = page([{"by": {"source": "nginx"}, "computes": {"c1": [{"time": "PRIVATE-TEXT", "value": 5}]}}])


@pytest.mark.parametrize("bad", [*BAD_ANSWERS.values(), UNREADABLE_TIME], ids=[*BAD_ANSWERS, "unreadable-time"])
def test_a_failed_hourly_read_keeps_the_counts_and_fails_the_run(bad, run_datadog):
    code, evidence, status, _ = run_datadog("log_sources", routes(hourly=bad), {"DATADOG_EXPECTED_LOG_SOURCES": "nginx okta"})
    summary, sources = evidence["summary"], evidence["data"]["log_sources"]

    assert (code, evidence["status"], status["code"]) == (1, "partial_failure", "partial_failure")
    assert (summary["log_management_state"], summary["total_log_events"], summary["total_sources"],
            summary["log_events_without_source"], summary["expected_sources_missing"]) == ("logs_in_window", 110, 2, 3, ["okta"])
    assert summary["quiet_sources"] is None
    assert [(s["source"], s["log_events"]) for s in sources] == [("nginx", 100), ("cloudtrail", 7), ("(no source)", 3)]
    assert [s[f] for s in sources for f in HOURLY] == [None] * 12
    [failure] = evidence["metadata"]["api_failures"]
    assert failure["operation"] == "Datadog count logs by source and hour"
    assert "PRIVATE-TEXT" not in str(evidence) + str(status)


@pytest.mark.parametrize("hourly", [
    page([bucket("nginx", {1: 90, 5: 10}), None]),
    page([bucket("nginx", {1: 90, 5: 10}), bucket("cloudtrail", {60: 7}), bucket("(no source)", {2: 3}), None]),
    by_cursor({None: page([bucket("nginx", {1: 90, 5: 10})], page={"after": "c1"}), "c1": (500, {})}),
    by_cursor({None: page([bucket("nginx", {1: 90, 5: 10}), bucket("cloudtrail", {60: 7}), bucket("(no source)", {2: 3})],
                          page={"after": "c1"}), "c1": (500, {})}),
], ids=["an-odd-source", "an-odd-source-after-every-source", "a-later-page-fails", "a-later-page-fails-after-every-source"])
def test_an_hourly_read_that_stops_short_keeps_what_it_read_but_names_no_quiet_source(hourly, run_datadog):
    code, evidence, _, _ = run_datadog("log_sources", routes(hourly=hourly))
    nginx = evidence["data"]["log_sources"][0]
    assert (code, evidence["status"]) == (1, "partial_failure")
    assert (nginx["hours_with_logs"], nginx["quiet"]) == (2, False)
    assert (evidence["summary"]["total_log_events"], evidence["summary"]["quiet_sources"]) == (110, None)


def test_logs_that_arrive_between_the_two_reads_are_fine(run_datadog):
    hourly = page([bucket("nginx", {1: 95, 5: 10}), bucket("cloudtrail", {60: 7}), bucket("(no source)", {2: 3})])
    code, evidence, status, _ = run_datadog("log_sources", routes(hourly=hourly))
    nginx = evidence["data"]["log_sources"][0]
    assert (code, status) == (0, None)
    assert (nginx["log_events"], nginx["hours_with_logs"], nginx["quiet"]) == (100, 2, False)
    assert (evidence["summary"]["total_log_events"], evidence["summary"]["quiet_sources"]) == (110, ["cloudtrail"])


def test_a_source_in_only_the_hourly_answer_is_counted_from_it(run_datadog):
    code, evidence, status, _ = run_datadog("log_sources", routes(
        logs=page([bucket("nginx", {1: 9})]), hourly=page([bucket("nginx", {1: 9}), bucket("okta", {0: 2}), bucket("idle", {})])),
        {"DATADOG_EXPECTED_LOG_SOURCES": "okta"})
    summary, [_, okta] = evidence["summary"], evidence["data"]["log_sources"]
    assert (code, status) == (0, None)
    assert (okta["source"], okta["log_events"], okta["hours_with_logs"], okta["quiet"]) == ("okta", 2, 1, False)
    assert (summary["total_log_events"], summary["total_sources"], summary["quiet_sources"]) == (11, 2, [])
    assert summary["expected_sources_missing"] == []


@pytest.mark.parametrize("hourly", [
    page([bucket("nginx", {1: 9}), bucket("okta", {0: 2}), None]),
    by_cursor({None: page([bucket("nginx", {1: 9}), bucket("okta", {0: 2})], page={"after": "c1"}), "c1": (500, {})}),
], ids=["an-odd-source", "a-later-page-fails"])
def test_an_hourly_read_that_stops_short_adds_nothing_to_the_totals(hourly, run_datadog):
    code, evidence, _, _ = run_datadog("log_sources", routes(logs=page([bucket("nginx", {1: 9})]), hourly=hourly))
    assert (code, evidence["status"], evidence["metadata"]["partial_failure"]) == (1, "partial_failure", True)
    assert (evidence["summary"]["total_log_events"], evidence["summary"]["total_sources"]) == (9, 1)
    assert [(s["source"], s["hours_with_logs"]) for s in evidence["data"]["log_sources"]] == [("nginx", 1)]


@pytest.mark.parametrize("cloudtrail", [[], [{"by": {"source": "cloudtrail"}, "computes": {"c1": []}}]],
                         ids=["left-out", "no-hours"])
def test_a_source_in_only_the_totals_has_no_last_log(cloudtrail, run_datadog):
    hourly = page([bucket("nginx", {1: 90, 5: 10}), bucket("(no source)", {2: 3}), *cloudtrail])
    code, evidence, status, _ = run_datadog("log_sources", routes(hourly=hourly))
    nginx, missing, _ = evidence["data"]["log_sources"]
    assert (code, status, nginx["quiet"]) == (0, None, False)
    assert (missing["source"], missing["log_events"], [missing[f] for f in HOURLY]) == ("cloudtrail", 7, [None] * 4)
    assert (evidence["summary"]["total_log_events"], evidence["summary"]["quiet_sources"]) == (110, None)
    assert "unknown for at least one" in evidence["message"]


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
    assert evidence["metadata"]["partial_failure"] is False  # nothing was read, so nothing is partial
    assert len(evidence["metadata"]["api_failures"]) == 3


def test_only_the_totals_answered_is_a_partial_failure(run_datadog):
    refused = (403, {"errors": ["Forbidden"]})
    code, evidence, status, _ = run_datadog("log_sources", routes(hourly=refused, integrations=refused, indexes=refused))
    assert (code, evidence["status"], status["code"]) == (1, "partial_failure", "partial_failure")
    assert evidence["summary"]["total_log_events"] == 110


@pytest.mark.parametrize("env", [
    {"DATADOG_LOG_SOURCES_LOOKBACK_DAYS": "0"},
    {"DATADOG_LOG_SOURCES_LOOKBACK_DAYS": "a week"},
    {"DATADOG_LOG_SOURCES_QUIET_HOURS": "168"},
], ids=["zero", "words", "quiet-as-long-as-the-window"])
def test_a_bad_setting_fails_before_any_request(env, run_datadog):
    code, evidence, status, sent = run_datadog("log_sources", routes(), env)
    assert (code, status["code"], sent) == (1, "bad_config", [])
