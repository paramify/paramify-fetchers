"""elastic_log_source_freshness: silent, empty and future-dated data streams, and reads that fail."""

from __future__ import annotations

import pytest
from tests.elastic_fake import REFUSED, FakeClient, cluster, load

fetcher = load("log_source_freshness")
NOW = 1_800_000_000_000
MINUTE = 60_000
STREAMS = {
    "logs-fresh": NOW - MINUTE,
    "logs-nanos": (NOW - MINUTE) * 1_000_000,
    "logs-silent": NOW - 61 * MINUTE,
    "logs-empty": 0,
    "logs-future": NOW + 3650 * 1440 * MINUTE,
    "logs-skew": NOW + 5 * MINUTE,
    ".hidden": NOW - 9999 * MINUTE,
}


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    monkeypatch.setattr(fetcher, "now_ms", lambda: NOW)


def collect(window=60, serverless=False, **changes):
    state = cluster(["filebeat-old", ".internal"], STREAMS)
    state["metadata"]["data_stream"]["data_stream"][".hidden"]["hidden"] = True
    stats = {"_shards": {"failed": 0}, "data_streams": [{"data_stream": n, "maximum_timestamp": t} for n, t in STREAMS.items()]}
    client = FakeClient({"/_cluster/state/metadata": state, "/_data_stream/*/_stats": stats,
                         "/_data_stream/*": {"data_streams": [{"name": n} for n in STREAMS]}, **changes}, serverless)
    return client, fetcher.collect(client, {"max_silence_minutes": window})


def test_a_full_run(assert_summary_documented):
    client, result = collect()
    summary = result["summary"]
    assert not client.failures
    assert summary["data_streams_total"] == 6 and summary["hidden_data_streams_total"] == 1
    assert summary["fresh"] == 3 and summary["silent"] == ["logs-silent"]
    assert summary["no_events"] == ["logs-empty"] and summary["future_dated"] == ["logs-future"]
    assert summary["indices_outside_data_streams"] == 1
    assert_summary_documented("elastic/log_source_freshness", summary)


def test_a_part_of_a_minute_over_the_window_is_silent():
    late = {"_shards": {"failed": 0}, "data_streams": [{"data_stream": n, "maximum_timestamp": NOW - 60 * MINUTE - 59_000} for n in STREAMS]}
    summary = collect(**{"/_data_stream/*/_stats": late})[1]["summary"]
    assert summary["fresh"] == 0 and len(summary["silent"]) == 6


def test_nanoseconds_are_read_as_the_same_time():
    rows = {r["name"]: r for r in collect()[1]["data_streams"]}
    assert rows["logs-nanos"]["newest_event_at"] == rows["logs-fresh"]["newest_event_at"]


def test_a_future_event_never_counts_as_fresh_even_with_a_long_window():
    result = collect(window=10**9)[1]
    assert result["summary"]["future_dated"] == ["logs-future"] and result["summary"]["fresh"] == 4


def test_without_a_window_silence_is_not_judged():
    summary = collect(window=None)[1]["summary"]
    assert summary["fresh"] is None and summary["silent"] is None and summary["future_dated"] == ["logs-future"]


@pytest.mark.parametrize("path", ["/_cluster/state/metadata", "/_data_stream/*/_stats"])
def test_a_refused_read_gives_null_and_a_failure(path):
    client, result = collect(**{path: REFUSED})
    assert client.failures and result["data_streams"] is None
    assert all(result["summary"][k] is None for k in ("data_streams_total", "fresh", "silent", "no_events", "future_dated"))


def test_a_shard_that_did_not_answer_fails_the_run():
    client, result = collect(**{"/_data_stream/*/_stats": {"_shards": {"failed": 1}, "data_streams": []}})
    assert client.failures[0]["type"] == "PartialStatistics" and result["summary"]["silent"] is None


def test_a_stream_the_credential_cannot_see_fails_the_run():
    client, result = collect(**{"/_data_stream/*/_stats": {"_shards": {"failed": 0}, "data_streams": []}})
    assert "logs-silent" in client.failures[0]["message"] and result["summary"]["data_streams_total"] is None


def test_serverless_names_what_it_lacks():
    client, result = collect(serverless=True)
    assert not client.failures and result["summary"]["indices_outside_data_streams"] is None and client.not_available
