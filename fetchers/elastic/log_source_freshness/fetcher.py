#!/usr/bin/env python3
"""The newest event time of each Elasticsearch data stream, read from statistics and never from the events."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "_shared"))
from elastic_client import count, iso, names, now_ms, positive_int, run  # noqa: E402

NAME = "elastic_log_source_freshness"
CONFIG = {"max_silence_minutes": ("ELASTIC_MAX_SILENCE_MINUTES", None, positive_int)}
CLOCK_SKEW_MINUTES = 10
NANOSECONDS_FROM = 1e15  # as milliseconds this is the year 33658


def event_ms(value):
    """The newest event in milliseconds, or None for none. A date_nanos timestamp field reports nanoseconds."""
    if not value:
        return None
    return value / 1e6 if value >= NANOSECONDS_FROM else value


def stream_row(stats, info, now, window):
    newest = event_ms(stats["maximum_timestamp"])
    minutes = None if newest is None else int((now - newest) // 60000)
    if newest is None:
        status = "no_events"
    elif minutes < -CLOCK_SKEW_MINUTES:
        status = "future_dated"
    elif window is None:
        status = None
    else:
        status = "silent" if now - newest > window * 60000 else "fresh"  # minutes are rounded down
    return {
        "name": stats["data_stream"],
        "hidden": bool(info.get("hidden")),
        "newest_event_at": iso(newest),
        "minutes_since_newest_event": minutes,
        "max_silence_minutes": window,
        "status": status,
        "backing_indices": stats.get("backing_indices"),
        "store_size_bytes": stats.get("store_size_bytes"),
    }


def summarize(rows, standalone, window):
    shown = None if rows is None else [r for r in rows if not r["hidden"]]
    judged = shown if window is not None else None
    dated = [r["newest_event_at"] for r in shown or [] if r["status"] not in ("no_events", "future_dated") and r["newest_event_at"]]
    return {
        "data_streams_total": count(shown),
        "hidden_data_streams_total": count(rows, lambda r: r["hidden"]),
        "indices_outside_data_streams": standalone,
        "fresh": count(judged, lambda r: r["status"] == "fresh"),
        "silent": names(judged, lambda r: r["status"] == "silent"),
        "no_events": names(shown, lambda r: r["status"] == "no_events"),
        "future_dated": names(shown, lambda r: r["status"] == "future_dated"),
        "oldest_newest_event_at": min(dated, default=None),
    }


def collect(client, config):
    window = config["max_silence_minutes"]
    if client.serverless:
        client.unavailable("indices outside data streams", "Elastic Cloud Serverless has no cluster state API")
        listed = client.get("/_data_stream/*", expand_wildcards="all")
        streams = None if listed is None else {s["name"]: s for s in listed["data_streams"]}
        standalone = None
    else:
        cluster = client.cluster_names()
        indices, streams = cluster or (None, None)
        in_streams = {i["index_name"] for s in (streams or {}).values() for i in s.get("indices") or []}
        standalone = count(indices, lambda n: not (n.startswith(".") or n in in_streams or indices[n].get("system")))
    stats = client.get("/_data_stream/*/_stats", expand_wildcards="all")

    rows = None
    if stats is not None and streams is not None:
        failed = (stats.get("_shards") or {}).get("failed")
        if failed:
            client.fail("GET /_data_stream/*/_stats", "PartialStatistics",
                        f"{failed} shard(s) did not answer, so the newest event can be missing", "partial_failure")
        elif client.check_complete("data streams", [s["data_stream"] for s in stats["data_streams"]], streams):
            now = now_ms()
            rows = [stream_row(s, streams.get(s["data_stream"]) or {}, now, window)
                    for s in sorted(stats["data_streams"], key=lambda s: s["data_stream"])]
    return {"summary": summarize(rows, standalone, window), "data_streams": rows}


if __name__ == "__main__":
    sys.exit(run(NAME, collect, CONFIG))
