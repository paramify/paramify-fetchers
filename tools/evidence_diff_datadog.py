"""A fake Datadog for tools/evidence_diff.py: runs one fetcher file against it, in this process.

Usage (evidence_diff.py does this): python -I tools/evidence_diff_datadog.py <fetcher.py> <scenario>
No network and no credentials: requests.request and requests.get are replaced before the
fetcher runs. Covers /api/v1/hosts (start/count), /api/v2/containers (cursor), /api/v1/monitor
(id_offset or page, with page_size) with its downtimes, notification rules and policies, the page[number] lists (service definitions, security rules, suppressions), the
incidents offset walk and each incident's timeline cells, the signals search (POST, cursor), and
the single reads of the SIEM fetchers (notification rules, content pack states, webhooks) and the
log configuration reads (archives, custom destinations, indexes, pipelines) and the log source reads (the integrations
catalog and the count of logs by source) and the Sensitive Data Scanner configuration; any other path raises AssertionError and
is counted as UNMODELED in the run's last line. The golden check doesn't count a run with any, since a
fetcher's `except Exception` turns that AssertionError into an ordinary error. A 429 carries
`X-RateLimit-Reset: 2`. time.sleep is replaced too, so a retry costs no time; the total wait
is printed, not compared. `later_page_short` serves half of the hosts page at start=1000, with
status 200 and the full `total_matching`, so the walk ends early with no error; the other
endpoints serve that scenario as `happy`. `later_page_repeats_a_host` moves the hosts list one
place from start=1000 on, so each later page starts with the host the page before ended on; in
`later_page_repeats_and_skips_a_host` the move is a host that joined and sorts first, so the later
pages' `total_matching` counts one host the walk never reads. The other endpoints serve both as
`happy`. `hosts_with_blank_aws_id` serves every odd host with no `id` and `aws_id: ""`, which names no
host; the other endpoints serve it as `happy`. `first_page_no_records` and `later_page_no_records`
serve page 0 or page 1 of every list with status 200 and without its record list (the key
removed, or a null body where the list is the body); a single read counts as page 0. Content pack
states and webhooks are not lists and always answer.
"""

from __future__ import annotations

import os
import runpy
import sys
from datetime import datetime, timedelta, timezone
from typing import Any, Optional
from urllib.parse import urlparse

SCENARIOS = [
    "happy", "empty", "later_page_500", "later_page_conn_error", "first_page_conn_error",
    "first_page_401", "first_page_403", "first_page_500", "first_page_bad_json", "missing_key",
    "first_page_429", "later_page_429", "later_page_429_then_ok", "later_page_short",
    "first_page_no_records", "later_page_no_records",
    "later_page_repeats_a_host", "later_page_repeats_and_skips_a_host", "hosts_with_blank_aws_id",
]
# The signals search and the log count send their time window, which the evidence repeats.
VOLATILE = {"date_range", "window_start", "window_end", "last_log_hour"}
NO_RECORDS = {"first_page_no_records": 0, "later_page_no_records": 1}
# Hosts the later pages count beyond the list: a joined host that sorts first is counted and never read.
MOVED_HOSTS = {"later_page_repeats_a_host": 0, "later_page_repeats_and_skips_a_host": 1}

HOSTS = [{"id": i, "name": f"host-{i}", "aliases": [f"i-{i:010x}"] if i % 3 == 0 else [],
          "meta": {"platform": ["linux", "windows"][i % 2], "agent_version": ["7.50.0", "7.48.1"][i % 5 == 0],
                   "agent_checks": [["disk", "disk", "", ["OK", "WARNING", "ERROR"][i % 3], "", "", []]]},
          "last_reported_time": 1765000000 + i, "up": i % 7 != 0, "is_muted": i % 11 == 0,
          "tags_by_source": {}} for i in range(2345)]
BLANK_ID_HOSTS = [{**{k: v for k, v in h.items() if k != "id"}, "aws_id": ""} if i % 2 else h for i, h in enumerate(HOSTS)]
CONTAINERS = [{"attributes": {"container_id": f"ctr-{i}", "name": f"app-{i}", "host": f"host-{i % 40}",
                              "image_name": f"registry.example/app{i % 7}", "image_tags": ["1.0"],
                              "image_digest": None if i % 13 == 0 else f"sha256:{i:064x}",
                              "state": "running" if i % 17 else "exited", "started_at": "2026-12-01T00:00:00Z",
                              "tags": [f"env:{['prod', 'stage'][i % 2]}", f"kube_namespace:ns{i % 3}", "secret=x"]}}
              for i in range(2345)]
MONITORS = [{"id": i, "name": f"m{i}", "type": "metric alert", "overall_state": ["OK", "Alert"][i % 9 == 0],
             "message": "@pagerduty-ops" if i % 5 else "no one", "tags": [f"team:t{i % 3}"], "multi": False,
             "draft_status": "draft" if i % 50 == 7 else "published", "priority": 3, "options": {"renotify_interval": 60},
             "created": "2026-01-10T00:00:00.000000+00:00", "modified": "2026-06-10T00:00:00.000000+00:00"}
            for i in range(1, 251)]
DOWNTIMES = [{"id": f"dt-{i}", "type": "downtime", "attributes": {
    "status": "active", "scope": ["*", "env:dev"][i % 2], "monitor_identifier": {"monitor_id": i} if i else {
        "monitor_tags": ["team:t2"]}, "schedule": {"start": "2026-12-01T00:00:00+00:00", "end": None},
    "created": "2026-12-01T00:00:00+00:00", "modified": "2026-12-01T00:00:00+00:00"}} for i in range(4)]
MONITOR_RULES = [{"id": "mnr-1", "type": "monitor-notification-rule", "attributes": {
    "name": "team t1", "filter": {"tags": ["team:t1"]}, "recipients": ["slack-ops"]}}]
MONITOR_POLICIES = [{"id": "pol-1", "type": "monitor-config-policy", "attributes": {
    "policy_type": "tag", "policy": {"tag_key": "team", "tag_key_required": True, "valid_tag_values": ["t1"]}}}]
SERVICES = [{"attributes": {"schema": {"dd-service": f"svc-{i}", "team": [None, "payments"][i % 4 > 0],
                                       "languages": ["python"], "contacts": [{"type": "email"}] if i % 3 else []}}}
            for i in range(250)]
RULES = [{"id": f"rule-{i}", "name": f"rule {i}", "type": ["log_detection", "workload_security"][i % 10 == 0],
          "isEnabled": i % 6 > 0, "isDefault": i % 5 == 0, "createdAt": 1764547200000, "updatedAt": 1764547200000,
          "cases": [{"status": "high", "notifications": ["@slack-secops"] + (["@webhook-soc"] if i == 1 else [])}],
          "queries": [{"query": "source:cloudtrail"}], "options": {"detectionMethod": "threshold"}}
         for i in range(250)]
SUPPRESSIONS = [{"id": f"sup-{i}", "attributes": {"name": f"sup {i}", "enabled": i % 2 == 0}} for i in range(150)]
NOTIFICATION_RULES = [{"id": "nr-1", "attributes": {"name": "to soc", "enabled": True, "targets": ["@pagerduty-soc"]}}]
CONTENT_PACKS = {"data": [{"attributes": {"details": {"type": "logs"}}}], "meta": {"sku": "add_on_2024"}}
# Inside every lookback window; the evidence doesn't repeat it.
CREATED = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
INCIDENTS = [{"id": f"inc-{i}", "attributes": {"title": f"incident {i}", "created": CREATED, "severity": "SEV-3",
                                               "state": ["active", "resolved"][i % 2],
                                               "detected": "2026-12-01T00:00:00.000Z"}} for i in range(250)]
SIGNALS = [{"id": f"sig-{i}", "attributes": {"timestamp": "2026-12-01T00:00:00Z", "attributes": {
    "status": "high", "workflow": {"triage": {"state": "open"}, "rule": {"id": "r1", "name": "rule 1"}}}}}
    for i in range(250)]
ARCHIVE_DESTINATIONS = [{"type": "s3", "bucket": "dd-archive", "path": "/logs", "storage_class": "STANDARD_IA",
                         "encryption": {"type": "SSE_KMS", "key": "arn:aws:kms:us-east-1:000000000000:key/example"},
                         "integration": {"account_id": "000000000000", "role_name": "DatadogArchive"}},
                        {"type": "azure", "container": "dd-archive", "storage_account": "ddarchive", "path": "/logs",
                         "region": "eastus", "integration": {"client_id": "example-client", "tenant_id": "example-tenant"}},
                        {"type": "gcs", "bucket": "dd-archive-gcs", "path": "/logs",
                         "integration": {"client_email": "archive@example.com", "project_id": "example-project"}}]
CUSTOM_DESTINATIONS = [{"id": f"cd-{i}", "type": "custom_destination", "attributes": {
    "name": f"destination {i}", "enabled": i == 0, "query": "source:nginx", "forward_tags": True,
    "forwarder_destination": {"type": "http", "endpoint": f"https://logs{i}.example.com/intake", "auth": {"type": "basic"}}}}
    for i in range(2)]
ARCHIVES = [{"type": "archives", "id": f"arch-{i}", "attributes": {
    "name": f"archive {i}", "query": ["*", "source:cloudtrail"][i % 2], "include_tags": i % 2 == 0,
    "state": ["WORKING", "WORKING_AUTH_LEGACY", "FAILING", "UNKNOWN"][i % 4],
    "rehydration_max_scan_size_in_gb": [100, None][i % 2], "rehydration_tags": ["team:security"],
    "destination": ARCHIVE_DESTINATIONS[i % 3]}} for i in range(5)]
LOG_INDEXES = [{"name": name, "filter": {"query": query}, "num_retention_days": days, "daily_limit": 300000000,
                "is_rate_limited": False, "exclusion_filters": [
                    {"name": "health checks", "is_enabled": name == "main",
                     "filter": {"query": "@http.url:health", "sample_rate": 0.9}}] if name != "audit" else []}
               for name, query, days in [("main", "*", 15), ("audit", "source:cloudtrail", 365), ("debug", "env:dev", 3)]]
# The API's own keys (is_enabled, is_read_only), as Datadog's reference names them.
PIPELINES = [{"id": f"pl-{i}", "type": "pipeline", "name": f"pipeline {i}", "is_enabled": i % 4 > 0,
              "is_read_only": i % 5 == 0, "filter": {"query": f"source:app{i}"},
              "processors": [{"type": "grok-parser", "name": "parse", "is_enabled": True}] * (i % 3) + ([
                  {"type": "exclude-attribute", "name": "drop token", "is_enabled": True, "attribute_to_exclude": "token"},
                  {"type": "pipeline", "name": "inner", "is_enabled": False, "filter": {"query": "env:dev"}, "processors": [
                      {"type": "string-builder-processor", "name": "blank email", "is_enabled": True,
                       "target": "usr.email", "template": "[removed]"}]}] if i == 5 else [])}
             for i in range(8)]
INTEGRATIONS = [{"type": "integration", "id": f"int-{i}", "attributes": {
    "title": f"Integration {i}", "description": "synthetic", "installed": i % 4 == 0,
    "categories": ["Category::Log Collection"] if i % 8 == 0 else ["Category::Metrics"]}} for i in range(40)]
SCANNER_RULES = [{"id": f"sds-r{i}", "type": "sensitive_data_scanner_rule", "attributes": {
    "name": f"rule {i}", "is_enabled": i != 3, "priority": 1, "pattern": "example-[0-9]+",
    "suppressions": {"starts_with": [], "ends_with": [], "exact_match": ["example-0"], "use_recommended_suppressions": False},
    "included_keyword_configuration": {"keywords": ["example"], "character_count": 30}, "namespaces": [], "excluded_namespaces": [],
    "text_replacement": [{"type": "replacement_string", "replacement_string": "[redacted]", "should_save_match": i == 4},
                         {"type": "hash"}][i % 2]},
    "relationships": {"group": {"data": {"id": f"sds-g{i // 3}", "type": "sensitive_data_scanner_group"}}}}
    for i in range(6)]
SCANNER_GROUPS = [{"id": f"sds-g{g}", "type": "sensitive_data_scanner_group", "attributes": {
    "name": f"group {g}", "is_enabled": True, "filter": {"query": "*"}, "product_list": [["logs", "apm"], ["rum"]][g],
    "samplings": [{"product": p, "rate": 100} for p in [["logs", "apm"], ["rum"]][g]]},
    "relationships": {"rules": {"data": [{"id": f"sds-r{i}", "type": "sensitive_data_scanner_rule"}
                                         for i in range(g * 3, g * 3 + 3)]}}} for g in range(2)]


def log_counts(by_hour: bool) -> list:
    """Logs by source, as the aggregate call groups them: one source stopped sending 50 hours ago."""
    hour = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    return [{"by": {"source": source}, "computes": {"c0": [
        {"time": (hour - timedelta(hours=last + h)).strftime("%Y-%m-%dT%H:%M:%S.000Z"), "value": 10}
        for h in range(hours)] if by_hour else 10 * hours}}
        for source, last, hours in [("nginx", 1, 40), ("cloudtrail", 1, 90), ("vault", 50, 5)]]


class Response:
    def __init__(self, status: int, body: Any = None) -> None:
        self.status_code, self._body, self.headers, self.content = status, body, {}, b"x"
        if status == 429:
            self.headers["X-RateLimit-Reset"] = "2"

    def raise_for_status(self) -> None:
        import requests
        if self.status_code >= 400:
            raise requests.exceptions.HTTPError(f"{self.status_code} Error", response=self)

    def json(self) -> Any:
        if isinstance(self._body, Exception):
            raise self._body
        return self._body


def fake_datadog(scenario: str, calls: dict):
    import requests

    def failure(page: int) -> Optional[Response]:
        if scenario == "later_page_429_then_ok":
            if page == 1 and not calls.get("limited"):  # only the first request for the second page
                calls["limited"] = 1
                return Response(429, {"errors": ["Rate limit exceeded"]})
            return None
        if scenario == "later_page_429" and page > 0:
            return Response(429, {"errors": ["Rate limit exceeded"]})
        if page == 0:
            if scenario == "first_page_conn_error":
                raise requests.exceptions.ConnectionError("connection refused")
            status = {"first_page_401": 401, "first_page_403": 403, "first_page_500": 500,
                      "first_page_429": 429}.get(scenario)
            if status:
                return Response(status, {"errors": ["synthetic"]})
            if scenario == "first_page_bad_json":
                return Response(200, ValueError("Expecting value: line 1 column 1"))
        elif scenario == "later_page_500":
            return Response(500, {"errors": ["synthetic"]})
        elif scenario == "later_page_conn_error":
            raise requests.exceptions.ConnectionError("connection reset")
        return None

    def records(page: int, body: Any, key: Optional[str] = "data") -> Response:
        """A 200 page; in the no-records scenarios, without its record list on that page."""
        if NO_RECORDS.get(scenario) == page:
            body = None if key is None else {k: v for k, v in body.items() if k != key}
        return Response(200, body)

    def numbered(params: Any, rows: list) -> Response:
        page, size = int(params.get("page[number]", 0)), int(params.get("page[size]", 100))
        return failure(page) or records(page, {"data": rows[page * size:(page + 1) * size], "meta": {}})

    def call(method: str, url: str, params: Any = None, json: Any = None, **_: Any) -> Response:
        calls["n"] += 1
        params = params or {}
        path, empty = urlparse(url).path, scenario == "empty"
        if path == "/api/v1/hosts":
            start, count = int(params.get("start", 0)), int(params.get("count", 100))
            rows: list = [] if empty else BLANK_ID_HOSTS if scenario == "hosts_with_blank_aws_id" else HOSTS
            if scenario == "later_page_short" and start == 1000:
                count //= 2  # a short page with no error: the walk stops here, short of total_matching
            moved = scenario in MOVED_HOSTS and start > 0  # the list moved one place after page 0
            low, total = (start - 1, len(rows) + MOVED_HOSTS[scenario]) if moved else (start, len(rows))
            return failure(start // 1000) or records(start // 1000, {"host_list": rows[low:low + count],
                                                                     "total_matching": total}, "host_list")
        if path == "/api/v2/containers":
            size, cursor = int(params.get("page[size]", 1000)), params.get("page[cursor]")
            page = int(cursor[1:]) if cursor else 0
            rows = [] if empty else CONTAINERS
            more = (page + 1) * size < len(rows)
            return failure(page) or records(page, {"data": rows[page * size:(page + 1) * size],
                                                   "meta": {"pagination": {"next_cursor": f"c{page + 1}" if more else None}}})
        if path == "/api/v1/monitor":
            size, after = int(params.get("page_size", 100)), params.get("id_offset")
            rows = [] if empty else MONITORS
            first = int(params.get("page", 0)) * size if after is None else sum(m["id"] <= int(after) for m in rows)
            page = -(-first // size)
            return failure(page) or records(page, rows[first:first + size], None)
        if path == "/api/v2/downtime":
            rows = [] if empty else DOWNTIMES
            return failure(0) or records(0, {"data": rows, "meta": {"page": {"total_filtered_count": len(rows)}}})
        if path == "/api/v2/monitor/notification_rule":
            return failure(0) or records(0, {"data": [] if empty else MONITOR_RULES})
        if path == "/api/v2/monitor/policy":
            return failure(0) or records(0, {"data": [] if empty else MONITOR_POLICIES})
        if path == "/api/v2/services/definitions":
            return numbered(params, [] if empty else SERVICES)
        if path == "/api/v2/security_monitoring/rules":
            return numbered(params, [] if empty else RULES)
        if path == "/api/v2/security_monitoring/configuration/suppressions":
            return numbered(params, [] if empty else SUPPRESSIONS)
        if path == "/api/v2/incidents":
            offset, size = int(params.get("page[offset]", 0)), int(params.get("page[size]", 100))
            rows = [] if empty else INCIDENTS
            return failure(offset // size) or records(offset // size, {"data": rows[offset:offset + size],
                                                                       "meta": {"pagination": {"offset": offset}}})
        if path.startswith("/api/v2/incidents/") and path.endswith("/relationships/timeline_cells"):
            cell = {"id": f"cell-{path.split('/')[4]}", "attributes": {
                "cell_type": "markdown", "created": "2026-12-01T00:00:00Z", "content": {"content": "paged on-call"}}}
            return failure(0) or records(0, {"data": [cell]})
        if path == "/api/v2/security_monitoring/signals/search" and method == "POST":
            cursor, size = (json or {}).get("page", {}).get("cursor"), (json or {}).get("page", {}).get("limit", 100)
            page = int(cursor[1:]) if cursor else 0
            rows = [] if empty else SIGNALS
            more = (page + 1) * size < len(rows)
            return failure(page) or records(page, {"data": rows[page * size:(page + 1) * size],
                                                   "meta": {"page": {"after": f"c{page + 1}" if more else None}}})
        if path == "/api/v2/security/signals/notification_rules":
            return failure(0) or records(0, {"data": [] if empty else NOTIFICATION_RULES})
        if path == "/api/v2/security_monitoring/content_packs/states":
            return Response(200, CONTENT_PACKS)
        if path.startswith("/api/v1/integration/webhooks/configuration/webhooks/"):
            return Response(200, {"name": path.rsplit("/", 1)[1], "url": "https://hooks.example.invalid/soc"})
        if path == "/api/v2/logs/config/archives":
            return failure(0) or records(0, {"data": [] if empty else ARCHIVES})
        if path == "/api/v2/logs/config/custom-destinations":
            return failure(0) or records(0, {"data": [] if empty else CUSTOM_DESTINATIONS})
        if path == "/api/v1/logs/config/indexes":
            return failure(0) or records(0, {"indexes": [] if empty else LOG_INDEXES}, "indexes")
        if path == "/api/v1/logs/config/pipelines":
            return failure(0) or records(0, [] if empty else PIPELINES, None)
        if path == "/api/v2/integrations":
            return failure(0) or records(0, {"data": INTEGRATIONS})
        if path == "/api/v2/logs/analytics/aggregate" and method == "POST":
            kinds = {c.get("type", "total") for c in (json or {})["compute"]}
            if len(kinds) > 1:
                return Response(400, {"errors": ["Unexpected timeseries query with non timeseries computes"]})
            return failure(0) or records(0, {"data": {"buckets": [] if empty else log_counts(kinds == {"timeseries"})},
                                             "meta": {"status": "done"}})
        if path == "/api/v2/sensitive-data-scanner/config":
            named = [] if empty else [{"id": g["id"], "type": g["type"]} for g in SCANNER_GROUPS]
            return failure(0) or records(0, {"data": {"id": "sds", "relationships": {"groups": {"data": named}}},
                                             "included": [] if empty else SCANNER_GROUPS + SCANNER_RULES})
        calls["unmodeled"] += 1
        raise AssertionError(f"the fake doesn't serve {method} {url}")

    return call


def main(fetcher: str, scenario: str) -> int:
    import time

    import requests

    calls: dict = {"n": 0, "unmodeled": 0}
    slept: list = []
    fake = fake_datadog(scenario, calls)
    time.sleep = slept.append
    requests.request = fake
    requests.get = lambda url, **kw: fake("GET", url, **kw)
    os.environ.update({"DATADOG_API_KEY": "fake-api-key", "DATADOG_APP_KEY": "fake-app-key",
                       "DATADOG_BASE_URL": "https://api.datadog.example.invalid"})
    if scenario == "missing_key":
        os.environ.pop("DATADOG_APP_KEY")
    code: object = 0
    try:
        runpy.run_path(fetcher, run_name="__main__")
    except SystemExit as exc:
        code = exc.code or 0
        if not isinstance(code, int):
            code = repr(code)  # a message with a newline stays on the EXIT line
    except Exception as exc:  # noqa: BLE001 - a traceback is a result the golden check compares
        code = f"1 (traceback: {type(exc).__name__})"
    # on a line of its own, even after output with no trailing newline
    print(f"\nEXIT {code} REQUESTS {calls['n']} WAITED {sum(slept):g}s UNMODELED {calls['unmodeled']}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
