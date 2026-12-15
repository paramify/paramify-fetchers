"""A fake Datadog for tools/evidence_diff.py: runs one fetcher file against it, in this process.

Usage (evidence_diff.py does this): python -I tools/evidence_diff_datadog.py <fetcher.py> <scenario>
No network and no credentials: requests.request and requests.get are replaced before the
fetcher runs. Covers /api/v1/hosts (start/count), /api/v2/containers (cursor) and
/api/v1/monitor (page/page_size); any other path raises AssertionError and is counted as
UNMODELED in the run's last line. The golden check doesn't count a run with any, since a
fetcher's `except Exception` turns that AssertionError into an ordinary error. A 429 carries
`X-RateLimit-Reset: 2`. time.sleep is replaced too, so a retry costs no time; the total wait
is printed, not compared. `later_page_short` serves half of the hosts page at start=1000, with
status 200 and the full `total_matching`, so the walk ends early with no error; the other
endpoints serve that scenario as `happy`. `later_page_repeats_a_host` moves the hosts list one
place from start=1000 on, so each later page starts with the host the page before ended on; in
`later_page_repeats_and_skips_a_host` the move is a host that joined and sorts first, so the later
pages' `total_matching` counts one host the walk never reads. The other endpoints serve both as
`happy`.
"""

from __future__ import annotations

import os
import runpy
import sys
from typing import Any, Optional
from urllib.parse import urlparse

SCENARIOS = [
    "happy", "empty", "later_page_500", "later_page_conn_error", "first_page_conn_error",
    "first_page_401", "first_page_403", "first_page_500", "first_page_bad_json", "missing_key",
    "first_page_429", "later_page_429", "later_page_429_then_ok", "later_page_short",
    "later_page_repeats_a_host", "later_page_repeats_and_skips_a_host",
]
# Hosts the later pages count beyond the list: a joined host that sorts first is counted and never read.
MOVED_HOSTS = {"later_page_repeats_a_host": 0, "later_page_repeats_and_skips_a_host": 1}

HOSTS = [{"id": i, "name": f"host-{i}", "aliases": [f"i-{i:010x}"] if i % 3 == 0 else [],
          "meta": {"platform": ["linux", "windows"][i % 2], "agent_version": ["7.50.0", "7.48.1"][i % 5 == 0],
                   "agent_checks": [["disk", "disk", "", ["OK", "WARNING", "ERROR"][i % 3], "", "", []]]},
          "last_reported_time": 1765000000 + i, "up": i % 7 != 0, "is_muted": i % 11 == 0,
          "tags_by_source": {}} for i in range(2345)]
CONTAINERS = [{"attributes": {"container_id": f"ctr-{i}", "name": f"app-{i}", "host": f"host-{i % 40}",
                              "image_name": f"registry.example/app{i % 7}", "image_tags": ["1.0"],
                              "image_digest": None if i % 13 == 0 else f"sha256:{i:064x}",
                              "state": "running" if i % 17 else "exited", "started_at": "2026-12-01T00:00:00Z",
                              "tags": [f"env:{['prod', 'stage'][i % 2]}", f"kube_namespace:ns{i % 3}", "secret=x"]}}
              for i in range(2345)]
MONITORS = [{"id": i, "name": f"m{i}", "type": "metric alert", "overall_state": ["OK", "Alert"][i % 9 == 0],
             "message": "@pagerduty-ops"} for i in range(250)]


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

    def call(method: str, url: str, params: Any = None, **_: Any) -> Response:
        calls["n"] += 1
        params = params or {}
        path, empty = urlparse(url).path, scenario == "empty"
        if path == "/api/v1/hosts":
            start, count = int(params.get("start", 0)), int(params.get("count", 100))
            rows: list = [] if empty else HOSTS
            if scenario == "later_page_short" and start == 1000:
                count //= 2  # a short page with no error: the walk stops here, short of total_matching
            moved = scenario in MOVED_HOSTS and start > 0  # the list moved one place after page 0
            low, total = (start - 1, len(rows) + MOVED_HOSTS[scenario]) if moved else (start, len(rows))
            return failure(start // 1000) or Response(200, {"host_list": rows[low:low + count],
                                                            "total_matching": total})
        if path == "/api/v2/containers":
            size, cursor = int(params.get("page[size]", 1000)), params.get("page[cursor]")
            page = int(cursor[1:]) if cursor else 0
            rows = [] if empty else CONTAINERS
            more = (page + 1) * size < len(rows)
            return failure(page) or Response(200, {"data": rows[page * size:(page + 1) * size],
                                                   "meta": {"pagination": {"next_cursor": f"c{page + 1}" if more else None}}})
        if path == "/api/v1/monitor":
            page, size = int(params.get("page", 0)), int(params.get("page_size", 100))
            rows = [] if empty else MONITORS
            return failure(page) or Response(200, rows[page * size:(page + 1) * size])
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
    except Exception as exc:  # noqa: BLE001 - a traceback is a result the golden check compares
        code = f"1 (traceback: {type(exc).__name__})"
    print(f"EXIT {code} REQUESTS {calls['n']} WAITED {sum(slept):g}s UNMODELED {calls['unmodeled']}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
