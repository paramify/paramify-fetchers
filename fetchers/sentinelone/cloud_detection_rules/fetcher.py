#!/usr/bin/env python3
"""
SentinelOne Cloud Detection Rules

Pulls SentinelOne custom cloud detection rules with last-alert / update
timestamps; enriches with a PowerQuery count of the events that each data
source sent in the last hour, from the Long Running Query API.
"""

import json
import logging
import os
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import requests
from dotenv import load_dotenv

# The shared failure-reporting helper lives in fetchers/_lib/ — the same import
# mechanism as a category `_shared` module, one directory up.
SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))

from fetcher_status import error_text, report_failure  # noqa: E402

logger = logging.getLogger("sentinelone_cloud_detection_rules")

QUERY_PATH = "/sdl/v2/api/queries"
DATA_SOURCES_QUERY = "dataSource.name=* | group Count = count() by dataSource.name | sort -Count"
FORWARD_TAG = "X-Dataset-Query-Forward-Tag"
QUERY_ATTEMPTS = 3
QUERY_DEADLINE_SECONDS = 120
# SentinelOne drops a query that is not polled for 30 seconds.
POLL_SECONDS = 1


class QueryError(Exception):
    """The query gave no complete result. `retry` is True when a new launch can fix it."""

    def __init__(self, message: str, retry: bool = False):
        super().__init__(message)
        self.retry = retry


def current_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"Missing required env var: {name}")
    return value


def http_get(url: str, headers: Dict[str, str], params: Optional[Dict[str, Any]] = None) -> requests.Response:
    return requests.get(url, headers=headers, params=params, timeout=30)


def fetch_all_pages(
    base_url: str,
    headers: Dict[str, str],
    api_failures: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    all_records: List[Dict[str, Any]] = []
    cursor = None
    endpoint = f"{base_url}/web/api/v2.1/cloud-detection/rules"

    while True:
        params = {"cursor": cursor} if cursor else {}
        try:
            response = http_get(endpoint, headers=headers, params=params)
            response.raise_for_status()
            payload = response.json()
            all_records.extend(payload.get("data", []))
            cursor = payload.get("pagination", {}).get("nextCursor")
            if not cursor:
                break
        except requests.exceptions.RequestException as e:
            api_failures.append({"endpoint": endpoint, "type": type(e).__name__, "message": error_text(e)})
            logger.warning("Pagination interrupted: %s", error_text(e))
            break

    return all_records


def query_request(method: str, url: str, headers: Dict[str, str], **kwargs: Any) -> requests.Response:
    try:
        response = requests.request(method, url, headers=headers, timeout=30, **kwargs)
    except requests.exceptions.RequestException as e:
        retry = isinstance(e, (requests.exceptions.ConnectionError, requests.exceptions.Timeout))
        raise QueryError(f"{type(e).__name__}: {error_text(e)}", retry=retry) from None
    status = response.status_code
    if status >= 400:
        # A poll gets a 404 when the query expired; a new launch starts it again.
        retry = status == 429 or status >= 500 or (method == "GET" and status == 404)
        raise QueryError(f"HTTP {status} for {method} {QUERY_PATH}", retry=retry)
    return response


def query_body(response: requests.Response) -> Dict[str, Any]:
    try:
        body = response.json()
    except ValueError:
        body = None
    if not isinstance(body, dict):
        raise QueryError("the query response is not a JSON object")
    return body


def query_values(body: Dict[str, Any]) -> Optional[List[Any]]:
    """The result rows, or None while the query still runs."""
    done, total = body.get("stepsCompleted") or 0, body.get("stepsTotal") or 0
    if not total or done < total:
        return None
    data = body.get("data")
    if not isinstance(data, dict) or not isinstance(data.get("values"), list):
        raise QueryError("the query finished without a result table")
    if body.get("partialResultsDueToTimeLimit") or data.get("partialResultsDueToTimeLimit"):
        raise QueryError("SentinelOne reached its time limit, so the counts are not complete")
    omitted = body.get("omittedEvents") or data.get("omittedEvents")
    if omitted:
        raise QueryError(f"SentinelOne left out {omitted} events, so the counts are not complete")
    return data["values"]


def query_once(url: str, headers: Dict[str, str], request: Dict[str, Any]) -> List[Any]:
    """Launch the query, poll it until it finishes, then delete it."""
    response = query_request("POST", url, headers, json=request)
    body = query_body(response)
    values = query_values(body)
    query_id, tag = body.get("id"), response.headers.get(FORWARD_TAG)
    if not query_id or not tag:
        if values is None:
            raise QueryError(f"the query launch returned no id or no {FORWARD_TAG} header")
        return values

    query_url, headers = f"{url}/{query_id}", {**headers, FORWARD_TAG: tag}
    deadline = time.monotonic() + QUERY_DEADLINE_SECONDS
    try:
        while values is None:
            if time.monotonic() > deadline:
                raise QueryError(f"the query did not finish in {QUERY_DEADLINE_SECONDS} seconds")
            time.sleep(POLL_SECONDS)
            params = {"lastStepSeen": body.get("stepsCompleted") or 0}
            body = query_body(query_request("GET", query_url, headers, params=params))
            values = query_values(body)
        return values
    finally:
        # SentinelOne asks for this. The query also expires, so a failure changes nothing.
        try:
            query_request("DELETE", query_url, headers)
        except QueryError as e:
            logger.debug("Query was not deleted: %s", e)


def fetch_data_sources(api_url: str, api_token: str, api_failures: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The [data source, event count] rows for the last hour, and the scope and window they cover.

    A failure is recorded in `api_failures`, and gives no scope or window, because nothing was covered."""
    url = f"{api_url}{QUERY_PATH}"
    # This API takes the console token as Bearer and refuses ApiToken.
    headers = {"Content-Type": "application/json", "Authorization": f"Bearer {api_token}"}
    end = datetime.now(timezone.utc)
    request = {
        "queryType": "PQ",
        # Every account that the token can read, the same as the rules. Without a scope the result is empty.
        "tenant": True,
        "startTime": (end - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "endTime": end.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "pq": {"query": DATA_SOURCES_QUERY, "resultType": "TABLE"},
    }
    covered = {
        "scope": "every account the token can read",
        "start_time": request["startTime"],
        "end_time": request["endTime"],
    }
    for attempt in range(1, QUERY_ATTEMPTS + 1):
        try:
            values = query_once(url, headers, request)
            if not values:
                # `paramify run` shows a NOTICE line to the user, but not the log of a run that passes.
                print(
                    f"NOTICE: no data source sent events from {request['startTime']} to {request['endTime']} "
                    "in the accounts the token can read; check its scope",
                    flush=True,
                )
            return {"data_sources": values, "data_sources_query": covered}
        except QueryError as e:
            if e.retry and attempt < QUERY_ATTEMPTS:
                time.sleep(2**attempt)
                continue
            message = str(e)
            break
    logger.warning("Data source query failed: %s", message)
    api_failures.append({"endpoint": url, "type": "QueryError", "message": message})
    return {"data_sources": {"status": "error", "message": message}}


def get_cloud_detection_rules(api_url: str, api_token: str) -> Dict[str, Any]:
    api_url = api_url.rstrip("/")
    headers = {"Content-Type": "application/json", "Authorization": f"ApiToken {api_token}"}
    api_failures: List[Dict[str, Any]] = []

    try:
        records = fetch_all_pages(api_url, headers, api_failures)
        if not records:
            return {
                "status": "partial_or_empty",
                "message": "No records found",
                "api_failures": api_failures,
                "retrieved_at": current_timestamp(),
            }

        last_alert_time = [r.get("lastAlertTime") for r in records if "lastAlertTime" in r]
        last_updated_at = [r.get("updatedAt") for r in records if "updatedAt" in r]
        last_activity_list = [
            max(t for t in [r.get("lastAlertTime"), r.get("updatedAt")] if t)
            for r in records
            if r.get("lastAlertTime") or r.get("updatedAt")
        ]

        result = {
            "status": "success",
            "api_endpoint": f"{api_url}/web/api/v2.1/cloud-detection/rules",
            "record_count": len(records),
            "api_failures": api_failures,
            "data": records,
            "analysis": {
                "total_custom_detection_rules": len(records),
                "rules_never_triggered_count": sum(1 for t in last_alert_time if t is None),
                "last_alert_times": last_alert_time,
                "last_updated_at": last_updated_at,
                "last_activity_time": last_activity_list,
            },
            "retrieved_at": current_timestamp(),
        }

        result["analysis"].update(fetch_data_sources(api_url, api_token, api_failures))

        return result
    except Exception as e:
        return {
            "status": "error",
            "message": error_text(e),
            "api_failures": api_failures,
            "retrieved_at": current_timestamp(),
        }


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    # Interim v0.x: fetcher loads .env itself. The framework's runner +
    # secret resolver will pass resolved values in and this block goes away.
    load_dotenv()

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    output_dir.mkdir(parents=True, exist_ok=True)

    try:
        api_url = get_env("SENTINELONE_API_URL")
        api_token = get_env("SENTINELONE_API_TOKEN")
    except RuntimeError as e:
        report_failure(str(e), "bad_config")
        return 1

    result = get_cloud_detection_rules(api_url, api_token)

    output_path = output_dir / "sentinelone_cloud_detection_rules.json"
    with open(output_path, "w") as f:
        json.dump(result, f, indent=2, default=str)

    logger.info("Evidence saved to %s", output_path)

    if result.get("api_failures"):
        failures = result["api_failures"]
        causes = "; ".join(f"{f['endpoint']}: {f['message']}" for f in failures)
        report_failure(f"{len(failures)} API failures during collection: {causes}", "partial_failure")
        return 1
    # The api_failures branch above only fires when the paginator recorded one.
    # An exception raised anywhere else leaves it empty, so this path needs its
    # own report — the runner reads the TAIL of stderr into metadata.error, and
    # without this the last line is the "saved" INFO message.
    if result.get("status") not in {"success", "partial_or_empty"}:
        reason = result.get("message", "unknown error")
        report_failure(reason)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
