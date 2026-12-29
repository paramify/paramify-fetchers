#!/usr/bin/env python3
"""Rippling currently active employees via Platform API or Supergroups API."""

import json
import logging
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import requests
from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
from fetcher_status import error_text, report_failure  # noqa: E402

logger = logging.getLogger("rippling_current_employees")

RIPPLING_DOMAINS = ("ripplingapis.com", "rippling.com")
RIPPLING_TIMEOUT = float(os.environ.get("RIPPLING_TIMEOUT", "60"))
RIPPLING_MAX_RETRIES = int(os.environ.get("RIPPLING_MAX_RETRIES", "4"))
RIPPLING_BACKOFF = float(os.environ.get("RIPPLING_BACKOFF", "1.5"))
RETRYABLE_STATUS_CODES = {429, 500, 502, 503, 504}


def current_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"Missing required env var: {name}")
    return value


def _build_session() -> requests.Session:
    return requests.Session()


def _enforce_rippling_host(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise RuntimeError(f"Refusing non-HTTPS Rippling URL: {url}")
    host = (parsed.hostname or "").lower()
    if not any(host == d or host.endswith(f".{d}") for d in RIPPLING_DOMAINS):
        raise RuntimeError(f"Refusing Rippling URL with disallowed host: {host}")


def rippling_get_url(
    session: requests.Session,
    url: str,
    token: str,
    params: Optional[Dict[str, Any]] = None,
) -> Any:
    _enforce_rippling_host(url)
    headers = {"Accept": "application/json", "Authorization": f"Bearer {token}"}
    for attempt in range(RIPPLING_MAX_RETRIES + 1):
        try:
            # Never auto-follow redirects so the bearer token cannot leak to another host.
            resp = session.get(
                url,
                headers=headers,
                params=params,
                timeout=RIPPLING_TIMEOUT,
                allow_redirects=False,
            )
        except requests.exceptions.RequestException:
            if attempt >= RIPPLING_MAX_RETRIES:
                raise
            time.sleep(RIPPLING_BACKOFF * (2**attempt))
            continue

        if resp.status_code in (301, 302, 303, 307, 308):
            raise RuntimeError(
                f"Rippling returned redirect {resp.status_code} to {resp.headers.get('Location')!r}; "
                f"refusing to follow (token would leak)."
            )
        if resp.status_code in RETRYABLE_STATUS_CODES and attempt < RIPPLING_MAX_RETRIES:
            retry_after = resp.headers.get("Retry-After")
            try:
                wait = float(retry_after) if retry_after else RIPPLING_BACKOFF * (2**attempt)
            except ValueError:
                wait = RIPPLING_BACKOFF * (2**attempt)
            time.sleep(wait)
            continue

        resp.raise_for_status()
        return resp.json()
    raise RuntimeError(f"Rippling request exhausted retries for {url}")


def extract_records(payload: Any) -> List[Dict[str, Any]]:
    if isinstance(payload, list):
        return [r for r in payload if isinstance(r, dict)]
    if isinstance(payload, dict):
        for key in ("results", "data", "employees", "items"):
            value = payload.get(key)
            if isinstance(value, list):
                return [r for r in value if isinstance(r, dict)]
    return []


def _resolve_source(base_url: str, source: str) -> str:
    mode = (source or "auto").strip().lower()
    if mode in ("supergroups", "platform"):
        return mode
    host = (urlparse(base_url).hostname or "").lower()
    if host == "rest.ripplingapis.com":
        return "supergroups"
    return "platform"


def _paginate_next_link(
    session: requests.Session,
    initial_url: str,
    token: str,
    initial_params: Optional[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    next_url: Optional[str] = initial_url
    next_params = initial_params
    while next_url:
        payload = rippling_get_url(session, next_url, token, params=next_params)
        results.extend(extract_records(payload))
        next_url = payload.get("next_link") if isinstance(payload, dict) else None
        next_params = None
    return results


def fetch_current_employees_via_supergroups(
    session: requests.Session,
    base_url: str,
    token: str,
    everyone_group: str,
    api_failures: List[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], str]:
    groups_url = f"{base_url.rstrip('/')}/supergroups/"
    try:
        groups = _paginate_next_link(
            session,
            groups_url,
            token,
            {"filter": "group_type eq 'Group'"},
        )
    except (requests.exceptions.RequestException, RuntimeError) as e:
        api_failures.append(
            {"operation": "list supergroups", "endpoint": "/supergroups/", "type": type(e).__name__, "message": error_text(e)}
        )
        return [], "/supergroups/"

    everyone = next(
        (g for g in groups if (g.get("display_name") or g.get("name") or "") == everyone_group),
        None,
    )
    if not everyone or not everyone.get("id"):
        available = [g.get("display_name") or g.get("name") for g in groups[:10]]
        api_failures.append(
            {
                "operation": "find everyone supergroup",
                "endpoint": "/supergroups/",
                "type": "LookupError",
                "message": f"Could not find supergroup {everyone_group!r}. Available (first 10): {available}",
            }
        )
        return [], "/supergroups/"

    include_terminated = everyone.get("include_terminated", everyone.get("includeTerminated"))
    if include_terminated is True or str(include_terminated).lower() == "true":
        api_failures.append(
            {
                "operation": "check everyone supergroup",
                "endpoint": "/supergroups/",
                "type": "ValueError",
                "message": f"Supergroup {everyone_group!r} includes terminated members, so it is not the active roster",
            }
        )
        return [], "/supergroups/"

    everyone_id = everyone["id"]
    endpoint = f"/supergroups/{everyone_id}/members/"
    try:
        members = _paginate_next_link(session, f"{base_url.rstrip('/')}{endpoint}", token, None)
    except (requests.exceptions.RequestException, RuntimeError) as e:
        api_failures.append(
            {"operation": "list supergroup members", "endpoint": endpoint, "type": type(e).__name__, "message": error_text(e)}
        )
        return [], endpoint

    if not members:
        api_failures.append(
            {
                "operation": "list supergroup members",
                "endpoint": endpoint,
                "type": "ValueError",
                "message": f"Supergroup {everyone_group!r} has no members",
            }
        )
        return [], endpoint

    return members, endpoint


def fetch_current_employees_via_platform(
    session: requests.Session,
    base_url: str,
    token: str,
    page_size: int,
    api_failures: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    offset = 0
    path = "/platform/api/employees"
    url = f"{base_url.rstrip('/')}{path}"

    while True:
        try:
            payload = rippling_get_url(session, url, token, params={"limit": page_size, "offset": offset})
        except (requests.exceptions.RequestException, RuntimeError) as e:
            api_failures.append(
                {
                    "operation": "list platform employees",
                    "endpoint": path,
                    "offset": offset,
                    "type": type(e).__name__,
                    "message": error_text(e),
                }
            )
            logger.warning("Pagination interrupted at offset=%d: %s", offset, error_text(e))
            break

        page = extract_records(payload)
        results.extend(page)
        if len(page) < page_size:
            break
        offset += page_size

    return results


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    output_dir.mkdir(parents=True, exist_ok=True)

    try:
        token = get_env("RIPPLING_API_TOKEN")
    except RuntimeError as e:
        report_failure(str(e), "bad_config")
        return 1

    base_url = os.environ.get("RIPPLING_BASE_URL", "https://api.rippling.com").rstrip("/")
    page_size = int(os.environ.get("RIPPLING_PAGE_SIZE", "100"))
    everyone_group = os.environ.get("RIPPLING_EVERYONE_GROUP", "Everyone")
    source_mode = _resolve_source(base_url, os.environ.get("RIPPLING_EMPLOYEES_SOURCE", "auto"))

    session = _build_session()
    api_failures: List[Dict[str, Any]] = []

    if source_mode == "supergroups":
        employees, endpoint = fetch_current_employees_via_supergroups(
            session, base_url, token, everyone_group, api_failures
        )
        mode_label = "current_active_via_everyone_group"
    else:
        endpoint = "/platform/api/employees"
        employees = fetch_current_employees_via_platform(session, base_url, token, page_size, api_failures)
        mode_label = "current_active"

    result = {
        "source": "rippling",
        "endpoint": endpoint,
        "mode": mode_label,
        "count": len(employees),
        "api_failures": api_failures,
        "results": employees,
        "metadata": {
            "partial_failure": bool(api_failures),
            "api_failures": [
                {"operation": f.get("operation", "rippling_get"), "type": f["type"], "message": f["message"]}
                for f in api_failures
            ],
        },
        "retrieved_at": current_timestamp(),
    }

    output_path = output_dir / "rippling_current_employees.json"
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, default=str)

    logger.info("Evidence saved to %s", output_path)

    if api_failures:
        detail = "; ".join(
            f"{f.get('operation', 'request')}: {f.get('type')}: {f.get('message')}"
            for f in api_failures[:3]
        )
        msg = (
            f"{len(api_failures)} Rippling API failure(s) collecting current employees from "
            f"{result['endpoint']}; collected {len(employees)} record(s): {detail}"
        )
        report_failure(msg, "partial_failure")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
