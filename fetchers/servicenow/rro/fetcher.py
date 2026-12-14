#!/usr/bin/env python3
"""ServiceNow RRO: recovery targets and RTO/RPO review records.

Hits two scripted REST endpoints and writes a single combined JSON artifact.

Endpoints (all GET, JSON):
  SERVICENOW_RRO_TARGETS_API_URL — active recovery targets: RTO/RPO goals,
    criticality, approver, BIA dates, backup policy coverage, mapped controls,
    governing policy
  SERVICENOW_RRO_REVIEWS_API_URL — RTO/RPO reviews (annual, contingency test,
    event-triggered): check results, alignment outcome, sign-off, test timeline

Output: $EVIDENCE_DIR/servicenow_rro.json
Required env: SERVICENOW_USERNAME, SERVICENOW_PASSWORD,
              SERVICENOW_RRO_TARGETS_API_URL, SERVICENOW_RRO_REVIEWS_API_URL
"""

from __future__ import annotations

import json
import logging
import os
import sys
import time
from pathlib import Path
from typing import Any

import requests
from dotenv import load_dotenv

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "_lib"))
from fetcher_status import report_failure  # noqa: E402

NAME = "servicenow_rro"
logger = logging.getLogger(NAME)

USERNAME_ENV = "SERVICENOW_USERNAME"
PASSWORD_ENV = "SERVICENOW_PASSWORD"
TARGETS_URL_ENV = "SERVICENOW_RRO_TARGETS_API_URL"
REVIEWS_URL_ENV = "SERVICENOW_RRO_REVIEWS_API_URL"

TIMEOUT = 60
RETRY_STATUS = {429, 500, 502, 503, 504}
MAX_RETRIES = 4
BACKOFF_BASE = 2.0
MAX_BACKOFF = 60.0


def _backoff(attempt: int) -> float:
    return min(BACKOFF_BASE * 2**attempt, MAX_BACKOFF)


def _retry_after(resp: requests.Response) -> float | None:
    try:
        return min(float(resp.headers.get("Retry-After", "")), MAX_BACKOFF)
    except (ValueError, TypeError):
        return None


def _get(session: requests.Session, url: str, label: str) -> tuple[Any, str | None, str | None]:
    """Make a GET request with retries. Returns (body, error_msg, error_code)."""
    retries = 0
    exception_retries = 0
    while True:
        try:
            resp = session.get(url, timeout=TIMEOUT, allow_redirects=False)
        except requests.RequestException as exc:
            if exception_retries < 2:
                time.sleep(_backoff(exception_retries))
                exception_retries += 1
                continue
            return None, f"could not reach {label} endpoint: {exc}", "target_unreachable"

        if resp.status_code in RETRY_STATUS and retries < MAX_RETRIES:
            time.sleep(_retry_after(resp) or _backoff(retries))
            retries += 1
            continue

        if resp.status_code == 200:
            try:
                return resp.json(), None, None
            except ValueError:
                ct = resp.headers.get("Content-Type", "")
                return None, (
                    f"{label} endpoint returned non-JSON "
                    f"(Content-Type: {ct}); check the URL and that Accept: application/json "
                    "is honoured — ServiceNow may return XML without it"
                ), "bad_config"

        if resp.status_code == 401:
            return None, "ServiceNow rejected the credential (HTTP 401)", "auth_failed"
        if resp.status_code == 403:
            return None, f"ServiceNow denied access to {label} endpoint (HTTP 403)", "not_authorized"
        if 300 <= resp.status_code < 400:
            loc = resp.headers.get("Location", "")
            return None, (
                f"{label} endpoint redirected (HTTP {resp.status_code}) to {loc}; "
                "check the base URL and that the account uses basic auth, not SSO"
            ), "bad_config"
        if resp.status_code == 429:
            return None, f"{label} endpoint rate-limited (HTTP 429)", "rate_limited"
        if resp.status_code >= 500:
            return None, f"{label} endpoint returned HTTP {resp.status_code}: {resp.text[:300]}", "target_unreachable"
        return None, f"{label} endpoint returned HTTP {resp.status_code}: {resp.text[:300]}", "bad_config"


def collect(output_dir: Path, _session: requests.Session | None = None) -> tuple[bool, list]:
    username = os.environ.get(USERNAME_ENV, "").strip()
    password = os.environ.get(PASSWORD_ENV, "").strip()
    targets_url = os.environ.get(TARGETS_URL_ENV, "").strip()
    reviews_url = os.environ.get(REVIEWS_URL_ENV, "").strip()

    for env, val in [
        (USERNAME_ENV, username),
        (PASSWORD_ENV, password),
        (TARGETS_URL_ENV, targets_url),
        (REVIEWS_URL_ENV, reviews_url),
    ]:
        if not val:
            msg = f"{env} is not set"
            report_failure(msg, "bad_config")
            return False, [{"operation": "config_check", "type": "bad_config", "message": msg}]

    for env, url in [(TARGETS_URL_ENV, targets_url), (REVIEWS_URL_ENV, reviews_url)]:
        if not url.startswith("https://"):
            msg = f"{env} must be an https:// URL"
            report_failure(msg, "bad_config")
            return False, [{"operation": "config_check", "type": "bad_config", "message": msg}]

    session = _session
    if session is None:
        session = requests.Session()
        session.auth = (username, password)
        session.headers.update({"Accept": "application/json"})

    targets_body, targets_err, targets_code = _get(session, targets_url, "targets")
    reviews_body, reviews_err, reviews_code = _get(session, reviews_url, "reviews")

    api_failures: list[dict] = []
    if targets_err:
        api_failures.append({"operation": f"GET {targets_url}", "type": targets_code, "message": targets_err})
        logger.error(targets_err)
    if reviews_err:
        api_failures.append({"operation": f"GET {reviews_url}", "type": reviews_code, "message": reviews_err})
        logger.error(reviews_err)

    output: dict[str, Any] = {
        "metadata": {
            "partial_failure": bool(api_failures),
            "api_failures": api_failures,
        },
        "targets": targets_body,
        "reviews": reviews_body,
    }

    output_dir.mkdir(parents=True, exist_ok=True)
    out_path = output_dir / f"{NAME}.json"
    out_path.write_text(json.dumps(output, indent=2))
    logger.info("Evidence saved to %s", out_path)

    if api_failures:
        combined = "; ".join(f["message"] for f in api_failures)
        report_failure(combined, api_failures[0]["type"])
        return False, api_failures

    return True, []


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()
    try:
        ok, failures = collect(Path(os.environ.get("EVIDENCE_DIR", "./evidence")))
    except OSError as exc:
        report_failure(f"could not write evidence file: {exc}", "internal_error")
        return 1
    if failures:
        report_failure("; ".join(f["message"] for f in failures), failures[0]["type"])
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
