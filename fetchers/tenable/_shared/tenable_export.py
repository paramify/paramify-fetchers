"""Tenable VM scan export, shared by the tenable_vuln_scan* fetchers.

Selects one completed run of one scan, exports it as .nessus, and streams it to
disk unchanged. tenable_vuln_scan hands that file to Paramify as is;
tenable_vuln_scan_csv flattens it to CSV first. See each fetcher's README.

History selection:
  * Uses the current date/time in TENABLE_TIME_ZONE (or the host's local zone).
  * Considers only completed histories whose time_end is not in the future.
  * Selects the newest completed history ending today when one exists.
  * If none ended today, falls back to the newest completed history before now.
  * Set TENABLE_HISTORY_TODAY_ONLY=true to disable that fallback.

Steps, one scan per invocation (the manifest fans out per scan_id):
  1. GET /scans/{id}/history and select the best completed run per above.
  2. POST /scans/{id}/export?history_id=<run> for format "nessus".
     The history_id pins the export to the run that was checked; Tenable does
     not document which run it exports without one.
  3. Poll /export/{file}/status until "ready".
  4. Stream /export/{file}/download to <name>.part, rename it on completion.
     Refuse a report with no <ReportHost>: an aborted run or offline targets
     still give valid XML, and an empty report processed with a cycle close
     resolves every open issue on the assessment.

Every request retries HTTP 429, 502, 503 and 504, and waits for retry-after
when Tenable sends it.

The .nessus bytes are written exactly as received. The <ReportHost> check
reads them as they stream past and does not change them.
"""
from __future__ import annotations

import logging
import os
import re
import signal
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any, Callable, Dict, Optional
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import requests
from dotenv import load_dotenv

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "_lib"))
from fetcher_status import report_failure  # noqa: E402

logger = logging.getLogger("tenable_export")

DEFAULT_BASE_URL = "https://fedcloud.tenable.com"
DEFAULT_MAX_SCAN_AGE_DAYS = 35.0
DEFAULT_EXPORT_WAIT_SECONDS = 900
MAX_EXPORT_WAIT_SECONDS = 2400
DEFAULT_POLL_SECONDS = 5
REQUEST_TIMEOUT = (10, 60)
DOWNLOAD_TIMEOUT = (10, 300)

RETRY_STATUSES = {429, 502, 503, 504}
RETRIES = 4
MAX_RETRY_WAIT = 60

REPORT_HOST_TAG = b"<ReportHost"
HISTORY_PAGE_SIZE = 50
HISTORY_MAX_PAGES = 100

# Tests replace these.
_sleep = time.sleep
_monotonic = time.monotonic


class TenableError(RuntimeError):
    def __init__(self, message: str, code: str = "partial_failure"):
        super().__init__(message)
        self.code = code


# --------------------------------------------------------------------- config

def target_suffix() -> str:
    value = os.environ.get("TENABLE_SCAN_ID", "").strip()
    if not value:
        return ""
    return "_" + re.sub(r"[^A-Za-z0-9._-]+", "_", value)


def base_url() -> str:
    raw = os.environ.get("TENABLE_API_BASE_URL", "").strip() or DEFAULT_BASE_URL
    parts = urlsplit(raw)
    _LOCALHOST = {"127.0.0.1", "::1", "localhost"}
    # _TENABLE_ALLOW_HTTP lets tests use an http://localhost server without real keys.
    allow_http = (
        os.environ.get("_TENABLE_ALLOW_HTTP", "").strip() == "1"
        and parts.hostname in _LOCALHOST
    )
    if ((parts.scheme not in ("https", "http") if allow_http else parts.scheme != "https")
            or not parts.hostname or parts.username or parts.password
            or parts.query or parts.fragment):
        # The API keys go to this host in a header, so never over plaintext.
        raise TenableError(f"api_base_url must be a plain https:// URL (got {raw!r})", "bad_config")
    return raw.rstrip("/")


def ssl_verify():
    """Return True, False, or a CA-bundle path string from TENABLE_SSL_VERIFY."""
    value = os.environ.get("TENABLE_SSL_VERIFY", "").strip()
    if not value or value.lower() in {"1", "true", "yes", "on"}:
        return True
    if value.lower() in {"0", "false", "no", "off"}:
        logger.warning("SSL verification is DISABLED (TENABLE_SSL_VERIFY=false)")
        return False
    if os.path.exists(value):
        return value
    raise TenableError(
        f"TENABLE_SSL_VERIFY={value!r} is not true, false, or a valid CA bundle path",
        "bad_config",
    )


def configured_timezone():
    """Return the configured IANA time zone, or the host's local time zone."""
    name = os.environ.get("TENABLE_TIME_ZONE", "").strip()
    if not name:
        return datetime.now().astimezone().tzinfo
    try:
        return ZoneInfo(name)
    except ZoneInfoNotFoundError:
        raise TenableError(
            f"TENABLE_TIME_ZONE={name!r} is not a valid IANA time-zone name", "bad_config"
        )


def today_only_flag() -> bool:
    raw = os.environ.get("TENABLE_HISTORY_TODAY_ONLY", "").strip().lower()
    if not raw or raw == "false":
        return False
    if raw == "true":
        return True
    raise TenableError(
        f"TENABLE_HISTORY_TODAY_ONLY must be true or false (got {raw!r})", "bad_config"
    )


def positive_number(env: str, field: str, default: float, maximum: Optional[float] = None) -> float:
    raw = os.environ.get(env, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        value = -1.0
    if not value > 0 or (maximum is not None and value > maximum):
        limit = f" up to {maximum:g}" if maximum is not None else ""
        raise TenableError(f"{field} must be a positive number{limit} (got {raw!r})", "bad_config")
    return value


def allow_empty() -> bool:
    raw = os.environ.get("TENABLE_ALLOW_EMPTY", "").strip().lower()
    if raw not in {"", "true", "false"}:
        raise TenableError(f"allow_empty must be true or false (got {raw!r})", "bad_config")
    return raw == "true"


# ------------------------------------------------------------------- requests

def _retry_wait(resp: Optional[requests.Response], attempt: int) -> float:
    wait = float(2 ** attempt)
    raw = (resp.headers.get("retry-after") if resp is not None else None) or ""
    if raw.strip():
        try:
            wait = float(raw)
        except ValueError:
            try:
                wait = parsedate_to_datetime(raw).timestamp() - time.time()
            except (TypeError, ValueError, OverflowError):
                pass
    return max(wait, 0.0)


def send(method: str, url: str, what: str, headers: Dict[str, str],
         verify: Any = True, **kwargs: Any) -> requests.Response:
    """One Tenable request with retry on 429/5xx and connection errors."""
    kwargs.setdefault("timeout", REQUEST_TIMEOUT)
    for attempt in range(RETRIES + 1):
        resp: Optional[requests.Response] = None
        try:
            resp = requests.request(method, url, headers=headers, verify=verify,
                                    allow_redirects=False, **kwargs)
        except requests.RequestException as e:
            code, detail = "target_unreachable", f"{type(e).__name__}: {e}"
        else:
            if resp.status_code not in RETRY_STATUSES:
                return resp
            code = "rate_limited" if resp.status_code == 429 else "partial_failure"
            detail = f"HTTP {resp.status_code}"
            resp.close()
        if attempt == RETRIES:
            raise TenableError(f"{what} failed after {attempt + 1} attempts ({detail})", code)
        wait = _retry_wait(resp, attempt)
        if wait > MAX_RETRY_WAIT:
            raise TenableError(
                f"{what}: Tenable asked to wait {wait:.0f} seconds, more than the "
                f"{MAX_RETRY_WAIT} second limit; run again later ({detail})", code)
        logger.warning("Retrying %s in %.0f seconds (%s)", what, wait, detail)
        _sleep(wait)
    raise AssertionError("unreachable")


def check(resp: requests.Response, what: str, scan_id: str) -> None:
    status = resp.status_code
    if status == 200:
        return
    if status == 401:
        raise TenableError(
            f"{what}: Tenable rejected the API keys (HTTP 401). Check that api_base_url is the "
            "keys' platform: https://fedcloud.tenable.com (FedRAMP, the default) or "
            "https://cloud.tenable.com (commercial)", "auth_failed")
    if status == 403:
        raise TenableError(
            f"{what}: the API keys do not have permission for scan {scan_id} (HTTP 403). "
            "The user needs a role that can export scans (a custom role, or Scan Operator), and Can View on the scan",
            "not_authorized")
    if status == 404:
        raise TenableError(f"{what}: scan {scan_id} or its export was not found (HTTP 404)", "bad_config")
    raise TenableError(f"{what} failed (HTTP {status}): {_snippet(resp)}")


def _snippet(resp: requests.Response) -> str:
    try:
        return " ".join(resp.text[:200].split())
    except Exception:  # noqa: BLE001
        return "<unreadable body>"


def json_body(resp: requests.Response, what: str) -> Dict[str, Any]:
    try:
        body = resp.json()
    except ValueError:
        raise TenableError(f"{what}: the response is not JSON; check api_base_url. "
                           f"It starts: {_snippet(resp)}") from None
    if not isinstance(body, dict):
        raise TenableError(f"{what}: unexpected response shape ({type(body).__name__})")
    return body


# ----------------------------------------------------------------- history selection

def parse_time_end(value: Any) -> Optional[datetime]:
    """Parse Tenable epoch seconds (or ISO-8601) as UTC. Returns None on failure."""
    if value in (None, "", 0, "0"):
        return None
    try:
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    except (TypeError, ValueError, OSError, OverflowError):
        pass
    if isinstance(value, str):
        try:
            normalized = value.strip().replace("Z", "+00:00")
            parsed = datetime.fromisoformat(normalized)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc)
        except ValueError:
            return None
    return None


def select_history(
    histories: list[Dict[str, Any]], now: datetime, local_tz: Any, only_today: bool
) -> tuple[Dict[str, Any], datetime]:
    """Select the best completed scan history entry.

    Prefers the newest completed run that ended on today's local date.
    Falls back to the newest completed run before now unless only_today is set.
    """
    now_utc = now.astimezone(timezone.utc)
    today_local = now.astimezone(local_tz).date()
    eligible: list[tuple[datetime, Dict[str, Any]]] = []

    for entry in histories:
        if not isinstance(entry, dict):
            continue
        history_id = entry.get("id")
        status = str(entry.get("status", "")).strip().lower()
        ended_at = parse_time_end(entry.get("time_end"))
        if history_id in (None, "") or status != "completed" or ended_at is None:
            continue
        if ended_at > now_utc:
            continue
        eligible.append((ended_at, entry))

    if not eligible:
        raise TenableError(
            "No completed scan history with a valid id and time_end was found "
            "at or before the current time.",
        )

    todays_runs = [
        item for item in eligible if item[0].astimezone(local_tz).date() == today_local
    ]

    if todays_runs:
        ended_at, selected = max(todays_runs, key=lambda item: item[0])
        logger.info("Selected today's completed run: history_id=%s, time_end=%s",
                    selected["id"], ended_at.astimezone(local_tz).isoformat())
        return selected, ended_at

    if only_today:
        raise TenableError(
            f"No completed scan history ended on today's date in the configured "
            f"time zone ({today_local.isoformat()}). "
            "Set TENABLE_HISTORY_TODAY_ONLY=false to allow a prior-day fallback.",
        )

    ended_at, selected = max(eligible, key=lambda item: item[0])
    logger.warning(
        "No completed run ended today; using the latest completed run before now: "
        "history_id=%s, time_end=%s",
        selected["id"], ended_at.astimezone(local_tz).isoformat(),
    )
    return selected, ended_at


def _start_key(entry: Dict[str, Any]) -> float:
    started = parse_time_end(entry.get("time_start"))
    return started.timestamp() if started else 0.0


def fetch_history(api: str, headers: Dict[str, str], scan_id: str, verify: Any) -> list[Dict[str, Any]]:
    """Return all history entries, paging until done.

    Asks for newest first but verifies the order itself: if Tenable ignores the
    sort, reads every page rather than trusting the sort and missing a newer run
    that landed on a later page.
    """
    all_runs: list[Dict[str, Any]] = []
    seen_completed = False
    for page in range(HISTORY_MAX_PAGES):
        resp = send("GET", f"{api}/scans/{scan_id}/history", "scan history request", headers,
                    verify=verify,
                    params={"limit": HISTORY_PAGE_SIZE, "offset": page * HISTORY_PAGE_SIZE,
                            "sort": "start_date:desc", "exclude_rollover": "true"})
        check(resp, "scan history request", scan_id)
        body = json_body(resp, "scan history request")
        runs = body.get("history") or []
        if not isinstance(runs, list):
            raise TenableError("scan history request: 'history' is not a list")
        all_runs.extend(runs)
        seen_completed = seen_completed or any(
            isinstance(r, dict) and str(r.get("status", "")).strip().lower() == "completed"
            for r in runs)
        starts = [_start_key(r) for r in runs if isinstance(r, dict)]
        newest_first = all(a >= b for a, b in zip(starts, starts[1:]))
        total = (body.get("pagination") or {}).get("total")
        last_page = (len(runs) < HISTORY_PAGE_SIZE
                     or (isinstance(total, int) and (page + 1) * HISTORY_PAGE_SIZE >= total))
        # A newest-first page with a completed run on it holds the newest completed
        # run. Without one (a page of aborted or running runs), read on.
        if (newest_first and seen_completed) or last_page:
            break
    else:
        raise TenableError(
            f"scan {scan_id} has more than {HISTORY_MAX_PAGES * HISTORY_PAGE_SIZE} history "
            "entries in an order this fetcher could not trust")
    return all_runs


# ----------------------------------------------------------------- the steps

def check_age(ended_at: datetime, scan_id: str, max_age_days: float,
              now: Optional[datetime] = None) -> None:
    age_days = ((now or datetime.now(timezone.utc)) - ended_at).total_seconds() / 86400
    if age_days > max_age_days:
        raise TenableError(
            f"the newest completed run of scan {scan_id} ended {age_days:.1f} days ago "
            f"({ended_at:%Y-%m-%d}), over the {max_age_days:g} day limit (max_scan_age_days). "
            "Check the scan's schedule in Tenable")
    logger.info("Selected run ended %.1f days ago", age_days)


def request_export(api: str, headers: Dict[str, str], scan_id: str,
                   history_id: int, verify: Any) -> str:
    resp = send("POST", f"{api}/scans/{scan_id}/export", "export request", headers,
                verify=verify, params={"history_id": history_id}, json={"format": "nessus"})
    check(resp, "export request", scan_id)
    file_id = json_body(resp, "export request").get("file")
    if not file_id:
        raise TenableError("export request: the response has no file ID")
    return str(file_id)


def wait_until_ready(api: str, headers: Dict[str, str], scan_id: str, file_id: str,
                     wait_seconds: float, poll_seconds: float, verify: Any) -> None:
    url = f"{api}/scans/{scan_id}/export/{file_id}/status"
    deadline = _monotonic() + wait_seconds
    while True:
        resp = send("GET", url, "export status check", headers, verify=verify)
        check(resp, "export status check", scan_id)
        status = json_body(resp, "export status check").get("status")
        if status == "ready":
            return
        if status in {"error", "failed", "cancelled", "canceled"}:
            raise TenableError(
                f"Tenable reported an error for export {file_id} of scan {scan_id} (status={status!r})")
        if status == "loading":
            logger.info("Export %s is loading; checking again in %ds", file_id, poll_seconds)
        else:
            logger.warning("Export %s has unknown status %r; checking again in %ds",
                           file_id, status, poll_seconds)
        if _monotonic() + poll_seconds > deadline:
            raise TenableError(
                f"export {file_id} of scan {scan_id} was not ready after {wait_seconds:g} "
                "seconds (export_wait_seconds)", "target_unreachable")
        _sleep(poll_seconds)


def download(api: str, headers: Dict[str, str], scan_id: str, file_id: str,
             dest: Path, verify: Any) -> tuple[int, bool]:
    """Stream the export to dest. Returns (bytes, whether it has a <ReportHost>).

    Writes to <dest>.part and renames only when the stream is complete, so a
    failed run never leaves a truncated report in issue-reports/.
    """
    tmp = dest.with_name(dest.name + ".part")
    keep = len(REPORT_HOST_TAG) - 1
    try:
        resp = send("GET", f"{api}/scans/{scan_id}/export/{file_id}/download", "download",
                    {**headers, "Accept": "application/octet-stream"},
                    verify=verify, stream=True, timeout=DOWNLOAD_TIMEOUT)
        with resp:
            check(resp, "download", scan_id)
            size, has_host, tail = 0, False, b""
            try:
                with tmp.open("wb") as fh:
                    for chunk in resp.iter_content(chunk_size=1024 * 1024):
                        if not chunk:
                            continue
                        fh.write(chunk)
                        size += len(chunk)
                        if not has_host:
                            window = tail + chunk
                            has_host = REPORT_HOST_TAG in window
                            tail = window[-keep:]
            except requests.RequestException as e:
                raise TenableError(
                    f"download was cut off after {size} bytes ({type(e).__name__}: {e})",
                    "target_unreachable") from None
        tmp.replace(dest)
        return size, has_host
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


# ------------------------------------------------------------------ the flow

@dataclass
class Settings:
    """Everything one invocation reads from its environment, checked up front."""
    api: str
    headers: Dict[str, str]
    scan_id: str
    verify: Any
    local_tz: Any
    only_today: bool
    max_age_days: float
    wait_seconds: float
    poll_seconds: float
    allow_empty: bool


def load_settings(fetcher_name: str) -> Settings:
    """Read and check the env before any request. Raises TenableError(bad_config)."""
    access_key = os.environ.get("TENABLE_ACCESS_KEY", "").strip()
    secret_key = os.environ.get("TENABLE_SECRET_KEY", "").strip()
    scan_id = os.environ.get("TENABLE_SCAN_ID", "").strip()

    if not access_key or not secret_key:
        raise TenableError("TENABLE_ACCESS_KEY and TENABLE_SECRET_KEY must both be set", "bad_config")
    if not scan_id:
        raise TenableError("TENABLE_SCAN_ID is not set — add it as a target in your manifest", "bad_config")
    if not re.fullmatch(r"[1-9]\d{0,18}", scan_id):
        raise TenableError(f"scan_id must be a numeric Tenable scan ID (got {scan_id!r})", "bad_config")

    settings = Settings(
        api=base_url(),
        headers={
            "X-ApiKeys": f"accessKey={access_key}; secretKey={secret_key}",
            "Accept": "application/json",
            # Tenable's integration format: Integration/1.0 (<vendor>; <product>; <build>).
            "User-Agent": f"Integration/1.0 (Paramify; paramify-fetchers; {fetcher_name})",
        },
        scan_id=scan_id,
        verify=ssl_verify(),
        local_tz=configured_timezone(),
        only_today=today_only_flag(),
        max_age_days=positive_number("TENABLE_MAX_SCAN_AGE_DAYS", "max_scan_age_days",
                                     DEFAULT_MAX_SCAN_AGE_DAYS),
        wait_seconds=positive_number("TENABLE_EXPORT_WAIT_SECONDS", "export_wait_seconds",
                                     DEFAULT_EXPORT_WAIT_SECONDS, MAX_EXPORT_WAIT_SECONDS),
        poll_seconds=positive_number("TENABLE_EXPORT_POLL_SECONDS", "export_poll_seconds",
                                     DEFAULT_POLL_SECONDS),
        allow_empty=allow_empty(),
    )
    if settings.verify is False:
        import warnings
        warnings.filterwarnings("ignore", message="Unverified HTTPS request")
    return settings


def export_nessus(s: Settings, dest: Path) -> Dict[str, Any]:
    """Export the selected run of the scan to dest as .nessus. Returns the history entry.

    Leaves no file at dest on any failure, including a report with no hosts
    when allow_empty is off.
    """
    logger.info("Connecting to %s", s.api)
    histories = fetch_history(s.api, s.headers, s.scan_id, s.verify)
    logger.info("Retrieved %d history entries for scan %s", len(histories), s.scan_id)

    now = datetime.now(timezone.utc)
    run, ended_at = select_history(histories, now, s.local_tz, s.only_today)
    check_age(ended_at, s.scan_id, s.max_age_days, now)

    file_id = request_export(s.api, s.headers, s.scan_id, run["id"], s.verify)
    logger.info("Requested Nessus export for scan %s, history %s; file id=%s",
                s.scan_id, run["id"], file_id)

    wait_until_ready(s.api, s.headers, s.scan_id, file_id, s.wait_seconds, s.poll_seconds, s.verify)

    dest.parent.mkdir(parents=True, exist_ok=True)
    size, has_host = download(s.api, s.headers, s.scan_id, file_id, dest, s.verify)

    if size == 0:
        dest.unlink(missing_ok=True)
        raise TenableError("Tenable returned an empty file")
    if not has_host and not s.allow_empty:
        dest.unlink(missing_ok=True)
        raise TenableError(
            f"run {run['id']} of scan {s.scan_id} has no hosts (no <ReportHost>). "
            "Check that the run scanned its targets, or set allow_empty=true if no hosts is expected")
    logger.info("Downloaded %d bytes from scan %s run %s", size, s.scan_id, run["id"])
    return run


# ----------------------------------------------------------------------- main

def _stop_on_sigterm(signum: int, frame: Any) -> None:
    raise SystemExit(128 + signum)


def run_main(collect: Callable[[Path], Path]) -> int:
    """A fetcher's main(): run collect, turn a failure into $FETCHER_STATUS_FILE and exit 1."""
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()
    try:
        collect(Path(os.environ.get("EVIDENCE_DIR", "./evidence")))
    except TenableError as e:
        report_failure(str(e), e.code)
        return 1
    except OSError as e:
        report_failure(f"could not write the report: {e}", "internal_error")
        return 1
    return 0


def install_sigterm_handler() -> None:
    signal.signal(signal.SIGTERM, _stop_on_sigterm)
