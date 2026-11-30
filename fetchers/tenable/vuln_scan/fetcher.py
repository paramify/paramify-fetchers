#!/usr/bin/env python3
"""
Tenable Vulnerability Scan: export one Tenable VM scan run as a .nessus file.

History-selection behavior:
  * Uses the current date/time in TENABLE_TIME_ZONE (or the host's local zone).
  * Considers only completed histories whose time_end is not in the future.
  * Selects the newest completed history ending today when one exists.
  * If none ended today, falls back to the newest completed history before now.
  * Set TENABLE_HISTORY_TODAY_ONLY=true to disable that fallback.

Steps, one scan per invocation (the manifest fans out per scan_id):
  1. GET /scans/{id}/history and select the best completed run per above.
  2. POST /scans/{id}/export?history_id=<run> for format "nessus".
  3. Poll /export/{file}/status until "ready".
  4. Stream /export/{file}/download to <name>.part, rename it on completion.
     Refuse an empty <ReportHost>: empty reports resolve all open issues.

Every request retries HTTP 429, 502, 503 and 504.
"""
from __future__ import annotations

import csv
import logging
import os
import re
import signal
import sys
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import nessus_file_reader as nfr
import requests
from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))

from fetcher_status import report_failure  # noqa: E402

logger = logging.getLogger("tenable_vuln_scan")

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
    raw = os.environ.get("TENABLE_VM_URL", "").strip() or DEFAULT_BASE_URL
    parts = urlsplit(raw)
    if (parts.scheme != "https" or not parts.hostname or parts.username or parts.password
            or parts.query or parts.fragment):
        raise TenableError(f"vm_url must be a plain https:// URL (got {raw!r})", "bad_config")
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
        raise TenableError(f"{what}: Tenable rejected the API keys (HTTP 401)", "auth_failed")
    if status == 403:
        raise TenableError(
            f"{what}: the API keys do not have permission for scan {scan_id} (HTTP 403). "
            "The user needs at least Can View on the scan", "not_authorized")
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
        raise TenableError(f"{what}: the response is not JSON; check vm_url. "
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


def fetch_history(api: str, headers: Dict[str, str], scan_id: str, verify: Any) -> list[Dict[str, Any]]:
    resp = send("GET", f"{api}/scans/{scan_id}/history", "scan history request", headers,
                verify=verify,
                params={"sort": "start_date:desc", "exclude_rollover": "true"})
    check(resp, "scan history request", scan_id)
    body = json_body(resp, "scan history request")
    history = body.get("history") or []
    if not isinstance(history, list):
        raise TenableError("scan history request: 'history' is not a list")
    return history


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
                f"Tenable export {file_id} of scan {scan_id} has status {status!r}")
        if status == "loading":
            logger.info("Export %s is loading; checking again in %ds", file_id, poll_seconds)
        else:
            logger.warning("Export %s has unknown status %r; checking again in %ds",
                           file_id, status, poll_seconds)
        if _monotonic() + poll_seconds > deadline:
            raise TenableError(
                f"export {file_id} of scan {scan_id} was not ready after {wait_seconds:g} "
                "seconds (export_timeout_seconds)", "target_unreachable")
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


# ----------------------------------------------------------------------- csv

CSV_COLUMNS = [
    "host", "ip", "fqdn", "os",
    "port", "protocol", "svc_name",
    "plugin_id", "plugin_name",
    "severity", "risk_factor",
    "cvss2_score", "cvss3_score",
    "cve", "synopsis", "description", "solution", "plugin_output",
]


def nessus_to_csv(nessus_path: Path) -> Path:
    """Convert a .nessus file to a CSV alongside it. Returns the CSV path."""
    csv_path = nessus_path.with_suffix(".csv")
    root = nfr.file.nessus_scan_file_root_element(str(nessus_path))
    hosts = nfr.scan.report_hosts(root)

    def _v(item: Any, field: str) -> str:
        try:
            val = nfr.plugin.report_item_value(item, field)
            return "" if val is None else str(val)
        except Exception:  # noqa: BLE001
            return ""

    rows_written = 0
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        for host in hosts:
            host_name = nfr.host.report_host_name(host) or ""
            ip = nfr.host.resolved_ip(host) or ""
            fqdn = nfr.host.resolved_fqdn(host) or ""
            os_name = nfr.host.detected_os(host) or ""
            for item in nfr.host.report_items(host):
                severity_num = _v(item, "severity")
                try:
                    severity_label = nfr.plugin.severity_number_to_label(int(severity_num))
                except (ValueError, TypeError):
                    severity_label = severity_num
                writer.writerow({
                    "host": host_name,
                    "ip": ip,
                    "fqdn": fqdn,
                    "os": os_name,
                    "port": _v(item, "port"),
                    "protocol": _v(item, "protocol"),
                    "svc_name": _v(item, "svc_name"),
                    "plugin_id": _v(item, "pluginID"),
                    "plugin_name": _v(item, "pluginName"),
                    "severity": severity_label,
                    "risk_factor": _v(item, "risk_factor"),
                    "cvss2_score": _v(item, "cvss_base_score"),
                    "cvss3_score": _v(item, "cvss3_base_score"),
                    "cve": _v(item, "cve"),
                    "synopsis": _v(item, "synopsis"),
                    "description": _v(item, "description"),
                    "solution": _v(item, "solution"),
                    "plugin_output": _v(item, "plugin_output"),
                })
                rows_written += 1

    logger.info("CSV saved to %s (%d rows)", csv_path, rows_written)
    return csv_path


# ----------------------------------------------------------------------- main

def _stop_on_sigterm(signum: int, frame: Any) -> None:
    raise SystemExit(128 + signum)


def collect(output_dir: Path) -> Path:
    access_key = os.environ.get("TENABLE_ACCESS_KEY", "").strip()
    secret_key = os.environ.get("TENABLE_SECRET_KEY", "").strip()
    scan_id = os.environ.get("TENABLE_SCAN_ID", "").strip()

    if not access_key or not secret_key:
        raise TenableError("TENABLE_ACCESS_KEY and TENABLE_SECRET_KEY must both be set", "auth_failed")
    if not scan_id:
        raise TenableError("TENABLE_SCAN_ID is not set — add it as a target in your manifest", "bad_config")
    if not re.fullmatch(r"[1-9]\d{0,18}", scan_id):
        raise TenableError(f"scan_id must be a numeric Tenable scan ID (got {scan_id!r})", "bad_config")

    api = base_url()
    verify = ssl_verify()
    local_tz = configured_timezone()
    only_today = today_only_flag()
    max_age = positive_number("TENABLE_MAX_SCAN_AGE_DAYS", "max_scan_age_days", DEFAULT_MAX_SCAN_AGE_DAYS)
    wait = positive_number("TENABLE_EXPORT_TIMEOUT_SECONDS", "export_timeout_seconds",
                           DEFAULT_EXPORT_WAIT_SECONDS, MAX_EXPORT_WAIT_SECONDS)
    poll = positive_number("TENABLE_EXPORT_POLL_SECONDS", "export_poll_seconds", DEFAULT_POLL_SECONDS)
    empty_ok = allow_empty()

    if verify is False:
        try:
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        except ImportError:
            pass

    headers = {
        "X-ApiKeys": f"accessKey={access_key}; secretKey={secret_key}",
        "Accept": "application/json",
        "User-Agent": "Integration/1.1 (TTEC; tenable-scan-export)",
    }

    logger.info("Connecting to %s", api)
    histories = fetch_history(api, headers, scan_id, verify)
    logger.info("Retrieved %d history entries for scan %s", len(histories), scan_id)

    now = datetime.now(timezone.utc)
    run, ended_at = select_history(histories, now, local_tz, only_today)
    check_age(ended_at, scan_id, max_age, now)

    file_id = request_export(api, headers, scan_id, run["id"], verify)
    logger.info("Requested Nessus export for scan %s, history %s; file id=%s",
                scan_id, run["id"], file_id)

    wait_until_ready(api, headers, scan_id, file_id, wait, poll, verify)

    output_dir.mkdir(parents=True, exist_ok=True)
    dest = output_dir / f"tenable_vuln_scan{target_suffix()}.nessus"
    size, has_host = download(api, headers, scan_id, file_id, dest, verify)

    if size == 0:
        dest.unlink(missing_ok=True)
        raise TenableError("Tenable returned an empty file")
    if not has_host and not empty_ok:
        dest.unlink(missing_ok=True)
        raise TenableError(
            f"run {run['id']} of scan {scan_id} has no hosts (no <ReportHost>). "
            "Check that the run scanned its targets, or set allow_empty=true if no hosts is expected")

    logger.info("Report saved to %s (%d bytes) from scan %s run %s",
                dest, size, scan_id, run["id"])
    nessus_to_csv(dest)
    return dest


def main() -> int:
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


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, _stop_on_sigterm)
    raise SystemExit(main())
