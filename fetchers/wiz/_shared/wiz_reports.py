#!/usr/bin/env python3
"""
Wiz reports for the issue-report fetchers: find, create, rerun, wait, download.

Wiz Integration Network (WIN) certification sets the rules this module follows
(docs.wiz.io/dev/certification-process and /dev/limitations):

- An integration owns its reports. It creates one, then reruns that same
  report; it never creates a new report per run.
- Reports are requested GZIP-compressed.
- A full report is pulled at most once a week (``MIN_FULL_SYNC_DAYS``). A run
  inside that window reuses the report's last completed run instead of asking
  Wiz for another full pull.
- Every query here is one the WIN reference documents: ReportsTable
  (``reports``), ReportDownloadUrl (``report.lastRun``), CreateReport and
  RerunReport. The two mutations are sent through
  ``WizClient.report_mutation``, which can send nothing else.

Scopes: read:reports to find a report and read its last run; create:reports to
create or rerun one, plus the read scope of the data the report holds (for an
Issues report, read:issues and read:threat_issues).

Verified vs unverified against real Wiz: ``reports(filterBy: {search})`` and
``report.lastRun { url status runAt }`` ran against a Wiz for Gov tenant in
wiz_issues_report 0.4.0. CreateReport and RerunReport ran against real Wiz in
the legacy wiz_issues_report.py with the same input shape, without
``compressionMethod``. GZIP downloads, ``lastRun.failedReason`` and the
QUEUED status are taken from the WIN reference and are UNVERIFIED here; the
offline tests stand in for Wiz at the HTTP boundary.
"""

from __future__ import annotations

import gzip
import logging
import time
import zlib
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse

import requests
from wiz_client import WIN_MIN_PAGE_SIZE, WizClient, _failure_code, parse_ts

logger = logging.getLogger("wiz._shared.reports")

# WIN: "A periodic full run (for example, weekly) is allowed"; daily full pulls
# are not. A shorter interval is refused as bad config rather than sent to Wiz.
MIN_FULL_SYNC_DAYS = 7
DEFAULT_WAIT_SECONDS = 1500
POLL_SECONDS = 20
DOWNLOAD_TIMEOUT = (10, 120)
# Largest report file the fetcher writes, before or after GZIP decompression.
# Wiz caps an incremental Issues report at 500,000 rows, well under this; a
# larger file is refused rather than allowed to fill the disk.
MAX_REPORT_BYTES = 4 * 1024 ** 3
_GZIP_MAGIC = b"\x1f\x8b"

# A run in one of these states will finish by itself; one in RERUN_STATES will not.
PENDING_STATES = frozenset({"IN_PROGRESS", "QUEUED"})
RERUN_STATES = frozenset({"FAILED", "EXPIRED"})

# The WIN reference's ReportsTable query. `search` is a substring match
# (verified: it also returns "<name>-retired-..."), so callers filter on the
# exact name.
FIND_REPORTS = """
query FindReports($filterBy: ReportFilters, $first: Int, $after: String) {
  reports(first: $first, after: $after, filterBy: $filterBy) {
    nodes { id name }
    pageInfo { hasNextPage endCursor }
  }
}"""

REPORT_STATUS = """
query ReportDownloadUrl($reportId: ID!) {
  report(id: $reportId) { lastRun { url status runAt } }
}"""

# Asked only after a run reports FAILED, so a tenant whose schema lacks the
# field still downloads completed runs.
REPORT_FAILED_REASON = """
query ReportFailedReason($reportId: ID!) {
  report(id: $reportId) { lastRun { status failedReason } }
}"""


class ReportError(RuntimeError):
    def __init__(self, message: str, code: str = "partial_failure"):
        super().__init__(message)
        self.code = code


def _raise_first_failure(client: WizClient, before: int, operation: str) -> None:
    failures = client.api_failures[before:]
    if failures:
        first = failures[0]
        raise ReportError(f"Wiz {operation} failed: {first.get('type')}: {first.get('message')}",
                          _failure_code(first))


def call(client: WizClient, operation: str, query: str, variables: Dict[str, Any]) -> Dict[str, Any]:
    """One query; any failure the client recorded stops the run."""
    before = len(client.api_failures)
    data = client.graphql(operation, query, variables)
    _raise_first_failure(client, before, operation)
    if data is None:
        raise ReportError(f"Wiz {operation} returned no data")
    return data


def _mutate(client: WizClient, name: str, variables: Dict[str, Any]) -> Dict[str, Any]:
    before = len(client.api_failures)
    data = client.report_mutation(name, variables)
    _raise_first_failure(client, before, name)
    if data is None:
        raise ReportError(f"Wiz {name} returned no data")
    return data


def find_report(client: WizClient, name: str) -> Optional[str]:
    """The id of the one report with exactly this name, or None when there is none."""
    before = len(client.api_failures)
    nodes = client.paginate("FindReports", FIND_REPORTS, "reports", {"filterBy": {"search": name}},
                            min_page_size=WIN_MIN_PAGE_SIZE)
    _raise_first_failure(client, before, "FindReports")
    matches = [n for n in nodes if n.get("name") == name]
    if len(matches) > 1:
        raise ReportError(f"{len(matches)} Wiz reports are named {name!r}; set report_id to the one to use",
                          "bad_config")
    if not matches:
        return None
    logger.info("Found Wiz report %r (%s)", name, matches[0]["id"])
    return matches[0]["id"]


def create_report(client: WizClient, report_input: Dict[str, Any]) -> str:
    """Create a report, GZIP-compressed. Wiz starts its first run on creation."""
    data = _mutate(client, "CreateReport", {"input": {**report_input, "compressionMethod": "GZIP"}})
    report_id = ((data.get("createReport") or {}).get("report") or {}).get("id")
    if not report_id:
        raise ReportError("Wiz CreateReport returned no report id")
    logger.info("Created Wiz report %r (%s)", report_input.get("name"), report_id)
    return report_id


def rerun_report(client: WizClient, report_id: str) -> None:
    _mutate(client, "RerunReport", {"reportId": report_id})
    logger.info("Asked Wiz to rerun report %s", report_id)


def last_run(client: WizClient, report_id: str) -> Optional[Dict[str, Any]]:
    """The report's last run ({url, status, runAt}), or None if it has never run."""
    report = call(client, "ReportDownloadUrl", REPORT_STATUS, {"reportId": report_id}).get("report")
    if not report:
        raise ReportError(f"Wiz report {report_id} was not found (deleted, or not visible to this "
                          "service account)", "bad_config")
    return report.get("lastRun") or None


def run_age_hours(run: Dict[str, Any], report_id: str, now: Optional[datetime] = None) -> float:
    ran_at = parse_ts(run.get("runAt"))
    if ran_at is None:
        raise ReportError(f"the last run of Wiz report {report_id} has no readable runAt "
                          f"({run.get('runAt')!r}), so its age cannot be checked")
    return ((now or datetime.now(timezone.utc)) - ran_at).total_seconds() / 3600


def needs_rerun(run: Optional[Dict[str, Any]], report_id: str, interval_days: float,
                now: Optional[datetime] = None) -> bool:
    """
    Whether to ask Wiz for a new full run: when there is no usable run, or the
    last completed one is at least ``interval_days`` old. A run that is still
    queued or in progress is waited on, never stacked with another.
    """
    if run is None:
        return True
    status = run.get("status")
    if status in PENDING_STATES:
        return False
    if status in RERUN_STATES:
        return True
    if status != "COMPLETED":
        raise ReportError(f"the last run of Wiz report {report_id} has an unknown status {status!r}")
    return run_age_hours(run, report_id, now) >= interval_days * 24


def next_rerun_at(run: Dict[str, Any], interval_days: float) -> Optional[str]:
    ran_at = parse_ts(run.get("runAt"))
    if ran_at is None:
        return None
    return (ran_at + timedelta(days=interval_days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _failed_reason(client: WizClient, report_id: str) -> str:
    """Wiz's reason for a failed run, best effort. Never fails the caller."""
    before = len(client.api_failures)
    data = client.graphql("ReportFailedReason", REPORT_FAILED_REASON, {"reportId": report_id})
    del client.api_failures[before:]
    reason = (((data or {}).get("report") or {}).get("lastRun") or {}).get("failedReason")
    return f" (Wiz said: {str(reason)[:200]})" if reason else ""


def wait_for_run(client: WizClient, report_id: str, previous_run_at: Optional[str],
                 wait_seconds: float = DEFAULT_WAIT_SECONDS) -> Dict[str, Any]:
    """
    Poll until the report has a COMPLETED run that is not the one at
    ``previous_run_at``. Pass the old run's ``runAt`` after a rerun, so the old
    run, which Wiz can keep showing for a moment, is not mistaken for the new
    one. Pass None when any completed run will do.
    """
    deadline = time.monotonic() + wait_seconds
    while True:
        run = last_run(client, report_id)
        status = (run or {}).get("status")
        fresh = run is not None and (previous_run_at is None or run.get("runAt") != previous_run_at)
        if fresh and status == "COMPLETED":
            return run  # type: ignore[return-value]
        if fresh and status == "FAILED":
            raise ReportError(f"Wiz report {report_id} failed to generate{_failed_reason(client, report_id)}. "
                              "Run this fetcher again to rerun it")
        if time.monotonic() >= deadline:
            raise ReportError(
                f"Wiz report {report_id} did not finish within {wait_seconds:g} seconds (last status: "
                f"{status or 'no run yet'}). It is still generating in Wiz; run this fetcher again to "
                "download it, or raise report_wait_seconds")
        logger.info("Wiz report %s is %s; checking again in %ds", report_id, status or "starting", POLL_SECONDS)
        time.sleep(POLL_SECONDS)


def check_download_url(url: str) -> None:
    """Wiz hands back a presigned https URL. The bearer token is never sent to it,
    but refuse plaintext and embedded credentials all the same."""
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.username or parsed.password:
        raise ReportError("Wiz returned a report download URL that is not plain https")


def _gunzip(src: Path, dest: Path) -> None:
    try:
        with gzip.open(src, "rb") as zipped, dest.open("wb") as out:
            written = 0
            while chunk := zipped.read(1024 * 1024):
                written += len(chunk)
                if written > MAX_REPORT_BYTES:
                    raise ReportError(f"the report is larger than {MAX_REPORT_BYTES} bytes once decompressed")
                out.write(chunk)
    except (OSError, EOFError, zlib.error) as e:
        # gzip.BadGzipFile is an OSError. Only the type: no path or URL in the message.
        raise ReportError(f"the report download is not a complete GZIP file ({type(e).__name__})") from e


def download_report(url: str, dest: Path) -> Tuple[int, bool]:
    """
    Download a report run to ``dest`` and return (bytes written, was it GZIP).

    A GZIP download is decompressed, so ``dest`` holds the report as Wiz
    generated it: decompression is lossless and nothing else touches the bytes.
    The file is written under temporary names and renamed only when complete,
    so a failed run never leaves a truncated report behind.
    """
    check_download_url(url)
    part = dest.with_name(dest.name + ".part")
    unzipped = dest.with_name(dest.name + ".unzipped.part")
    try:
        # No Authorization header: the presigned URL carries its own signature,
        # and the Wiz bearer must never go to a storage host.
        with requests.get(url, stream=True, timeout=DOWNLOAD_TIMEOUT) as r:
            if r.status_code != 200:
                raise ReportError(f"report download failed (HTTP {r.status_code})")
            with part.open("wb") as fh:
                written = 0
                for chunk in r.iter_content(chunk_size=1024 * 1024):
                    if chunk:
                        written += len(chunk)
                        if written > MAX_REPORT_BYTES:
                            raise ReportError(f"the report download is larger than {MAX_REPORT_BYTES} bytes")
                        fh.write(chunk)
        with part.open("rb") as fh:
            zipped = fh.read(2) == _GZIP_MAGIC
        if zipped:
            _gunzip(part, unzipped)
            unzipped.replace(dest)
        else:
            part.replace(dest)
        return dest.stat().st_size, zipped
    finally:
        part.unlink(missing_ok=True)
        unzipped.unlink(missing_ok=True)
