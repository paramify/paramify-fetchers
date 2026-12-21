#!/usr/bin/env python3
"""
Wiz Issues report -> <run>/issue-reports/wiz_issues_report.csv

Downloads the latest run of a Wiz Issues report, so the file is Wiz's own CSV.
A GZIP download is decompressed; nothing else touches the bytes.

Two ways to get the report, chosen by ``manage_report``:

- ``false`` (default). Read-only: the report is created once in Wiz by a person
  and set to rerun on a schedule there. This fetcher only finds it, checks its
  last run completed recently, and downloads that run. The service account
  needs read:reports and nothing that writes.

- ``true``. The integration owns the report, as Wiz Integration Network (WIN)
  certification requires. The fetcher creates the report once (GZIP), then
  reruns that same report, at most once every ``full_sync_interval_days``
  (7 or more: WIN allows a weekly full pull, not a daily one). A run inside
  that window downloads the last completed run again instead of asking Wiz
  for another full pull. The service account also needs create:reports,
  read:issues and read:threat_issues. The only mutations sent are CreateReport
  and RerunReport (see _shared/wiz_client.py, REPORT_MUTATIONS).

What the report contains is the report's own setting in Wiz. A report this
fetcher creates covers ``project_id`` (all projects by default) with every
OPEN, IN_PROGRESS and RESOLVED Issue, in Wiz's DETAILED layout: the settings of
the legacy wiz_issues_report.py. To change them, change the report in Wiz.

Differences from the legacy wiz_issues_report.py, all deliberate:
  - No upload: uploaders/paramify_issues sends the file into the pipeline.
  - No UpdateReport: the fetcher never edits a report's settings.
  - No DELTA_MODE: a delta processed with a cycle close auto-closes every issue
    the delta did not list.
  - No column dropping: the legacy script removed "Resource original JSON".
    Issue reports are sent as the tool produced them, and the file intake
    preset ignores columns it does not map. (Size: the uploader refuses files
    over 512 MB.)
  - No state.json: the report is found by id or exact name each run, and the
    time of its last run is read from Wiz.
  - The download is written to a temp name and renamed only when complete, so a
    failed run never leaves a truncated CSV in issue-reports/.
"""

from __future__ import annotations

import logging
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

import requests

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))

from wiz_client import (  # type: ignore  # noqa: E402
    WizAuthError,
    WizClient,
    WizConfigError,
    build_client,
    report_failure,
)
from wiz_reports import (  # type: ignore  # noqa: E402
    DEFAULT_WAIT_SECONDS,
    MIN_FULL_SYNC_DAYS,
    PENDING_STATES,
    ReportError,
    create_report,
    download_report,
    find_report,
    last_run,
    needs_rerun,
    next_rerun_at,
    rerun_report,
    run_age_hours,
    wait_for_run,
)

logger = logging.getLogger("wiz_issues_report")

OUTPUT_NAME = "wiz_issues_report.csv"
DEFAULT_REPORT_NAME = "Paramify-Wiz-Issues"
# A report scheduled every 24 hours, plus time for the run itself.
DEFAULT_MAX_AGE_HOURS = 26.0
# What a report this fetcher creates contains (the legacy script's settings).
ISSUE_STATUSES = ["OPEN", "IN_PROGRESS", "RESOLVED"]
MANAGE_SCOPES_HINT = ("Managing the report needs the create:reports, read:reports, read:issues and "
                      "read:threat_issues scopes. To download a report you schedule in Wiz yourself "
                      "instead, set manage_report=false")


def report_input(name: str, project_id: str) -> Dict[str, Any]:
    """CreateReport input for the Issues report this fetcher owns. GZIP is added by create_report."""
    return {
        "name": name,
        "type": "ISSUES",
        "projectId": project_id or "*",
        "issueParams": {"type": "DETAILED", "issueFilters": {"status": list(ISSUE_STATUSES)}},
    }


def resolve_report(client: WizClient, report_id: str, name: str) -> Optional[str]:
    if report_id:
        logger.info("Using configured Wiz report %s", report_id)
        return report_id
    return find_report(client, name)


def latest_run(client: WizClient, report_id: str, max_age_hours: float,
               now: Optional[datetime] = None) -> str:
    """Read-only mode: the download URL of the report's last run, if it completed recently enough."""
    run = last_run(client, report_id)
    if not run:
        raise ReportError(f"Wiz report {report_id} has never run. Run it once in Wiz and give it a "
                          "schedule", "bad_config")
    status = run.get("status")
    if status != "COMPLETED":
        raise ReportError(f"the last run of Wiz report {report_id} is {status}, not COMPLETED. If it is "
                          "still running, run this fetcher again once it finishes")
    age_hours = run_age_hours(run, report_id, now)
    if age_hours > max_age_hours:
        raise ReportError(
            f"the last run of Wiz report {report_id} is {age_hours:.1f} hours old (limit "
            f"{max_age_hours:g}, max_report_age_hours). Check the report's schedule in Wiz")
    return _run_url(run, report_id, age_hours)


def managed_run(client: WizClient, report_id: Optional[str], name: str, project_id: str,
                interval_days: float, wait_seconds: float) -> Tuple[str, str]:
    """
    Managed mode: (report id, download URL) of a full run no older than
    ``interval_days``. The report is created when missing, and rerun only when
    its last completed run is older than Wiz's weekly limit allows.
    """
    try:
        if report_id is None:
            report_id = create_report(client, report_input(name, project_id))
            run = wait_for_run(client, report_id, None, wait_seconds)
        else:
            previous = last_run(client, report_id)
            if needs_rerun(previous, report_id, interval_days):
                rerun_report(client, report_id)
                run = wait_for_run(client, report_id, (previous or {}).get("runAt"), wait_seconds)
            elif previous is not None and previous.get("status") in PENDING_STATES:
                run = wait_for_run(client, report_id, None, wait_seconds)
            else:
                # needs_rerun() returned False for a run that is not pending: it is COMPLETED and recent.
                assert previous is not None
                run = previous
                logger.info(
                    "Reusing the full run from %s: Wiz allows one full pull every %g days, so the report "
                    "is next rerun after %s", run.get("runAt"), interval_days, next_rerun_at(run, interval_days))
    except ReportError as e:
        if e.code == "not_authorized":
            raise ReportError(f"{e}. {MANAGE_SCOPES_HINT}", e.code) from e
        raise
    return report_id, _run_url(run, report_id, run_age_hours(run, report_id))


def _run_url(run: Dict[str, Any], report_id: str, age_hours: float) -> str:
    url = run.get("url")
    if not url:
        raise ReportError(f"the last run of Wiz report {report_id} has no download URL")
    logger.info("Last run %s completed %.1f hours ago", run.get("runAt"), age_hours)
    return url


def data_rows(path: Path) -> int:
    """Rows after the header, counted on physical lines (cheap, approximate for
    quoted newlines; used only to tell 'header only' from 'has findings')."""
    with path.open("rb") as fh:
        fh.readline()
        for line in fh:
            if line.strip():
                return 1
    return 0


def _positive_number(env: str, setting: str, default: float, minimum: float = 0.0, unit: str = "") -> float:
    raw = os.environ.get(env, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        value = -1.0
    if not value > 0:
        raise WizConfigError(f"{setting} must be a positive number{unit} (got {raw!r})")
    if value < minimum:
        raise WizConfigError(f"{setting} must be at least {minimum:g}{unit} (got {raw!r})")
    return value


def max_age_hours() -> float:
    return _positive_number("WIZ_MAX_REPORT_AGE_HOURS", "max_report_age_hours", DEFAULT_MAX_AGE_HOURS,
                            unit=" of hours")


def full_sync_interval_days() -> float:
    # WIN certification: a full pull at most weekly. A shorter interval is refused here, not sent to Wiz.
    return _positive_number("WIZ_FULL_SYNC_INTERVAL_DAYS", "full_sync_interval_days", float(MIN_FULL_SYNC_DAYS),
                            minimum=float(MIN_FULL_SYNC_DAYS), unit=" days")


def manage_report() -> bool:
    raw = os.environ.get("WIZ_MANAGE_REPORT", "").strip().lower()
    if raw in {"", "false", "0", "no"}:
        return False
    if raw in {"true", "1", "yes"}:
        return True
    raise WizConfigError(f"manage_report must be true or false (got {raw!r})")


def main() -> int:
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")
    out_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    dest = out_dir / OUTPUT_NAME
    report_id = os.environ.get("WIZ_REPORT_ID", "").strip()
    name = os.environ.get("WIZ_REPORT_NAME", "").strip() or DEFAULT_REPORT_NAME
    project_id = os.environ.get("WIZ_PROJECT_ID", "").strip()
    try:
        managed = manage_report()
        limit = max_age_hours()
        interval = full_sync_interval_days()
        wait = _positive_number("WIZ_REPORT_WAIT_SECONDS", "report_wait_seconds", float(DEFAULT_WAIT_SECONDS),
                                unit=" of seconds")
        client = build_client()
        found = resolve_report(client, report_id, name)
        if managed:
            found, url = managed_run(client, found, name, project_id, interval, wait)
        elif found is None:
            raise ReportError(
                f"no Wiz report is named {name!r}. Create it once in Wiz (an Issues report, scheduled to "
                f"rerun, e.g. daily), or set report_name / report_id to an existing one", "bad_config")
        else:
            url = latest_run(client, found, limit)
        out_dir.mkdir(parents=True, exist_ok=True)
        size, zipped = download_report(url, dest)
        if managed and not zipped:
            logger.warning(
                "Wiz report %s is not GZIP-compressed. WIN certification requires GZIP: delete the report "
                "in Wiz and run again so this fetcher creates it compressed", found)
    except WizConfigError as e:
        report_failure(str(e), "bad_config")
        return 1
    except WizAuthError as e:
        report_failure(str(e), "auth_failed")
        return 1
    except ReportError as e:
        report_failure(str(e), e.code)
        return 1
    except requests.RequestException as e:
        # Only the type: the message would quote the presigned URL.
        report_failure(f"report download failed: {type(e).__name__}", "target_unreachable")
        return 1

    if size == 0:
        dest.unlink(missing_ok=True)
        report_failure("Wiz returned an empty report", "partial_failure")
        return 1
    if not data_rows(dest) and os.environ.get("WIZ_ALLOW_EMPTY", "").strip().lower() != "true":
        dest.unlink(missing_ok=True)
        report_failure("Wiz report has a header and no rows; set allow_empty=true if "
                       "zero issues is genuinely expected", "partial_failure")
        return 1
    logger.info("Saved %s (%d bytes) from Wiz report %s", dest, size, found)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
