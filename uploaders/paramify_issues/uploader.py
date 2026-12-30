#!/usr/bin/env python3
"""Upload raw issue reports from a run directory into Paramify pipelines.

The sibling of [`paramify_evidence`](../paramify_evidence/uploader.py), for the
other collection kind. Where that uploader attaches an envelope-wrapped JSON file
to an evidence set, this one sends a scan report — the vendor's own CSV, XML, JSON
or Nessus file — into the assessment's pipeline, where Paramify's file intake
preset parses it into issues. A pipeline is identified by its assessment id.

Reads `<run>/issue-reports/_issue_reports.json` (written by the runner; see
framework/issue_reports.py). Like the evidence uploader it reads nothing from
fetcher source and needs only a run directory plus a token, so it can be pointed
at an old run to re-upload.

The unit of work is one assessment per run, not one file:

1. **Upload bare.** `POST /pipelines/{id}/intake` per report, with no operation
   and no cycle. The pipeline puts it on its current cycle — the oldest one still
   open — and returns the artifact id.
2. **Process once.** `POST /pipelines/{id}/process` naming exactly the artifact
   ids this run uploaded. Never the bare form: that sweeps every unprocessed file
   on the cycle, including ones someone else put there. `operation` on an intake
   sweeps the same way, which is why uploads carry none.
3. **Close only when allowed.** Closing auto-closes every open issue the cycle
   never saw, so a close after a partial run marks real issues resolved. The
   process call is `PROCESS_CLOSE` only when the assessment's `close_cycle` is
   `after_run` AND every scan the manifest binds to it ran, succeeded, wrote a
   report and uploaded. Otherwise it is `PROCESS`, and the summary says why the
   close was skipped.
4. **Wait.** After every assessment is sent and queued, poll all the jobs
   together until each completes, fails, or is blocked behind a failed job, and
   report its counts. A job that did not complete fails the run.

Two behaviors are forced by the endpoint, as before:

- **Files are sent byte-for-byte.** The preset parses the vendor's own structure,
  so the bytes on disk are the bytes posted. Identity travels in the `artifact`
  metadata part and the sidecar instead.
- **Dedup is local.** Intake adds an artifact every time and there is no way to
  list what a cycle already holds, so this uploader records what it sent — and
  the job it queued for it — in `<run>/issue-reports/_intake_log.json`, and a
  second run skips both. The log is the only thing making a re-run safe: delete
  it and a re-run WILL upload and process the reports again.

Auth: PARAMIFY_UPLOAD_API_TOKEN (source-agnostic env — .env, secret manager, CI).
The key needs View Pipelines, Queue Pipeline Processing, View Pipeline Jobs, and
Retry and Cancel Pipeline Jobs.

Endpoint contract per Paramify REST API v0 spec 0.10.0 (https://app.paramify.com/api/documentation/).
"""

import argparse
import json
import logging
import os
import sys
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from dotenv import load_dotenv

# Runnable directly (`python uploaders/paramify_issues/uploader.py`) from any cwd,
# where only its own directory lands on sys.path. Its position in the repo is
# fixed, so derive the root.
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from framework import upload_config  # noqa: E402
from framework.clock import utc_now  # noqa: E402
from framework.code_stamp import note_token  # noqa: E402
from framework.issue_reports import (  # noqa: E402
    CLOSE_AFTER_RUN,
    CLOSE_CYCLE_FIELD,
    CLOSE_CYCLE_VALUES,
    INTAKE_LOG_NAME,
    ISSUE_REPORTS_DIR,
    SIDECAR_NAME,
    SKIPPED_FIELD,
    target_label,
)
from framework.paramify.connection import open_workspace  # noqa: E402
from framework.paramify.pipelines import (  # noqa: E402
    DEFAULT_WAIT_TIMEOUT,
    JOB_CANCELLED,
    JOB_COMPLETED,
    PROCESS,
    PROCESS_CLOSE,
    TERMINAL,
    AccessDenied,
    AssessmentRefused,
    IntakeNotEnabled,
    PipelineError,
    Pipelines,
    is_blocked,
    job_summary,
    wait_for_jobs,
)
from framework.run_files import write_text_atomic  # noqa: E402

logger = logging.getLogger("paramify_issues_uploader")

# requests buffers the entire multipart body in memory — RequestEncodingMixin
# ._encode_files calls .read() on file objects and hands the result to
# encode_multipart_formdata — so peak RSS is roughly twice the report and passing
# a file handle instead of bytes changes nothing. The endpoint accepts 10 GB; we
# refuse well below that so an oversized export is one clear message rather than
# an OOM kill partway through a batch.
#
# Lifting this means streaming the body: requests_toolbelt.MultipartEncoder (a new
# entry in pyproject.toml — it is not currently a declared dependency), or a
# hand-rolled generator body with an explicit multipart boundary.
_MAX_REPORT_BYTES = 512 * 1024 * 1024

# Content types the intake endpoint accepts, keyed by the fetcher's declared
# `output.type`. A report whose format is not here cannot be intaken at all, which
# the fetcher schema already refuses — this is the second line of that fence.
_CONTENT_TYPES = {
    "csv": "text/csv",
    "json": "application/json",
    "xml": "application/xml",
    # Nessus files are XML. Paramify keys the parser off the file extension, so
    # the generic XML type is correct and the .nessus name carries the meaning.
    "nessus": "application/xml",
}


# --------------------------------------------------------------------------- #
# Jobs
# --------------------------------------------------------------------------- #
def cycle_placement(pipelines: Pipelines, aid: str, cycle_id: Optional[str]) -> Dict:
    """Name the cycle a job landed on, and how many cycles start after it.

    Uploads land on the pipeline's oldest open cycle, not the newest, so an
    assessment with old cycles left open takes every new scan into one of them,
    and the issues never show on the cycle people look at. Best effort: the
    lookup failing never fails the upload.
    """
    if not cycle_id:
        return {}
    try:
        cycles = pipelines.list_cycles(aid)
    except Exception as e:  # noqa: BLE001 - informational only
        logger.debug("assessment %s: could not list cycles: %s", aid, e)
        return {}
    mine = next((c for c in cycles if c.get("id") == cycle_id), None)
    if mine is None:
        return {}
    def order(c: Dict) -> Tuple[str, str]:
        # Several cycles can share a start date; creation time breaks the tie.
        return (c.get("startDate") or "", c.get("createdAt") or "")

    newer = [c for c in cycles if order(c) > order(mine)]
    return {"cycle_name": mine.get("name"), "newer_cycles": len(newer)}


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def read_sidecar(run_dir: Path) -> Optional[dict]:
    """Read the run's issue-report index, or None when the run produced none."""
    path = Path(run_dir) / ISSUE_REPORTS_DIR / SIDECAR_NAME
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as e:
        raise ValueError(f"cannot read {path}: {e}") from e
    if not isinstance(data, dict) or not isinstance(data.get("reports"), list):
        raise ValueError(f"{path} is not an issue-report index (no reports list)")
    return data


def safe_report_path(run_dir: Path, name: str) -> Tuple[Optional[Path], Optional[str]]:
    """(path, None) for a report the uploader may read, else (None, why not).

    The index names each file, and the index is just a JSON file on disk: an
    edited or hostile one could name `../../.env`, an absolute path, or a symlink
    planted in issue-reports/ and have its target posted to Paramify as a "scan
    report". So the resolved path must sit inside <run>/issue-reports/ and the
    file itself must not be a symlink. Nothing is opened until this passes.
    """
    base = (Path(run_dir) / ISSUE_REPORTS_DIR).resolve()
    candidate = base / name
    try:
        if candidate.is_symlink():
            return None, "refusing to read a symlink (reports must be regular files)"
        resolved = candidate.resolve()
    except (OSError, RuntimeError, ValueError) as e:
        return None, f"cannot resolve the report path ({e})"
    if base not in resolved.parents:
        return None, f"path resolves outside {ISSUE_REPORTS_DIR}/ (refusing to read it)"
    return resolved, None


def _read_report_bytes(path: Path) -> bytes:
    """Read a vetted report without following a symlink swapped in since the check."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as fh:
        return fh.read()


def _log_key(record: dict, assessment_id: str) -> str:
    """Dedup identity: this file, from this run, into this assessment.

    Deliberately the same shape as the evidence uploader's filename+run_id
    idempotency, so both uploaders answer "will re-running duplicate?" the same
    way. Keyed on the assessment too, so pointing a manifest at a second
    assessment and re-uploading correctly sends the report again.
    """
    return f"{assessment_id}|{record.get('run_id')}|{record.get('file')}"


def read_intake_log(run_dir: Path) -> Tuple[Dict[str, dict], Dict[str, List[dict]]]:
    """Read what this run already uploaded, and the jobs it already queued.

    Returns (uploaded, jobs): `uploaded` keyed by _log_key, `jobs` keyed by
    assessment id, oldest first.
    """
    path = Path(run_dir) / ISSUE_REPORTS_DIR / INTAKE_LOG_NAME
    if not path.exists():
        return {}, {}
    try:
        data = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as e:
        # Fail loudly rather than silently re-uploading: a corrupt log that is
        # treated as empty duplicates every issue in the report.
        raise ValueError(
            f"cannot read {path} ({e}) — it records what was already intaken, and "
            f"ignoring it would duplicate. Inspect or delete it to proceed."
        ) from e
    if not isinstance(data, dict):
        return {}, {}
    uploaded = data.get("uploaded")
    jobs = data.get("jobs")
    return (
        uploaded if isinstance(uploaded, dict) else {},
        jobs if isinstance(jobs, dict) else {},
    )


def write_intake_log(
    run_dir: Path, uploaded: Dict[str, dict], jobs: Dict[str, List[dict]]
) -> Optional[Path]:
    path = Path(run_dir) / ISSUE_REPORTS_DIR / INTAKE_LOG_NAME
    body = {"updated_at": utc_now(), "uploaded": uploaded, "jobs": jobs}
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        write_text_atomic(path, json.dumps(body, indent=2))
    except OSError as e:
        logger.error(
            "could not write %s (%s) — a re-run will duplicate these uploads", path, e
        )
        return None
    return path


def build_artifact_meta(record: dict) -> Dict:
    """The `artifact` part: title, provenance note, and the effective date.

    `effectiveDate` is the collection time, not now: it is the date the scan
    describes. It does not choose a cycle — a pipeline always takes an upload
    onto its current cycle — so uploading an old run lands on whichever cycle is
    open, and the date is what still says when the scan was taken.
    """
    note_parts = [
        f"fetcher={record.get('fetcher_name')}",
        f"version={record.get('fetcher_version')}",
        f"run_id={record.get('run_id')}",
        f"status={record.get('status')}",
    ]
    code = note_token(record)
    if code:
        note_parts.append(code)
    if record.get("sha256"):
        note_parts.append(f"sha256={record['sha256']}")
    if record.get("target"):
        note_parts.append(f"target={json.dumps(record['target'], separators=(',', ':'))}")
    return {
        "title": record.get("title") or record.get("file"),
        "note": "; ".join(note_parts),
        "effectiveDate": record.get("collected_at") or utc_now(),
    }


# --------------------------------------------------------------------------- #
# Planning: which reports go to which assessment, and may its cycle close
# --------------------------------------------------------------------------- #
def _resolve(overrides: Dict, fetcher_name: Optional[str], item: dict, field: str):
    """An override from the uploader config wins over what the run recorded, except over a
    value the target set for itself: the override names a fetcher, and applying it would
    merge targets that each have their own assessment."""
    if (item.get("target") or {}).get(field):
        return item.get(field)
    override = (overrides.get(fetcher_name) or {}) if fetcher_name else {}
    return override.get(field) or item.get(field)


def plan_assessments(index: dict, overrides: Optional[Dict] = None) -> Dict[str, dict]:
    """Group a run's reports by the assessment they go to.

    Returns {assessment_id: {"records", "invocations", "skipped", "policies",
    "name"}}, in the order assessments first appear. Reports with no assessment
    are grouped under "" so the caller can report them.

    `invocations` is None for a sidecar written before invocations were
    recorded: such a run cannot show that every target succeeded, so its cycle
    is never closed automatically. `skipped`, the scans that did not run, is None
    when the run never ended or predates that list, for the same reason.
    """
    overrides = overrides or {}
    groups: Dict[str, dict] = {}

    def group(aid: str) -> dict:
        return groups.setdefault(aid, {
            "records": [], "invocations": [] if "invocations" in index else None,
            "skipped": [] if SKIPPED_FIELD in index else None,
            "policies": set(), "name": None,
            # Why the run's index cannot prove the run was complete (see
            # framework/issue_reports.CANNOT_CLOSE_FIELD), or None.
            "cannot_close": index.get("cannot_close"),
        })

    for record in index.get("reports") or []:
        fetcher = record.get("fetcher_name")
        aid = _resolve(overrides, fetcher, record, "assessment_id") or ""
        g = group(aid)
        g["records"].append(record)
        g["policies"].add(_resolve(overrides, fetcher, record, CLOSE_CYCLE_FIELD))
        g["name"] = g["name"] or record.get("assessment_name")
    for inv in index.get("invocations") or []:
        fetcher = inv.get("fetcher_name")
        aid = _resolve(overrides, fetcher, inv, "assessment_id") or ""
        g = group(aid)
        g["invocations"].append(inv)
        g["policies"].add(_resolve(overrides, fetcher, inv, CLOSE_CYCLE_FIELD))
    for scan in index.get(SKIPPED_FIELD) or []:
        aid = _resolve(overrides, scan.get("fetcher_name"), scan, "assessment_id")
        if aid in groups:
            groups[aid]["skipped"].append(scan)
    return groups


def close_decision(
    group: dict, files_ok: bool, earlier_jobs: Optional[List[dict]] = None
) -> Tuple[str, Optional[str]]:
    """(operation, why the close was skipped) for one assessment in one run.

    `files_ok`: every report bound to the assessment was uploaded (now or by an
    earlier attempt at this run) — none failed, none were skipped.
    `earlier_jobs`: jobs an earlier attempt at this run queued. A close covers
    the whole cycle, so an earlier job that has not completed — failed, still
    queued, still running — means some of this run's files are not processed
    yet, and closing would auto-close their issues.
    """
    policies = group["policies"]
    if policies != {CLOSE_AFTER_RUN}:
        return PROCESS, None if policies == {"never"} else "close_cycle is not after_run for every fetcher"
    if group.get("cannot_close"):
        return PROCESS, f"close skipped: {group['cannot_close']}"
    invocations = group["invocations"]
    if invocations is None:
        return PROCESS, (
            "close skipped: this run predates invocation tracking, so it cannot show "
            "every target succeeded — check that every scan is there, then close it with "
            "`paramify issues close`"
        )
    if not invocations:
        # Reports with no invocation behind them (an override re-pointed them, or
        # the index was edited): nothing shows the run was complete.
        return PROCESS, "close skipped: no invocation record shows this run was complete"
    failed = [
        inv for inv in invocations if inv.get("status") != "success"
    ]
    if failed:
        return PROCESS, f"close skipped: {len(failed)} target(s) failed ({_names(failed)})"
    no_file = [inv for inv in invocations if not inv.get("files")]
    if no_file:
        return PROCESS, f"close skipped: {len(no_file)} scan(s) wrote no report ({_names(no_file)})"
    skipped = group["skipped"]
    if skipped is None:
        return PROCESS, (
            "close skipped: this run was stopped before it ended, or predates the list of "
            "skipped scans, so one may be missing — check that every scan is there, then "
            "close it with `paramify issues close`"
        )
    if skipped:
        names = ", ".join(sorted({
            f"{s.get('entry_key')}{_target_label(s.get('target'))}: {s.get('reason')}" for s in skipped
        }))
        return PROCESS, f"close skipped: {len(skipped)} scan(s) did not run ({names})"
    if not files_ok:
        return PROCESS, "close skipped: not every report for this assessment was uploaded"
    unfinished = [
        j for j in earlier_jobs or []
        if j.get("status") not in (JOB_COMPLETED, JOB_CANCELLED)
    ]
    if unfinished:
        names = ", ".join(f"{j.get('job_id')} {j.get('status')}" for j in unfinished)
        return PROCESS, (
            f"close skipped: an earlier job for this run has not completed ({names}); "
            f"see `paramify issues jobs`, then close with `paramify issues close`"
        )
    return PROCESS_CLOSE, None


def _names(invocations: List[dict]) -> str:
    return ", ".join(sorted({
        f"{inv.get('fetcher_name')}{_target_label(inv.get('target'))}" for inv in invocations
    }))


def _target_label(target: Optional[dict]) -> str:
    value = target_label(target)
    return f"[{value}]" if value else ""


def _processed_ids(jobs: List[dict]) -> set:
    """Artifacts already handed to a job this run queued that can still process them.

    A cancelled job never will, so its artifacts are queued again. A failed one
    is not: `paramify issues jobs --retry` retries it in place, and queueing its
    artifacts again would process them twice once the retry succeeds.
    """
    return {
        aid for job in jobs if job.get("status") != JOB_CANCELLED
        for aid in job.get("artifact_ids") or []
    }


def _refresh_jobs(pipelines: Pipelines, jobs: List[dict]) -> None:
    """Re-read logged jobs that may have moved since they were recorded (a
    failed one retried, a queued one finished), in place. Best effort: a job
    that cannot be read keeps its logged state."""
    for job in jobs:
        if job.get("status") in (JOB_COMPLETED, JOB_CANCELLED) or not job.get("job_id"):
            continue
        try:
            job.update(job_summary(pipelines.get_job(job["job_id"])))
        except PipelineError as e:
            logger.warning("could not re-read job %s (%s)", job.get("job_id"), e)


# --------------------------------------------------------------------------- #
# Upload
# --------------------------------------------------------------------------- #
def upload_run(
    run_dir: Path,
    *,
    config: Optional[Dict] = None,
    token: Optional[str] = None,
    base_url: Optional[str] = None,
    dry_run: bool = False,
    force: bool = False,
    wait: bool = True,
    wait_timeout: Optional[float] = None,
    on_event: Optional[Callable[[dict], None]] = None,
    pipelines: Optional[Pipelines] = None,
) -> Dict:
    """Send every issue report in one completed run into its assessment's pipeline.

    Returns a summary in the same shape as the evidence uploader's, so a
    front-end renders both with one code path, plus `assessments`: one entry per
    assessment with the operation sent and the job's outcome.

    `force` re-sends reports already listed in this run's `_intake_log.json`,
    and processes them again. Only use it when a previous intake was parsed
    incorrectly.
    """
    on_event = on_event or (lambda _event: None)
    config = config or {}

    # Unlike the evidence uploader this defaults to True. A failed evidence fetch
    # still documents the attempt, but a truncated scan report is parsed into
    # issues: findings missing from a partial file read as resolved, silently
    # closing real vulnerabilities. Opt in per run if you know the file is whole.
    skip_failed = bool(config.get("skip_failed", True))
    overrides = config.get("overrides") or {}
    if wait_timeout is None:
        wait_timeout = float(config.get("wait_timeout_sec") or DEFAULT_WAIT_TIMEOUT)

    run_dir = Path(run_dir)
    if not run_dir.is_dir():
        msg = f"No run directory to upload: {run_dir}"
        logger.error(msg)
        raise ValueError(msg)

    index = read_sidecar(run_dir)
    if index is None:
        msg = (
            f"{run_dir} has no {ISSUE_REPORTS_DIR}/{SIDECAR_NAME} — this run collected no "
            f"issue reports (a run of evidence fetchers only). Nothing to intake."
        )
        logger.error(msg)
        raise ValueError(msg)

    base_url, made = open_workspace(config, base_url=base_url, token=token, use=pipelines,
                                    dry_run=dry_run, wrap=Pipelines, log=logger)
    # A dry run makes no API calls at all: the intake log predicts what it can.
    pipelines = None if dry_run else made

    records = index.get("reports") or []
    logger.info(
        "Intaking %d issue report(s) from %s%s",
        len(records), run_dir, " (dry-run)" if dry_run else "",
    )
    on_event({
        "event": "upload_start",
        "run_dir": str(run_dir),
        "base_url": base_url,
        "dry_run": dry_run,
        "files": len(records),
    })

    # Read the log in dry-run too. Skipping it made the preview promise to send
    # files the real run skips as duplicates — and predicting duplicates is the
    # main thing a preview is for. A corrupt log must still not crash a preview,
    # so that case degrades to "cannot predict duplicates" rather than propagating.
    try:
        already, jobs = read_intake_log(run_dir)
    except ValueError as e:
        if not dry_run:
            raise
        logger.warning("%s — this dry-run cannot predict duplicates", e)
        already, jobs = {}, {}

    results: List[Dict] = []
    assessments: List[Dict] = []
    uploaded = skipped_dup = skipped_failed = errors = jobs_failed = 0
    halted: Optional[str] = None
    # Jobs to wait on once every assessment's reports are sent and processing is
    # queued: (assessment id, logged job state). Waiting inline would make each
    # assessment wait for the one before it, though their jobs run independently.
    to_wait: List[Tuple[str, dict]] = []

    def add_result(result: Dict) -> None:
        results.append(result)
        on_event({"event": "upload_file", **result})

    def save_log() -> None:
        if not dry_run:
            write_intake_log(run_dir, already, jobs)

    def recorded(aid: str, job_state: dict) -> None:
        nonlocal jobs_failed
        if job_state.get("status") != JOB_COMPLETED:
            jobs_failed += 1
        save_log()

    def wait_on_queued() -> None:
        if to_wait:
            _wait_and_record(pipelines, to_wait, wait_timeout, on_event, recorded)

    try:
        for aid, group in plan_assessments(index, overrides).items():
            if halted:
                break
            group_records = group["records"]

            if not aid:
                for record in group_records:
                    name = record.get("file") or "?"
                    logger.error("%s: no assessment_id — collected but nowhere to send it", name)
                    errors += 1
                    add_result({
                        "file": name,
                        "outcome": "error",
                        "reason": (
                            f"no assessment_id for {record.get('fetcher_name')}; set one with "
                            f"`paramify assessments select {record.get('fetcher_name')}` and "
                            f"re-run, or pass an override in --config"
                        ),
                    })
                continue

            entry: Dict = {
                "assessment_id": aid,
                "assessment_name": group["name"],
                "files": len(group_records),
                "uploaded": 0,
                "operation": None,
                "close_skipped": None,
                "job": None,
                "error": None,
            }
            assessments.append(entry)

            # The close policy is checked before anything is sent: once a report is
            # uploaded it sits on the cycle whether or not it is processed.
            bad = sorted({str(p) for p in group["policies"] if p not in CLOSE_CYCLE_VALUES})
            if bad:
                reason = (
                    f"{CLOSE_CYCLE_FIELD} is {', '.join(bad)} for this assessment. Set it in "
                    f"the manifest that produced this run (`paramify assessments select "
                    f"--close-cycle after_run|never`) and upload again — `paramify issues "
                    f"upload` reads it from there when the run recorded none — or set "
                    f"overrides.<fetcher>.{CLOSE_CYCLE_FIELD} in --config"
                )
                logger.error("assessment %s: %s", aid, reason)
                entry["error"] = reason
                for record in group_records:
                    errors += 1
                    add_result({"file": record.get("file") or "?", "outcome": "error",
                                "assessment_id": aid, "reason": reason})
                continue

            files_ok = True
            would_send = 0
            stop_assessment: Optional[str] = None
            for record in group_records:
                name = record.get("file") or "?"
                if stop_assessment:
                    files_ok = False
                    errors += 1
                    add_result({"file": name, "outcome": "error", "assessment_id": aid,
                                "reason": f"not sent: {stop_assessment}"})
                    continue
                # Per-file isolation, same as the evidence uploader: one unreadable or
                # rejected report never aborts the batch.
                try:
                    if record.get("status") == "failed" and skip_failed:
                        logger.info("%s: collection failed and skip_failed set; skipping", name)
                        skipped_failed += 1
                        files_ok = False
                        add_result({"file": name, "outcome": "skipped_failed",
                                    "assessment_id": aid})
                        continue

                    content_type = _CONTENT_TYPES.get(record.get("format") or "")
                    if not content_type:
                        logger.error("%s: format %r cannot be intaken", name, record.get("format"))
                        errors += 1
                        files_ok = False
                        add_result({
                            "file": name,
                            "outcome": "error",
                            "reason": (
                                f"format {record.get('format')!r} is not one of "
                                f"{', '.join(sorted(_CONTENT_TYPES))}"
                            ),
                        })
                        continue

                    path, unsafe = safe_report_path(run_dir, name)
                    if path is None:
                        logger.error("%s: %s; skipped, not read", name, unsafe)
                        errors += 1
                        files_ok = False
                        add_result({"file": name, "outcome": "error", "reason": unsafe})
                        continue
                    if not path.is_file():
                        logger.error("%s: listed in the index but missing from disk", name)
                        errors += 1
                        files_ok = False
                        add_result({"file": name, "outcome": "error",
                                    "reason": "listed in the index but not on disk"})
                        continue

                    key = _log_key(record, aid)
                    if key in already and not force:
                        logger.info("%s: already intaken into this assessment; skipping", name)
                        skipped_dup += 1
                        add_result({"file": name, "outcome": "skipped_duplicate",
                                    "assessment_id": aid,
                                    "artifact_id": already[key].get("artifact_id")})
                        continue

                    meta = build_artifact_meta(record)
                    if dry_run:
                        logger.info(
                            "would intake %s (%s, %s bytes) → assessment %s as %r",
                            name, record.get("format"), record.get("bytes"), aid, meta["title"],
                        )
                        would_send += 1
                        add_result({"file": name, "outcome": "would_upload",
                                    "assessment_id": aid, "title": meta["title"]})
                        continue

                    size = path.stat().st_size
                    if size > _MAX_REPORT_BYTES:
                        logger.error("%s: %d bytes exceeds the in-memory intake limit", name, size)
                        errors += 1
                        files_ok = False
                        add_result({
                            "file": name,
                            "outcome": "error",
                            "reason": (
                                f"{size / 1048576:.0f} MB exceeds the "
                                f"{_MAX_REPORT_BYTES // 1048576} MB limit for a single report "
                                f"(the upload is buffered in memory; streaming intake is not "
                                f"implemented)"
                            ),
                        })
                        continue

                    # Read as bytes and post unchanged — the whole point of an issue
                    # report. Never json.load/dump a .json report here: re-serializing
                    # would reorder keys and rewrite numbers, and the file is supposed
                    # to be the vendor's own artifact.
                    content = _read_report_bytes(path)
                    artifact = pipelines.intake(aid, name, content, content_type, meta)
                    artifact_id = artifact.get("id")
                    uploaded += 1
                    entry["uploaded"] += 1
                    already[key] = {
                        "file": name,
                        "assessment_id": aid,
                        "artifact_id": artifact_id,
                        "sha256": record.get("sha256"),
                        "uploaded_at": utc_now(),
                    }
                    # Written per file, not once at the end: a batch that dies halfway
                    # through must not re-send what it already sent.
                    save_log()
                    logger.info("intaken %s → assessment %s (artifact %s)", name, aid, artifact_id)
                    add_result({
                        "file": name,
                        "outcome": "uploaded",
                        "assessment_id": aid,
                        "artifact_id": artifact_id,
                    })
                except (IntakeNotEnabled, AccessDenied) as e:
                    # Workspace-wide, not per-file: every remaining report would fail
                    # identically, so stop and say so once.
                    logger.error("%s", e)
                    errors += 1
                    files_ok = False
                    halted = str(e)
                    add_result({"file": name, "outcome": "error", "error": str(e)[:300]})
                    break
                except AssessmentRefused as e:
                    logger.error("%s", e)
                    errors += 1
                    files_ok = False
                    stop_assessment = str(e)[:300]
                    entry["error"] = stop_assessment
                    add_result({"file": name, "outcome": "error", "assessment_id": aid,
                                "error": stop_assessment})
                except Exception as e:  # noqa: BLE001 — one report's failure is not the batch's
                    logger.error("%s: intake failed: %s", name, e)
                    errors += 1
                    files_ok = False
                    add_result({"file": name, "outcome": "error", "error": str(e)[:300]})
                    continue

            if halted:
                break

            # Everything this run has on the cycle for this assessment that no job
            # of ours has taken yet — including uploads from an earlier attempt that
            # died before its process call.
            assessment_jobs = jobs.setdefault(aid, [])
            if pipelines is not None and assessment_jobs:
                _refresh_jobs(pipelines, assessment_jobs)
                save_log()
            taken = _processed_ids(assessment_jobs)
            pending = [
                v["artifact_id"] for v in already.values()
                if v.get("assessment_id") == aid and v.get("artifact_id")
                and v["artifact_id"] not in taken
            ]
            operation, close_skipped = close_decision(group, files_ok, assessment_jobs)
            entry["operation"] = operation
            entry["close_skipped"] = close_skipped

            if dry_run:
                count = len(pending) + would_send
                if count:
                    logger.info("would process %d artifact(s) on %s with %s", count, aid, operation)
                on_event({"event": "process_plan", "assessment_id": aid,
                          "artifacts": count, "operation": operation if count else None,
                          "close_skipped": close_skipped})
                continue

            if not pending:
                # Nothing new to queue. A job an earlier attempt queued is still this
                # run's outcome: report it (waiting on it if asked) rather than
                # claiming there is nothing to do.
                last = assessment_jobs[-1] if assessment_jobs else None
                entry["operation"] = None
                if last is None:
                    on_event({"event": "process_skipped", "assessment_id": aid,
                              "reason": "nothing new to process"})
                    continue
                entry["operation"] = last.get("operation")
                entry["job"] = last
                if last.get("status") not in TERMINAL and wait and pipelines:
                    # Counted once the wait settles it, with the jobs queued below.
                    to_wait.append((aid, last))
                    continue
                on_event({"event": "process_skipped", "assessment_id": aid,
                          "reason": f"already queued as job {last.get('job_id')} "
                                    f"({last.get('status')})"})
                still_running = (
                    not wait and last.get("status") not in TERMINAL and not is_blocked(last)
                )
                if last.get("status") != JOB_COMPLETED and not still_running:
                    jobs_failed += 1
                continue

            try:
                job = pipelines.process(aid, pending, operation)
            except (IntakeNotEnabled, AccessDenied) as e:
                logger.error("%s", e)
                errors += 1
                halted = str(e)
                entry["error"] = str(e)[:300]
                break
            except Exception as e:  # noqa: BLE001 — the files are up; say what did not happen
                logger.error("assessment %s: process failed: %s", aid, e)
                errors += 1
                entry["error"] = (
                    f"uploaded {len(pending)} artifact(s) but could not queue processing: "
                    f"{str(e)[:300]}. Re-run `paramify issues upload` to try the process "
                    f"call again — the uploads are logged and will not be re-sent."
                )
                continue

            job_state = {
                **job_summary(job),
                "operation": operation,
                "artifact_ids": pending,
                "queued_at": utc_now(),
                **cycle_placement(pipelines, aid, job.get("cycleId")),
            }
            assessment_jobs.append(job_state)
            save_log()
            logger.info(
                "queued %s job %s on assessment %s over %d artifact(s)%s",
                operation, job_state["job_id"], aid, len(pending),
                f" ({close_skipped})" if close_skipped else "",
            )
            on_event({"event": "job_queued", "assessment_id": aid,
                      "job_id": job_state["job_id"], "operation": operation,
                      "artifacts": len(pending), "close_skipped": close_skipped,
                      "cycle_id": job_state.get("cycle_id"),
                      "cycle_name": job_state.get("cycle_name"),
                      "newer_cycles": job_state.get("newer_cycles", 0)})

            entry["job"] = job_state
            if wait:
                to_wait.append((aid, job_state))
    except Exception:
        # Jobs queued before the crash are still this run's outcome. Not on
        # Ctrl-C: that must stop the run, not start a wait.
        wait_on_queued()
        raise
    # Also after a halt: the jobs already queued are this run's outcome.
    wait_on_queued()

    summary = {
        "run_dir": str(run_dir),
        "base_url": base_url,
        "dry_run": dry_run,
        "uploaded": uploaded,
        "skipped_duplicate": skipped_dup,
        "skipped_failed": skipped_failed,
        "errors": errors,
        "jobs_failed": jobs_failed,
        "files": len(records),
        "results": results,
        "assessments": assessments,
        "log_path": str(Path(run_dir) / ISSUE_REPORTS_DIR / INTAKE_LOG_NAME)
        if not dry_run and (uploaded or any(jobs.values())) else None,
        "ok": errors == 0 and jobs_failed == 0,
    }
    if halted:
        summary["halted"] = halted
    logger.info(
        "Done: uploaded=%d skipped_duplicate=%d skipped_failed=%d errors=%d jobs_failed=%d",
        uploaded, skipped_dup, skipped_failed, errors, jobs_failed,
    )
    on_event({"event": "upload_complete", **summary})
    return summary


def _wait_and_record(
    pipelines: Pipelines, waits: List[Tuple[str, dict]], timeout: float,
    on_event: Callable[[dict], None],
    on_recorded: Callable[[str, dict], None],
) -> None:
    """Wait on every job at once and fold each outcome into its logged job state
    (in place). `on_recorded(aid, job_state)` runs as each job settles, so its
    outcome is saved before the slower jobs finish.

    Keyed by assessment: a process reply that was not JSON leaves a job with no
    id, which cannot be polled and is recorded as failed rather than dropped.
    """
    by_aid = dict(waits)
    aids_by_job: Dict[str, List[str]] = {}

    def record(aid: str) -> None:
        job_state = by_aid[aid]
        on_event({"event": "job_complete", "assessment_id": aid, **job_state})
        on_recorded(aid, job_state)

    for aid, job_state in by_aid.items():
        if job_state.get("job_id"):
            aids_by_job.setdefault(job_state["job_id"], []).append(aid)
            continue
        job_state["poll_error"] = ("the process call returned no job id, so the job cannot be "
                                   "followed; check the assessment's jobs in Paramify")
        logger.error("assessment %s: %s", aid, job_state["poll_error"])
        record(aid)

    def on_status(job_id: str, job: Dict) -> None:
        for aid in aids_by_job[job_id]:
            on_event({"event": "job_status", "assessment_id": aid,
                      "job_id": job.get("id"), "status": job.get("status")})

    def on_done(job_id: str, job: Optional[Dict], timed_out: bool,
                error: Optional[PipelineError]) -> None:
        for aid in aids_by_job[job_id]:
            job_state = by_aid[aid]
            if error is not None:
                job_state["poll_error"] = str(error)[:300]
            else:
                job_state.update(job_summary(job))
                if timed_out:
                    job_state["timed_out"] = True
                if job_state.get("status") != JOB_COMPLETED:
                    logger.error(
                        "job %s on assessment %s ended %s%s", job_state.get("job_id"), aid,
                        job_state.get("status"),
                        f" (blocked by {job_state['blocked_by']})"
                        if job_state.get("blocked_by") else "",
                    )
            record(aid)

    if aids_by_job:
        wait_for_jobs(pipelines, list(aids_by_job), timeout=timeout,
                      on_status=on_status, on_done=on_done)


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #
def main(argv=None) -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()

    parser = argparse.ArgumentParser(
        description="Send raw issue reports from a run directory into Paramify pipelines"
    )
    parser.add_argument("run_dir", nargs="?",
                        help="Run directory to upload (default: latest under --output-dir)")
    parser.add_argument("--output-dir", default="./evidence",
                        help="Base dir to find the latest run in (default ./evidence)")
    parser.add_argument("--config", help="Uploader config YAML (base_url, overrides, skip_failed)")
    parser.add_argument("--dry-run", action="store_true",
                        help="Resolve and report what would be sent; no API calls")
    parser.add_argument("--force", action="store_true",
                        help="Re-send and re-process reports already listed in this run's "
                             "_intake_log.json")
    parser.add_argument("--no-wait", action="store_true",
                        help="Queue processing and exit without waiting for the job")
    parser.add_argument("--wait-timeout", type=float, default=None,
                        help=f"Seconds to wait for each job (default {DEFAULT_WAIT_TIMEOUT})")
    args = parser.parse_args(argv)

    from framework import api  # lazy: only the script entry point needs the facade

    latest = None if args.run_dir else api.latest_run(args.output_dir, kind="issue_report")
    run_dir = Path(args.run_dir) if args.run_dir else (Path(latest["dir"]) if latest else None)
    if not run_dir or not run_dir.is_dir():
        logger.error(
            "No run directory to upload (looked for %s)",
            args.run_dir or f"latest run-* under {args.output_dir}",
        )
        return 1
    try:
        summary = upload_run(
            run_dir, config=upload_config.load(args.config), dry_run=args.dry_run, force=args.force,
            wait=not args.no_wait, wait_timeout=args.wait_timeout,
        )
    except ValueError as e:
        logger.error("%s", e)  # most were logged where raised; a bad --config was not
        return 1
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
