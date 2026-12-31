"""What the Paramify-facing pages share: the worker messages, how an upload or
pipeline event reads as a log line, which run a page acts on, and the busy guard
that lets one Paramify write run at a time.

The Paramify page (evidence upload, scripts) and the Pipelines page (scan
reports) both stream ``api.upload_run``-shaped events, so the log line for each
event lives here once.
"""

from __future__ import annotations

from rich.text import Text
from textual.message import Message

from framework import api
from framework.sync.providers.evidence_sets import FREQUENCY
from framework.tui import palette
from framework.tui.components.app_access import UsesFetcherApp
from framework.tui.words import plural


class UploadEvent(Message):
    """Carries one api.upload_run() / issues_upload_run() event dict from a worker thread."""

    def __init__(self, ev: dict) -> None:
        self.ev = ev
        super().__init__()


class PipelineEvent(Message):
    """Carries one result of a pipeline action (jobs, retry/cancel, close) from a
    worker thread."""

    def __init__(self, ev: dict) -> None:
        self.ev = ev
        super().__init__()


BUSY_NOTICE = "A Paramify operation is already in progress."


class ParamifyWriter(UsesFetcherApp):
    """A page that writes to Paramify. Only one write runs at a time, across pages.

    The evidence upload and scripts sync (Paramify page) and the scan-report send
    and cycle close (Pipelines page) shared one page, and one busy guard, before
    scan reports moved to their own tab: a second operation was refused while one
    ran. `_busy` keeps that guard across both pages; each page reports its own
    work through `_own_busy`.
    """

    @property
    def _own_busy(self) -> bool:
        raise NotImplementedError

    @property
    def _busy(self) -> bool:
        """Whether any Paramify write is running, on this page or another."""
        return any(
            page._own_busy for page in self.screen.walk_children() if isinstance(page, ParamifyWriter)
        )


COUNT_LABELS = (
    ("issuesCreated", "created"),
    ("issuesUpdated", "updated"),
    ("issuesSeenClosed", "seen-closed"),
    ("issuesAutoClosed", "auto-closed"),
)


def job_text(job: dict) -> Text:
    """One finished pipeline job as a log line: what it did, or why it stopped."""
    status = job.get("status") or "?"
    counts = job.get("counts") or {}
    shown = [f"{counts[k]} {label}" for k, label in COUNT_LABELS if counts.get(k) is not None]
    # Same marks as the CLI: a queued or running job is waiting, not failed —
    # unless it is queued behind a failed one, which needs a person.
    if status == "COMPLETED":
        mark, style = "OK", palette.OK
    elif status == "FAILED" or job.get("blocked_by"):
        mark, style = "FAIL", palette.FAIL
    elif status == "CANCELLED":
        mark, style = "SKIP", palette.WARN
    else:
        mark, style = "WAIT", palette.WARN
    text = Text(f"  [{mark}] job {job.get('job_id')} {status}", style=style)
    if shown:
        text.append("  " + ", ".join(shown))
    if job.get("blocked_by"):
        text.append(
            f"  blocked by failed job {job['blocked_by']} — "
            f"paramify issues jobs --retry {job['blocked_by']}", style=palette.FAIL,
        )
    if job.get("timed_out"):
        text.append("  still running — check with `paramify issues jobs`", style=palette.WARN)
    for key in ("error", "poll_error"):
        if job.get(key):
            text.append(f"  {job[key]}", style="dim")
    return text


def upload_event_lines(ev: dict, noun: str) -> list[Text]:
    """The log lines one upload event writes; [] for events that only move state."""
    etype = ev.get("event")
    if etype == "upload_start":
        mode = " (dry-run)" if ev.get("dry_run") else ""
        return [Text(f"Uploading {plural(ev.get('files', 0), noun)} from {ev.get('run_dir', '')}{mode}", style="bold")]
    if etype == "delivery_file":
        n = ev.get("n")
        progress = f"{n}/{ev.get('of')} " if n is not None else ""
        outcome = ev.get("outcome")
        style = palette.OK if outcome == "uploaded" else palette.WARN
        reason = f"  {ev['reason']}" if ev.get("reason") else ""
        return [Text(f"  {progress}{ev.get('file', '?')} {outcome}{reason}", style=style)]
    if etype == "upload_file":
        outcome = ev.get("outcome")
        if outcome == "uploaded":
            icon, style = "OK", palette.OK
        elif outcome in ("skipped_duplicate", "skipped_failed", "would_upload"):
            icon, style = "SKIP", palette.WARN
        else:
            icon, style = "FAIL", palette.FAIL
        if ev.get("reference_id"):
            ref = f"  → {ev.get('reference_id')}"
        elif ev.get("assessment_id"):
            ref = f"  → assessment {ev.get('assessment_id')}"
        else:
            ref = ""
        if ev.get("channel"):
            ref += f" (channel {ev.get('channel')})"
        why = ev.get("reason") or ev.get("error")
        suffix = f"  {why}" if why else ""
        return [Text(f"  [{icon}] {ev.get('file', '?')}  {outcome}{ref}{suffix}", style=style)]
    if etype == "action_end" and str(ev.get("action_id", "")).startswith(f"{FREQUENCY}/") and ev.get("message"):
        # A frequency change that didn't happen: the CLI lists it after the upload too.
        if ev.get("status") == "noop":
            return [Text(f"  [WARN] {ev['message']}", style=palette.WARN)]
        if ev.get("status") in ("failed", "refused"):
            return [Text(f"  [FAIL] {ev['message']}", style=palette.FAIL)]
        return []
    if etype == "process_plan" and ev.get("operation"):
        return [Text(
            f"  [DRY] would {ev['operation']} {plural(ev.get('artifacts', 0), 'file')}"
            f" on assessment {ev.get('assessment_id')}", style=palette.WARN,
        )]
    if etype == "job_queued":
        why = f"  {ev['close_skipped']}" if ev.get("close_skipped") else ""
        lines = [Text(
            f"  [OK] queued {ev.get('operation')} job {ev.get('job_id')}"
            f" on assessment {ev.get('assessment_id')}{why}", style=palette.OK,
        )]
        if ev.get("newer_cycles"):
            lines.append(Text(
                f"  [WARN] landed on cycle {ev.get('cycle_name')!r}, the oldest open "
                f"cycle; {plural(ev['newer_cycles'], 'newer cycle')} show nothing until it's "
                f"closed", style=palette.WARN,
            ))
        return lines
    if etype == "job_complete":
        return [job_text(ev)]
    if etype == "process_skipped":
        return [Text(
            f"  [SKIP] nothing new to process on assessment {ev.get('assessment_id')}"
            f"  {ev.get('reason', '')}", style=palette.WARN,
        )]
    return []


def upload_summary(ev: dict, noun: str = "file") -> str:
    """An upload_complete event as one sentence: "Uploaded 3 files, 1 already there."."""
    parts = ["Dry run: nothing uploaded" if ev.get("dry_run") else f"Uploaded {plural(ev.get('uploaded', 0), noun)}"]
    if ev.get("skipped_duplicate"):
        parts.append(f"{ev['skipped_duplicate']} already there")
    if ev.get("errors"):
        parts.append(plural(ev["errors"], "error"))
    if ev.get("dropped"):
        parts.append(f"{ev['dropped']} dropped")
    if ev.get("jobs_failed"):
        parts.append(f"{plural(ev['jobs_failed'], 'job')} failed")
    return ", ".join(parts) + "."


def pipeline_wait_lines(entries: dict) -> list[Text]:
    """One amber line per pipeline entry whose batch is submitted but not approved.

    Only `approved is False` counts: None means the file went direct (a workspace
    without batches), which is not a warning.
    """
    lines = []
    for key, entry in entries.items():
        pipe = (entry or {}).get("pipeline") or {}
        if pipe.get("approved") is False:
            batch = entry.get("batch_reference") or entry.get("batch_id")
            behind = entry.get("waiting_behind") or []
            if behind:
                # Paramify approves a batch only after every earlier one on its channel.
                ahead = ", ".join(behind)
                text = (f"{batch or 'the batch'} is waiting behind {ahead}; the {pipe.get('type')} pipeline runs "
                        f"once {ahead} {'is' if len(behind) == 1 else 'are'} approved or deleted in Paramify")
            else:
                where = f" ({batch})" if batch else ""
                text = f"waiting for approval{where}; the {pipe.get('type')} pipeline runs once someone approves the batch"
            lines.append(Text(f"  [WAIT] {key}: {text}", style=palette.WARN))
    return lines


def output_dir(app) -> str:
    """The active manifest's output dir, as the run tab and the uploaders read it."""
    run = (getattr(app, "manifest", None) or {}).get("run") or {}
    return run.get("output_dir") or "./evidence"


def latest_run_scoped(app, kind: str) -> tuple[dict | None, bool]:
    """The newest run holding this kind, and whether it came from the active
    manifest's own runs.

    Evidence and pipeline manifests usually share an output dir, so each page
    looks for its own kind rather than taking the newest run. Scoped to the
    active manifest's runs once it has any, so a pipeline manifest's evidence
    page does not offer another manifest's evidence; runs from before run
    attribution existed are the fallback.
    """
    out = output_dir(app)
    path = getattr(app, "manifest_path", None)
    if path is not None:
        root = app.root_path
        if api.latest_run(out, manifest_path=path, root=root) is not None:
            return api.latest_run(out, kind=kind, manifest_path=path, root=root), True
    return api.latest_run(out, kind=kind), False
