"""Paramify fetcher framework — the unified CLI (`paramify`).

A single Typer command surface over ``framework.api`` (the shared facade). Every
command — human or AI — goes through the facade; nothing here re-implements
discovery, validation, manifest editing, or execution. The TUI is launched as a
subcommand (``paramify tui``) so one CLI steers every front-end, and the
headless CLI is a strict superset of what the TUI can do (see
``tests/test_cli.py``, which enforces that invariant).

Read / discover:
  paramify list [--json]                       # discovered fetchers (flat)
  paramify catalog [--json]                    # categories -> fetchers -> fields
  paramify describe <fetcher> [--json]
  paramify ksi [--json]                        # FedRAMP KSI coverage
  paramify doctor [manifest] [--probe] [--json]  # preflight: deps, manifest, upload
  paramify manifests [--json]                  # discovered run manifests
  paramify runs [--output-dir DIR] [--json]    # past runs under an output dir
    paramify evidence <path> [--json]            # read one evidence file (or issue-report sidecar)
    paramify preset <fetcher> [-f MANIFEST] [--output-dir DIR] [--json]  # settings for a pipeline's Paramify preset
    paramify samples status [--json]             # which fetchers have a committed evidence sample
    paramify samples show <fetcher> [--json]     # one fetcher's sample: one record + field coverage
    paramify samples backfill [--evidence DIR] [--fetcher NAME ...] [--scrub WORD ...]
                              [--force] [--dry-run] [--json]
                             # build samples from local evidence (sanitized, leak-checked)
  paramify upload [run-dir] [--dry-run] [--json]

Paramify workspace (live lookups; needs PARAMIFY_API_TOKEN with read scope):
  paramify programs list [--json]              # programs in the workspace: name + id
  paramify programs target [fetcher ...] [--program NAME|ID ...] [--all]
                           [--cert-uri URI] [--report-from DATE] [-f FILE] [--json]
                           # -f takes a bare name (resolved under manifests/) or a
                           # path; omit it to pick from the discovered manifests
  paramify assessments list [--type VULNERABILITY|CONFIGURATION] [--json]
  paramify assessments select [fetcher ...] [--assessment NAME|ID] [-f FILE] [--json]
                           # points issue-report fetchers at an assessment
  paramify capabilities list [--family NAME] [--json]
  paramify capabilities show <name|id> [--json]   # the narrative a validator must prove
  paramify artifacts list [evidence-set] [--json] # omit the set to list every set
  paramify artifacts pull <evidence-set> [--artifact ID] [-o DIR] [--json]
                           # downloads real workspace evidence into ./evidence/pulled

Manifest editing (writes the manifest file; -f/--file, default ./manifest.yaml;
every subcommand accepts --json, emitting {"ok", "path", "errors"}):
  paramify manifest init [--output-dir DIR]
  paramify manifest new <name> [--output-dir DIR]      # creates manifests/<name>.yaml
  paramify manifest add <fetcher>
  paramify manifest remove <fetcher>
  paramify manifest set-config <fetcher> key=value
  paramify manifest set-secret <fetcher> <secret_name> <ENV_VAR>
  paramify manifest add-target <fetcher> k=v ... [--secret name=ENV_VAR ...]
  paramify manifest remove-target <fetcher> <index>
  paramify manifest set-platform-config <category> key=value
  paramify manifest set-passthrough <category> ENV_VAR ...
  paramify manifest set-output-dir <dir>
  paramify manifest show [--json]

Validate / run / launch:
  paramify validate <manifest> [--json]
  paramify run <manifest> [--json | --print-run-dir]
  paramify upload [run-dir] [-f MANIFEST] [--output-dir DIR] [--config PATH] [--dry-run] [--json]
  paramify issues upload [run-dir] [-f MANIFEST] [--output-dir DIR] [--config PATH] [--dry-run] [--no-wait] [--json]
  paramify issues jobs [--assessment ID] [--retry JOB | --cancel JOB] [--json]
  paramify issues close <assessment-id> [--yes] [--json]
  paramify tui [--manifest PATH] [--at ROOT]   # interactive terminal UI

Upgrade (see docs/versioning_guide.md):
  paramify update [--to main|vX.Y.Z-beta] [--yes] [--allow-breaking] [--json]
  paramify update --check [--json]             # exit 0 up to date, 1 update waiting, 2 can't tell
  paramify update --rollback [--yes] [--json]  # back to where you were before the last update

Secrets are referenced as ${env:VAR} — set-secret / add-target take the ENV VAR
NAME, never the secret value. The runner resolves refs from its own environment.
Outputs land in <output_dir>/run-<timestamp>/ with a _run_metadata.json.

Two upload commands: evidence fetchers write enveloped JSON that `paramify
upload` attaches to evidence sets, while `kind: issue_report` fetchers write raw
scan files to <run>/issue-reports/ that `paramify issues upload` sends into the
assessment's pipeline and processes. A run of both needs both commands. See
docs/issue_report_fetchers_guide.md. `kind: inventory` fetchers are evidence whose
records an inventory pipeline turns into Inventory; `paramify upload` sends one
only when the run collected all of it. See docs/inventory_fetchers_guide.md.
"""

from __future__ import annotations

import json
import os
import re
import sys
import textwrap
from datetime import datetime
from pathlib import Path
from typing import Callable, List, NoReturn, Optional

import typer

from framework import api, paramify_auth, patterns
from framework import cli_style as style
from framework.envgen import ValueSet
from framework.issue_reports import (
    CLOSE_CYCLE_FIELD,
    CLOSE_CYCLE_VALUES,
    ISSUE_REPORTS_DIR,
)
from framework.paramify.client import ApiError
from framework.runner.executor import sigterm_exits
from framework.secret_resolver import (
    env_var_name,
    is_credential_env_name,
    is_env_ref_attempt,
    is_partial_env_ref,
)
from framework.sync.model import Outcome, Plan
from framework.sync.render import render_outcomes, render_plan
from framework.update_cli import maybe_notice as maybe_update_notice
from framework.update_cli import update_cmd

_DEFAULT_MANIFEST = "manifest.yaml"

# context_settings registers `-h` as an alias for `--help` at every level
# (top-level, each command, the manifest group, and its subcommands), matching
# the old argparse CLI — argparse gave `-h` for free; Typer/Click does not.
_HELP_OPTS = {"help_option_names": ["-h", "--help"]}

app = typer.Typer(
    no_args_is_help=True,
    context_settings=_HELP_OPTS,
    help="Paramify fetcher framework — discover, build, run, and inspect evidence fetchers.",
)
manifest_app = typer.Typer(
    no_args_is_help=True,
    context_settings=_HELP_OPTS,
    help="Create/edit a manifest file (-f/--file, default ./manifest.yaml).",
)
app.add_typer(manifest_app, name="manifest")
validators_app = typer.Typer(
    no_args_is_help=True,
    context_settings=_HELP_OPTS,
    help="Sync registry validators to Paramify and associate them to evidence sets.",
)
app.add_typer(validators_app, name="validators")

scripts_app = typer.Typer(
    no_args_is_help=True,
    context_settings=_HELP_OPTS,
    help="Sync fetcher entry scripts to Paramify and associate them to evidence sets.",
)
app.add_typer(scripts_app, name="scripts")

programs_app = typer.Typer(
    no_args_is_help=True,
    context_settings=_HELP_OPTS,
    help="List the workspace's programs and turn them into manifest targets.",
)
app.add_typer(programs_app, name="programs")

assessments_app = typer.Typer(
    no_args_is_help=True,
    context_settings=_HELP_OPTS,
    help="List the workspace's assessments and point issue-report fetchers at one.",
)
app.add_typer(assessments_app, name="assessments")

capabilities_app = typer.Typer(
    no_args_is_help=True,
    context_settings=_HELP_OPTS,
    help="Read the workspace's solution capabilities and the narratives they claim.",
)
app.add_typer(capabilities_app, name="capabilities")

artifacts_app = typer.Typer(
    no_args_is_help=True,
    context_settings=_HELP_OPTS,
    help="List and download the artifacts already attached to evidence sets.",
)
app.add_typer(artifacts_app, name="artifacts")

issues_app = typer.Typer(
    no_args_is_help=True,
    context_settings=_HELP_OPTS,
    help="Send issue reports (scan results) into Paramify pipelines, and manage their jobs.",
)
app.add_typer(issues_app, name="issues")

samples_app = typer.Typer(
    no_args_is_help=True,
    context_settings=_HELP_OPTS,
    help="Evidence samples: one sanitized record per fetcher, to show what it collects.",
)
app.add_typer(samples_app, name="samples")


@app.callback()
def _root(ctx: typer.Context) -> None:
    """Resolve color once for every subcommand.

    typer.echo already strips ANSI when stdout is not a tty, which is the right
    default: it keeps `--json` machine-readable and CI logs free of escapes. These
    two env vars override it in both directions, per the NO_COLOR / FORCE_COLOR
    conventions — FORCE_COLOR is what lets `paramify evidence … | head` keep its
    highlighting, which is how the README demos are recorded.
    """
    if os.environ.get("NO_COLOR"):
        ctx.color = False
    elif os.environ.get("FORCE_COLOR"):
        ctx.color = True
    # The once-a-day "an update is waiting" line, printed after the command
    # finishes. update_cli.maybe_notice decides whether it is due and stays
    # silent under --json, in pipes, and inside the container.
    ctx.call_on_close(lambda: maybe_update_notice(ctx.invoked_subcommand))


# --------------------------------------------------------------------------- #
# Small shared helpers (ported verbatim from the previous argparse CLI)
# --------------------------------------------------------------------------- #

def _err(msg: str) -> None:
    typer.echo(msg, err=True)


def _coerce(raw: str, typ: str):
    """Coerce a CLI string value to a config/target field's declared type."""
    if typ == "boolean":
        return str(raw).strip().lower() in ("true", "1", "yes", "on")
    if typ == "integer":
        return int(raw)
    return raw


def _fail(path, msg: str, json_out: bool) -> NoReturn:
    """Report a command-level argument error honoring --json, then exit 1.

    Keeps the {ok, path, errors} contract on mutator argument-error paths (a
    missing '=' or an un-coercible integer) instead of letting Click emit a
    usage panel (exit 2) or a raw traceback (exit 1) that leaves a --json
    consumer with empty stdout.
    """
    if json_out:
        typer.echo(json.dumps({"ok": False, "path": str(path) if path else None, "errors": [msg]}, indent=2))
    else:
        _err(msg)
    raise typer.Exit(1)


def _parse_kv(arg: str, path, json_out: bool):
    if "=" not in arg:
        _fail(path, f"expected key=value, got: {arg!r}", json_out)
    return arg.split("=", 1)


def _coerce_or_fail(value: str, typ: str, key: str, path, json_out: bool, target: bool = False):
    what = key if target else f"config '{key}'"
    var = env_var_name(value)
    if var and is_credential_env_name(var):
        _fail(path, f"{what} reads ${{env:{var}}}, which holds a secret; {'target' if target else 'config'} "
                    f"references can't read secrets", json_out)
    if typ == patterns.TYPE:
        # One whole reference is stored as written; its patterns stay in the environment.
        problem = patterns.reference_problem(value)
        if problem:
            _fail(path, f"{what}: {problem}", json_out)
        return value.strip() if var else patterns.from_cli(value)
    # The runner resolves ${env:VAR} in string config and target fields only, so anywhere else
    # a reference would be saved as literal text (or coerced to false).
    if is_env_ref_attempt(value) or is_partial_env_ref(value):
        if is_partial_env_ref(value):
            _fail(path, f"{what}: a ${{env:}} reference must be the whole value, not part of it", json_out)
        if typ != "string":
            _fail(path, f"{what} is {typ}; ${{env:}} references work on string {'target' if target else 'config'} "
                        f"fields only", json_out)
        return value
    try:
        return _coerce(value, typ)
    except ValueError:
        _fail(path, f"{key}: expected {typ}, got: {value!r}", json_out)


def _find_fetcher(cat: dict, name: str):
    for c in cat["categories"]:
        for f in c["fetchers"]:
            if f["name"] == name:
                return f
    return None


def _config_type(root: Path, fetcher_name: str, key: str) -> str:
    """Look up a config field's declared type (fetcher then platform), else string."""
    cat = api.catalog(root)
    f = _find_fetcher(cat, fetcher_name)
    if f:
        for fld in f["config"]:
            if fld["name"] == key:
                return fld["type"]
        cat_name = f["category"]
        for c in cat["categories"]:
            if c["name"] == cat_name and c.get("platform"):
                for fld in c["platform"]["config"]:
                    if fld["name"] == key:
                        return fld["type"]
    return "string"


def _platform_config_type(root: Path, category: str, key: str, cat: Optional[dict] = None) -> str:
    cat = cat or api.catalog(root)
    for c in cat["categories"]:
        if c["name"] == category and c.get("platform"):
            for fld in c["platform"]["config"]:
                if fld["name"] == key:
                    return fld["type"]
    return "string"


def _category_fetcher_types(root: Path, category: str, key: str, cat: Optional[dict] = None) -> List[str]:
    """The types the category's fetchers declare for `key`, since a platform value reaches each of them."""
    cat = cat or api.catalog(root)
    return [fld["type"] for c in cat["categories"] if c["name"] == category
            for f in c["fetchers"] for fld in f["config"] if fld["name"] == key]


def _target_field_type(root: Path, fetcher_name: str, key: str) -> str:
    cat = api.catalog(root)
    f = _find_fetcher(cat, fetcher_name)
    if f:
        for fld in f["target_schema"]:
            if fld["name"] == key:
                return fld["type"]
    return "string"


def _human_run_printer(err: bool = False):
    """Return an on_event callback that reproduces the original CLI run output.

    With `err`, every line goes to stderr, so stdout stays free for a script.
    """
    def out(msg: str) -> None:
        typer.echo(msg, err=err)

    def on_event(ev: dict) -> None:
        kind = ev["event"]
        if kind == "run_start":
            out(f"Run {style.head(ev['run_id'])} → {style.path(ev['run_dir'])}\n")
            if ev.get("code_note"):
                _err(f"  {style.mark('NOTE')}  {style.dim(ev['code_note'])}")
        elif kind == "fetcher_skip":
            _err(f"  {style.mark('SKIP')}  {style.name(ev['fetcher'])} {style.dim('(' + ev['reason'] + ')')}")
        elif kind == "fetcher_start":
            targets = style.dim(f"  ({ev['targets']} targets)") if ev["fanout"] else ""
            if ev.get("depends_on"):
                targets = style.dim(f"  (reads {', '.join(ev['depends_on'])})")
            out(f"  {style.dim('RUN')}   {style.name(ev['fetcher'])}{targets}")
        elif kind == "fetcher_note":
            _err(f"        {style.mark('NOTE')}  {style.dim(ev['note'])}")
        elif kind == "fetcher_error":
            _err(f"        {style.fail('runner error')}: {ev['error']}")
        elif kind == "fetcher_result":
            m = "OK" if ev["exit_code"] == 0 else "FAIL"
            detail = f"exit={ev['exit_code']} duration={ev['duration_sec']}s"
            target = f"  target={ev['target']}" if ev["target"] else ""
            out(
                f"        [{style.mark(m)}] {style.dim(detail)}{style.env(target)}"
            )
            # Why it failed, as the TUI shows it: the fetcher's reported reason,
            # else its last stderr line, else the runner's own (an overwrite).
            if ev["exit_code"] != 0 and ev.get("error"):
                _err(f"        {style.dim(ev['error'])}")
        elif kind == "run_complete":
            out(f"\n_run_metadata.json → {style.path(ev['metadata_path'])}")
            # `paramify upload` cannot see these, so a run that collected reports
            # and stops at the evidence stage leaves them unsent with no warning.
            if ev.get("issue_reports"):
                out(
                    f"{ev['issue_reports']} issue report(s) collected — send them "
                    f"with {style.head('paramify issues upload')} "
                    f"{style.dim('(paramify upload handles evidence only)')}"
                )
        # log_line is intentionally not printed (matches prior non-streaming CLI)
    return on_event


def _human_upload_printer(noun: str = "file", log_name: str = "upload_log.json"):
    """Return an on_event callback for Paramify upload progress.

    Shared by the evidence and issue-report stages: both emit the same
    upload_start / upload_file / upload_complete events, and differ only in what
    they call the thing being sent and where each item landed.
    """
    def on_event(ev: dict) -> None:
        kind = ev["event"]
        if kind == "upload_start":
            mode = " (dry-run)" if ev.get("dry_run") else ""
            typer.echo(
                f"Upload {ev['files']} {noun}(s) from {ev['run_dir']} → {ev['base_url']}{mode}\n"
            )
        elif kind == "upload_file":
            outcome = ev.get("outcome")
            if outcome == "uploaded":
                mark = "OK"
            elif outcome in ("skipped_duplicate", "skipped_failed"):
                mark = "SKIP"
            elif outcome == "would_upload":
                mark = "DRY"
            else:
                mark = "FAIL"
            if ev.get("reference_id"):
                ref = f"  set={ev['reference_id']}"
            elif ev.get("assessment_id"):
                ref = f"  assessment={ev['assessment_id']}"
            else:
                ref = ""
            if ev.get("channel"):
                ref += f"  channel={ev['channel']}"
            reason = ev.get("reason") or ev.get("error")
            suffix = f"  {reason}" if reason else ""
            typer.echo(
                f"        [{style.mark(mark)}] {ev.get('file', '?')}"
                f"{style.env(ref)}{style.dim(_tags_suffix(ev) + suffix)}"
            )
        elif kind == "process_plan":
            if ev.get("operation"):
                why = f"  {ev['close_skipped']}" if ev.get("close_skipped") else ""
                typer.echo(
                    f"        [{style.mark('DRY')}] would {ev['operation']} "
                    f"{ev['artifacts']} artifact(s){style.env('  assessment=' + ev['assessment_id'])}"
                    f"{style.dim(why)}"
                )
        elif kind == "job_queued":
            why = f"  {ev['close_skipped']}" if ev.get("close_skipped") else ""
            typer.echo(
                f"        [{style.mark('OK')}] queued {ev['operation']} job {ev['job_id']}"
                f"{style.env('  assessment=' + ev['assessment_id'])}{style.dim(why)}"
            )
            if ev.get("cycle_name"):
                typer.echo(f"             cycle: {ev['cycle_name']}")
            if ev.get("newer_cycles"):
                typer.echo(
                    f"        [{style.mark('WARN')}] {ev['newer_cycles']} newer cycle(s) exist. "
                    f"Uploads land on the oldest open cycle, so look for these issues on "
                    f"{ev['cycle_name']!r}; newer cycles show nothing until it is closed."
                )
        elif kind == "job_complete":
            typer.echo("        " + _job_line(ev))
        elif kind == "process_skipped":
            typer.echo(
                f"        [{style.mark('SKIP')}] nothing new to process"
                f"{style.env('  assessment=' + ev['assessment_id'])}"
                f"{style.dim('  ' + ev['reason'])}"
            )
        elif kind == "upload_complete":
            typer.echo(
                "\nDone: "
                f"uploaded={ev['uploaded']} "
                f"skipped_duplicate={ev['skipped_duplicate']} "
                f"skipped_failed={ev['skipped_failed']} "
                f"errors={ev['errors']}"
                + (f" dropped={ev['dropped']}" if ev.get("dropped") else "")
                + (f" jobs_failed={ev['jobs_failed']}" if "jobs_failed" in ev else "")
            )
            planned = ev.get("validators") or {}
            if ev.get("dry_run") and planned.get("planned"):
                typer.echo(f"validators: {planned['planned']} (dry run: nothing synced)")
            if ev.get("halted"):
                typer.echo(f"\nStopped early: {ev['halted']}")
            for line in _tags_done_lines(ev.get("tags")):
                typer.echo(line)
            if ev.get("log_path"):
                typer.echo(f"{log_name} → {ev['log_path']}")
    return on_event


_COUNT_LABELS = (
    ("recordsProcessed", "records"),
    ("issuesCreated", "created"),
    ("issuesUpdated", "updated"),
    ("issuesSeenClosed", "seen-closed"),
    ("issuesCreatedAndClosed", "created-closed"),
    ("issuesExcuseClosed", "excuse-closed"),
    ("issuesAutoClosed", "auto-closed"),
)


def _job_line(job: dict) -> str:
    """One pipeline job as a line: status, id, and what it did or why it stopped."""
    status = job.get("status") or "?"
    mark = {"COMPLETED": "OK", "FAILED": "FAIL", "CANCELLED": "SKIP"}.get(status, "WAIT")
    parts = [f"[{style.mark(mark)}] job {job.get('job_id')} {status}"]
    counts = job.get("counts") or {}
    shown = [f"{counts[k]} {label}" for k, label in _COUNT_LABELS if counts.get(k) is not None]
    if shown:
        parts.append(", ".join(shown))
    if job.get("blocked_by"):
        parts.append(
            f"blocked by failed job {job['blocked_by']} — retry it with "
            f"`paramify issues jobs --retry {job['blocked_by']}`"
        )
    if job.get("timed_out"):
        parts.append("still running; check it later with `paramify issues jobs`")
    if job.get("error"):
        parts.append(style.dim(str(job["error"])))
    if job.get("poll_error"):
        parts.append(style.dim(job["poll_error"]))
    return "  ".join(parts)


def _upload_stage(
    *,
    run_dir: Optional[str],
    output_dir: Optional[str],
    config: Optional[str],
    dry_run: bool,
    json_out: bool,
    preflight_fn,
    upload_fn,
    noun: str,
    log_name: str,
    upload_kwargs: Optional[dict] = None,
    kind: Optional[str] = None,
    manifest: Optional[str] = None,
    plan_fn: Optional[Callable[..., Plan]] = None,
    plan_only: bool = False,
    pass_manifest: bool = False,
) -> NoReturn:
    """Resolve a run directory, preflight it, and upload — the whole flow for one
    upload stage.

    Both stages (evidence artifacts, issue-report intake) do exactly this against
    different endpoints. Parameterizing it keeps the token prompt, the JSON error
    shape, and the exit codes identical between them, which is what a caller
    scripting either one depends on.

    With `plan_only` the stage prints the plan (`plan_fn`, read-only, online) and
    stops. Otherwise the upload prints the plan it makes, as a `plan` event, before
    it applies, and the outcomes after it.

    With `pass_manifest`, the manifest given with -f also goes to `upload_fn` and
    `plan_fn` as `manifest_path`, so the plan can say where its Paramify settings
    now differ from the run's.
    """
    root = api.find_repo_root()
    manifest_path = None
    if run_dir:
        resolved_run_dir = Path(run_dir).resolve()
        # The run is named, so the manifest only feeds the plan notes: one that
        # is not found is left out, as before, rather than failing the upload.
        if manifest and pass_manifest:
            try:
                manifest_path = api.resolve_manifest_path(root, manifest)
            except api.ManifestNotFound:
                manifest_path = None
    else:
        # The newest run with something of this stage's kind — not simply the
        # newest run: evidence and pipeline manifests usually share an
        # output_dir, and each command would otherwise pick up the other's run.
        if manifest:
            try:
                manifest_path = api.resolve_manifest_path(root, manifest)
            except api.ManifestNotFound as e:
                _fail(None, str(e), json_out)
            if output_dir is None:
                m_run = (api.read_manifest(manifest_path).get("run") or {})
                output_dir = m_run.get("output_dir")
        output_dir = output_dir or "./evidence"
        latest = api.latest_run(output_dir, kind=kind, manifest_path=manifest_path, root=root)
        if latest is None:
            what = {"evidence": "collected evidence", "issue_report": "collected issue reports"}
            scope = f" produced by {manifest}" if manifest else ""
            has = f" that {what[kind]}" if kind else ""
            msg = f"No run{scope} under {output_dir}{has}."
            if json_out:
                typer.echo(json.dumps({"ok": False, "errors": [msg]}, indent=2))
            else:
                _err(msg)
            raise typer.Exit(1)
        resolved_run_dir = Path(latest["dir"]).resolve()

    if pass_manifest:
        upload_kwargs = {**(upload_kwargs or {}), "manifest_path": manifest_path}

    config_path = Path(config).resolve() if config else None
    try:
        preflight = preflight_fn(resolved_run_dir, root, config_path, dry_run=dry_run and not plan_only)
    except Exception as e:  # noqa: BLE001 — surface setup errors to CLI users
        if json_out:
            typer.echo(json.dumps({"ok": False, "errors": [str(e)]}, indent=2))
        else:
            _err(f"Upload setup failed: {e}")
        raise typer.Exit(1)
    # A missing token is the one preflight failure a person can fix on the spot,
    # and by here they have already paid for a full collection. Ask, rather than
    # making them quit, export, and re-run. --json and CI never reach this: a
    # prompt there hangs the job instead of failing it.
    if not preflight["ok"] and not preflight["token_present"] and not json_out:
        if paramify_auth.prompt_for_token(preflight["base_url"]) is not None:
            preflight = preflight_fn(resolved_run_dir, root, config_path, dry_run=dry_run and not plan_only)

    if not preflight["ok"]:
        if json_out:
            typer.echo(json.dumps(preflight, indent=2, default=str))
        else:
            for err in preflight["errors"]:
                _err(f"  ERROR  {err}")
        raise typer.Exit(1)

    if not json_out:
        # Non-gating problems worth seeing before a batch runs (a report with no
        # assessment, say). `.get` because the evidence preflight has no such key.
        for warning in preflight.get("warnings") or []:
            _err(f"  {style.mark('WARN')}  {warning}")
        verb = "Planning upload to" if plan_only else "Uploading to"
        typer.echo(f"{verb} {preflight['base_url_label']}: {preflight['base_url']}")
        if preflight.get("config_path"):
            typer.echo(f"Uploader config: {preflight['config_path']}")

    def _fail_stage(prefix: str, e: Exception) -> NoReturn:
        text = _upload_error_text(e)
        if json_out:
            typer.echo(json.dumps({"ok": False, "errors": [text]}, indent=2))
        else:
            _err(f"{prefix}: {text}")
        raise typer.Exit(1)

    if plan_fn is not None and plan_only:
        try:
            plan = plan_fn(
                resolved_run_dir, root, config_path, online=True,
                **{k: v for k, v in (upload_kwargs or {}).items() if k in _PLAN_KWARGS},
            )
        except Exception as e:  # noqa: BLE001
            _fail_stage("Plan failed", e)
        if json_out:
            typer.echo(json.dumps({"ok": True, "plan": plan.to_json()}, indent=2, default=str))
        else:
            for line in render_plan(plan):
                typer.echo(line)
        raise typer.Exit(0)

    printer = _human_upload_printer(noun, log_name)
    validator_printer = _human_validator_printer()

    def on_human_event(ev: dict) -> None:
        # The engine's plan, printed once as it is made; validator-sync progress as before.
        if ev.get("event") == "plan":
            for line in render_plan(Plan.from_json(ev["plan"])):
                typer.echo(line)
            typer.echo("")
        elif str(ev.get("event", "")).startswith("sync_"):
            validator_printer(ev)
        else:
            printer(ev)

    try:
        summary = upload_fn(
            resolved_run_dir,
            root,
            config_path,
            dry_run=dry_run,
            on_event=None if json_out else on_human_event,
            **(upload_kwargs or {}),
        )
    except Exception as e:  # noqa: BLE001
        _fail_stage("Upload failed", e)

    if json_out:
        typer.echo(json.dumps(summary, indent=2, default=str))
    elif summary.get("outcomes"):
        lines = render_outcomes([Outcome(**o) for o in summary["outcomes"]])
        if lines:
            typer.echo("")
            for line in lines:
                typer.echo(line)
    raise typer.Exit(0 if summary["ok"] else 1)


_PLAN_KWARGS = frozenset({"stack", "owner", "custom_tags", "with_validators", "only_file", "manifest_path"})
_TOKEN_REJECTED = "Paramify rejected the API token (HTTP 401); check {env}"


def _upload_error_text(e: Exception) -> str:
    """An upload or plan error as the user reads it; a 401 names the token to check."""
    if isinstance(e, ApiError) and e.status == 401:
        return _TOKEN_REJECTED.format(env=paramify_auth.UPLOAD_TOKEN_ENV)
    return str(e)


def _tags_suffix(ev: dict) -> str:
    """`  tags=A,B` for a per-item line, or nothing when none were applied."""
    tags = ev.get("tags")
    return f"  tags={','.join(tags)}" if tags else ""


def _tags_done_lines(summary: Optional[dict]) -> List[str]:
    """The default-custom-tags lines of a stage's Done block; empty when tags are off."""
    if not summary:
        return []
    if summary.get("enabled") is False:
        return [f"tags: off ({summary.get('reason') or 'switched off'})"]
    line = f"tags: applied={summary.get('applied', 0)} failed={summary.get('failed', 0)}"
    if summary.get("provenance"):
        line += f"  provenance={summary['provenance']!r}"
    lines = [line]
    if summary.get("disabled"):
        lines.append(f"  WARN  {summary['disabled']}")
    return lines


def _human_validator_printer():
    """Return an on_event callback for Paramify validator-sync progress."""
    def on_event(ev: dict) -> None:
        kind = ev["event"]
        if kind == "sync_start":
            mode = " (dry-run)" if ev.get("dry_run") else ""
            upd = " (update)" if ev.get("update") else ""
            typer.echo(f"Sync {ev['validators']} validator(s) → {ev['base_url']}{mode}{upd}\n")
        elif kind == "sync_validator":
            outcome = ev.get("outcome") or ""
            mark = {
                "created": "OK", "updated": "OK",
                "skipped_exists": "SKIP",
                "would_create": "DRY", "would_update": "DRY", "would_skip_exists": "DRY",
            }.get(outcome, "FAIL" if outcome == "error" else "..")
            extra = ""
            if ev.get("associated"):
                extra += f"  associated={','.join(ev['associated'])}"
            if ev.get("set_not_found"):
                extra += f"  set_not_found={','.join(ev['set_not_found'])}"
            extra += _tags_suffix(ev)
            if ev.get("error"):
                extra += f"  {ev['error']}"
            typer.echo(f"        [{mark}] {ev.get('key', '?')}  {outcome}{extra}")
        elif kind == "sync_complete":
            typer.echo(
                "\nDone: "
                f"created={ev['created']} updated={ev['updated']} skipped={ev['skipped']} "
                f"associated={ev['associated']} set_not_found={ev['set_not_found']} "
                f"errors={ev['errors']}"
            )
            for line in _tags_done_lines(ev.get("tags")):
                typer.echo(line)
            if not ev.get("dry_run"):
                typer.echo(f"lock → {ev['lock_path']}")
    return on_event


# --------------------------------------------------------------------------- #
# Discover / describe
# --------------------------------------------------------------------------- #

@app.command("list")
def list_cmd(json_out: bool = typer.Option(False, "--json", help="Emit JSON")):
    """List discovered fetchers (flat)."""
    root = api.find_repo_root()
    cat = api.catalog(root)
    fetchers = sorted(
        (f for c in cat["categories"] for f in c["fetchers"]),
        key=lambda f: f["name"],
    )
    if json_out:
        typer.echo(json.dumps(fetchers, indent=2))
        return
    if not fetchers:
        typer.echo("No fetchers discovered.")
        return
    typer.echo(f"Discovered {len(fetchers)} fetchers:\n")
    for f in fetchers:
        tag = "fanout" if f["supports_targets"] else "single"
        # Pad before styling: ANSI codes count as characters to str.format, so a
        # styled value formatted to a width lands short by the length of its escape.
        col = "{:50s}".format(f["name"])
        ver = "v{:8s}".format(f["version"])
        reads = (
            f" {style.dim('reads=')}{style.env(','.join(f['depends_on']))}"
            if f.get("depends_on") else ""
        )
        typer.echo(
            f"  {style.name(col)} {style.dim(ver)} [{style.dim('{:6s}'.format(tag))}]"
            f" {style.dim('category=')}{style.env(f['category'] or '-')}{reads}"
        )


@app.command("catalog")
def catalog_cmd(json_out: bool = typer.Option(False, "--json", help="Emit JSON")):
    """Show categories -> fetchers -> editable fields."""
    root = api.find_repo_root()
    cat = api.catalog(root)
    if json_out:
        typer.echo(json.dumps(cat, indent=2))
        return
    for c in cat["categories"]:
        desc = style.dim(f" — {c['description'].strip()}") if c.get("description") else ""
        typer.echo(f"\n{style.head(style.name(c['name']))}{desc}")
        if c.get("platform") and c["platform"]["config"]:
            keys = ", ".join(style.env(f["name"]) for f in c["platform"]["config"])
            typer.echo(f"  {style.dim('platform config:')} {keys}")
        for f in c["fetchers"]:
            tag = "fanout" if f["supports_targets"] else "single"
            # Pad before styling — see the note in list_cmd.
            typer.echo(f"    {'{:48s}'.format(f['name'])} [{style.dim(tag)}]")


@app.command("describe")
def describe_cmd(
    fetcher: str = typer.Argument(..., help="Fetcher name (globally unique)"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """Describe one fetcher: its config / secrets / target fields, and how it collects."""
    root = api.find_repo_root()
    cat = api.catalog(root)
    f = _find_fetcher(cat, fetcher)
    if f is None:
        _err(f"Unknown fetcher: {fetcher}")
        raise typer.Exit(1)
    f = {**f, **api.fetcher_details(root, fetcher)}
    if json_out:
        typer.echo(json.dumps(f, indent=2))
        return
    typer.echo(
        f"{style.head(style.name(f['name']))}  {style.dim('v' + f['version'])}"
        f"  {style.dim('(category=')}{style.env(f['category'] or '-')}{style.dim(')')}"
        + (f"  {style.warn('[beta]')}" if f.get("status") == "beta" else "")
    )
    typer.echo(f"  {f['description']}")
    typer.echo(f"  {style.dim('supports_targets:')} {f['supports_targets']}")
    if f.get("depends_on"):
        typer.echo(
            f"  {style.dim('depends_on:')} {', '.join(style.name(d) for d in f['depends_on'])}"
            f"  {style.dim('(a comparator: runs after these in the same run)')}"
        )
    for label, fields in (("config", f["config"]), ("secrets", f["secrets"]),
                          ("target_schema", f["target_schema"])):
        if fields:
            typer.echo(f"  {style.head(label)}:")
            for fld in fields:
                req = style.warn("required") if fld.get("required") else style.dim("optional")
                extra = (
                    style.dim(f" default={fld['default']}")
                    if fld.get("default") is not None else ""
                )
                var = f"  {style.dim('env=')}{style.env(fld['env'])}" if fld.get("env") else ""
                if fld.get("type") == patterns.TYPE:
                    # The env var is the runner's hand-off, not a user setting; a ${env:VAR} names the user's own.
                    takes = api.grammar_text(fld.get("prefixes") or (), fld.get("bare", True), fld.get("globs", True))
                    var = (f"  {style.dim('takes=')}{style.env(takes)}"
                           f"{style.dim(', or one ${env:VAR} holding them comma-separated')}")
                elif label == "target_schema" and fld.get("type") == "string":
                    var += style.dim("  or ${env:VAR}")
                typer.echo(
                    f"    - {style.env(fld['name'])} {style.dim('(' + fld['type'] + ',')} "
                    f"{req}{style.dim(')')}{extra}{var}"
                )
                # The env var and the description are what someone needs to wire
                # this field into a manifest, and the schemas say describe shows
                # them. Wrapped rather than truncated: a secret's description is
                # where "optional" is explained, and half of that is no use.
                if fld.get("description"):
                    for line in textwrap.wrap(
                        " ".join(fld["description"].split()), width=76,
                        initial_indent=" " * 8, subsequent_indent=" " * 8,
                        # Identifiers -- env vars, account names, fetcher names --
                        # are most of what these descriptions name; splitting them
                        # at a hyphen or a width boundary makes them unsearchable.
                        break_on_hyphens=False, break_long_words=False,
                    ):
                        typer.echo(line)
    if f.get("evidence_set"):
        typer.echo(f"  {style.head('evidence set')}: {f['evidence_set']['name']} "
                   f"{style.dim('(' + f['evidence_set']['reference_id'] + ')')}")
    if f["ksis"]:
        typer.echo(f"  {style.head('ksis')}: {', '.join(f['ksis'])}")
    if f["instructions"]:
        typer.echo(f"  {style.head('how it collects')}:")
        typer.echo(textwrap.indent(f["instructions"].strip(), " " * 4))
    if f["sample"] is not None:
        typer.echo(f"  {style.dim('--json also shows a sample of the evidence')}")


@app.command("ksi")
def ksi_cmd(json_out: bool = typer.Option(False, "--json", help="Emit JSON")):
    """Show FedRAMP KSI coverage across discovered fetchers."""
    root = api.find_repo_root()
    cov = api.ksi_coverage(root)
    if json_out:
        typer.echo(json.dumps(cov, indent=2))
        return
    s = cov["summary"]
    release = cov["release"].split("—", 1)[-1].strip() if "—" in cov["release"] else cov["release"]
    typer.echo("FedRAMP KSI coverage")
    typer.echo(f"{release}\n")

    bar_w = 10
    for fam in cov["families"]:
        evi = fam["evidenceable"]
        if evi == 0:
            typer.echo(f"  {fam['family']:4s} {fam['name']:33s} {'·' * bar_w}  organizational ({fam['total']})")
            continue
        filled = round(bar_w * fam["covered"] / evi)
        bar = "█" * filled + "░" * (bar_w - filled)
        note = ""
        if fam["gaps"]:
            note = f"   gap{'s' if len(fam['gaps']) > 1 else ''}: " + ", ".join(fam["gaps"])
        typer.echo(f"  {fam['family']:4s} {fam['name']:33s} {bar}  {fam['covered']}/{evi}{note}")

    typer.echo(
        f"\n  {s['covered']}/{s['evidenceable']} config-evidenceable KSIs covered  ·  "
        f"{s['coverage_pct']}%  ·  {s['gaps']} gaps  ·  {s['organizational']} organizational"
    )
    if cov["unknown_ksis"]:
        typer.echo("\n  ⚠ KSIs used by fetchers but absent from the reference:")
        for u in cov["unknown_ksis"]:
            typer.echo(f"    {u['id']:14s} {', '.join(u['fetchers'])}")


@app.command("doctor")
def doctor_cmd(
    manifest: Optional[str] = typer.Argument(
        None, help="Manifest to check secret env vars for (optional)"
    ),
    upload_config: Optional[str] = typer.Option(
        None, "--upload-config", help="Uploader config YAML, to resolve its base_url"
    ),
    require_upload: bool = typer.Option(
        False, "--require-upload", help="Fail if the run could not be uploaded"
    ),
    probe: bool = typer.Option(
        False, "--probe", help="Authenticate to each cloud category and report the identity"
    ),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """Preflight: Python, CLIs and packages, and (with a manifest) validity + secrets.

    Passing a manifest narrows every check to the categories it actually uses, so
    a GitLab-only run is never told to install the aws CLI, and validates it the
    way the runner does — an unknown fetcher name or a missing required config key
    fails here rather than at run time. Upload readiness (API token and
    destination URL) is always reported; --require-upload makes it count toward
    the exit code.
    """
    root = api.find_repo_root()
    rep = api.doctor(
        root,
        _resolve_optional_manifest(root, manifest, json_out),
        upload_config=Path(upload_config) if upload_config else None,
        require_upload=require_upload,
        probe=probe,
    )
    if json_out:
        typer.echo(json.dumps(rep, indent=2))
        raise typer.Exit(0 if rep["ok"] else 1)

    ok_mark, bad_mark = "✅", "❌"
    p = rep["python"]
    typer.echo(
        f"{ok_mark if p['ok'] else bad_mark} Python {p['version']} "
        f"{style.dim('(need ≥ ' + p['required'] + ')')}"
    )

    if rep["tools"]:
        heading = "Required CLIs" if rep["tools_required"] else "CLIs for discovered categories"
        typer.echo(f"\n{style.head(heading)}:")
        for t in rep["tools"]:
            mark = ok_mark if t["present"] else bad_mark
            where = style.path(t["path"]) if t["path"] else style.fail("not found on PATH")
            cats = style.dim(f"  ({', '.join(t['categories'])})")
            typer.echo(f"  {mark} {style.env('{:8s}'.format(t['name']))} {where}{cats}")
        if not rep["tools_required"]:
            typer.echo("  (informational — you only need the CLIs for categories you run)")

    if not rep["tools_required"] and (short := [g["category"] for g in rep.get("packages") or [] if not g["ok"]]):
        # Every category's packages, one by one, buries the checks that matter; a manifest says which are needed.
        typer.echo(f"\nPackages are missing for {', '.join(short)}. You need them only if you run those.")
        typer.echo("  see which: paramify doctor <manifest>")
    for grp in (rep.get("packages") or []) if rep["tools_required"] else []:
        # Only the problems are listed by name: a healthy category is a one-line
        # count, since 23 green azure packages is noise, not information.
        bad = [p for p in grp["packages"] if not p["ok"]]
        if not bad:
            typer.echo(
                f"\n{ok_mark} {grp['category']} packages: "
                f"{len(grp['packages'])} installed and within pins"
            )
            continue
        typer.echo(f"\n{bad_mark} {grp['category']} packages:")
        for pkg in bad:
            if pkg["status"] == "missing":
                typer.echo(f"  {bad_mark} {pkg['name']:42s} not installed")
            else:
                typer.echo(
                    f"  {bad_mark} {pkg['name']:42s} {pkg['installed']} "
                    f"installed, needs {pkg['required']}"
                )
        typer.echo("  fix: pip install -r requirements.txt")

    if rep.get("probes"):
        typer.echo(f"\n{style.head('Credentials (live)')}:")
        for pr in rep["probes"]:
            if pr["ok"]:
                typer.echo(f"  {ok_mark} {pr['category']:6s} {pr['identity']}")
                # The detail line is the point of the probe: credentials that
                # authenticate against the wrong account produce a clean run
                # full of empty evidence.
                bits = [f"{k}={v}" for k, v in (pr["detail"] or {}).items() if v]
                if bits:
                    typer.echo(f"           {'  '.join(bits)}")
            else:
                typer.echo(f"  {bad_mark} {pr['category']:6s} {pr['error']}")

    up = rep.get("upload")
    if up:
        typer.echo(f"\n{style.head('Upload')}:")
        src = f" (from {up['token_source']})" if up["token_source"] else ""
        if up["token_present"]:
            typer.echo(f"  {ok_mark} API token set{src}")
        else:
            typer.echo(
                f"  {bad_mark} API token not set — "
                f"{style.env(paramify_auth.UPLOAD_TOKEN_ENV)} {style.dim('(or')} "
                f"{style.env(paramify_auth.READ_TOKEN_ENV)}{style.dim(')')}"
            )
        # Shown whether or not the token resolved: the destination is the other
        # half of "am I about to do the right thing", and stage-vs-production is
        # invisible in the run output once it succeeds.
        origin = (
            "default" if up["base_url_source"] == "default"
            else f"from {up['base_url_source']}"
        )
        typer.echo(
            f"  → {up['base_url_label']}: {style.path(up['base_url'])}  {style.dim('(' + origin + ')')}"
        )
        if not rep.get("upload_required") and not up["ok"]:
            typer.echo(style.dim("  (informational — collecting without uploading is fine)"))

    if rep["manifest"]:
        m = rep["manifest"]
        # Validity before secrets: an unknown fetcher name or an unset required
        # config key is what makes the run fail, and no amount of secret listing
        # shows it.
        if m["errors"]:
            typer.echo(f"\n{style.head('Manifest')} {style.path('(' + str(m['path']) + ')')}:")
            for err in m["errors"]:
                typer.echo(f"  {bad_mark} {err}")
        else:
            n = len(m["fetchers"])
            typer.echo(
                f"\n{ok_mark} Manifest valid {style.path('(' + str(m['path']) + ')')}: "
                f"{style.dim(str(n) + ' entr' + ('y' if n == 1 else 'ies'))}"
            )

        if m["fetchers"]:
            typer.echo(
                f"\n{style.head('Manifest secrets')} {style.path('(' + str(m['path']) + ')')}:"
            )
        for fr in m["fetchers"]:
            use = style.name(fr["use"])
            if not fr["known"]:
                typer.echo(f"  {bad_mark} {use}  {style.fail('unknown fetcher — see above')}")
            elif not fr["env_refs"]:
                typer.echo(f"  {ok_mark} {use}  {style.dim('(no secrets)')}")
            elif fr["ok"]:
                refs = style.dim("(") + style.env(", ".join(fr["env_refs"])) + style.dim(")")
                typer.echo(f"  {ok_mark} {use}  {refs}")
            else:
                typer.echo(
                    f"  {bad_mark} {use}  {style.fail('missing:')} "
                    f"{style.env(', '.join(fr['missing']))}"
                )
            # Advisory: set, but shaped like a value that will fail at the API.
            for warn in fr["warnings"]:
                typer.echo(f"  ⚠️  {style.warn(warn)}")

    if not rep["ok"]:
        typer.echo("\n" + style.verdict(False, "Issues found — see above."))
    elif any(not pr["ok"] for pr in rep.get("probes") or []):
        # The checks that gate the exit code passed, but a live credential did
        # not answer. Saying "All good" over the top of that is how a preflight
        # teaches people to stop reading it.
        typer.echo("\n" + style.warn(
            "Checks passed, but a live credential check failed — see above."
        ))
    else:
        typer.echo("\n" + style.verdict(True, "All good."))
    raise typer.Exit(0 if rep["ok"] else 1)


@app.command("manifests")
def manifests_cmd(json_out: bool = typer.Option(False, "--json", help="Emit JSON")):
    """List discovered run manifests (manifests/*.yaml + legacy manifest.yaml)."""
    root = api.find_repo_root()
    items = api.list_manifests(root)
    if json_out:
        typer.echo(json.dumps(items, indent=2))
        return
    if not items:
        typer.echo("No manifests found (looked in ./manifests/*.yaml and ./manifest.yaml).")
        return
    typer.echo(f"Discovered {len(items)} manifest(s):\n")
    for m in items:
        if not m["readable"]:
            typer.echo(f"  {m['name']:32s} (unreadable)")
            continue
        if m["runnable"]:
            state = "runnable"
        elif m["issues"] is not None:
            state = f"{m['issues']} issue(s)"
        else:
            state = "unvalidated"
        last = f"  last={m['last_result']}" if m.get("last_result") else ""
        typer.echo(f"  {m['name']:32s} {m['fetcher_count']:2d} fetchers  [{state}]{last}")


@app.command("runs")
def runs_cmd(
    output_dir: str = typer.Option("./evidence", "-o", "--output-dir", help="Run output dir to scan"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """List past runs under an output dir (newest first)."""
    runs = api.list_runs(output_dir)
    if json_out:
        typer.echo(json.dumps(runs, indent=2, default=str))
        return
    if not runs:
        typer.echo(f"No runs found under {output_dir}.")
        return
    typer.echo(f"{len(runs)} run(s) under {output_dir} (newest first):\n")
    for r in runs:
        total = r["ok"] + r["fail"]
        if not r["complete"]:
            status = "incomplete"
        elif r["fail"]:
            status = "has failures"
        else:
            status = "ok"
        when = r.get("started_at") or "?"
        tone = style.ok if status == "ok" else style.warn if status == "incomplete" else style.fail
        # Reports are called out separately: they need `paramify issues upload`,
        # and a bare file count gives no hint that a second stage is pending.
        reports = f"  {r['issue_reports']} report(s)" if r.get("issue_reports") else ""
        typer.echo(
            f"  {style.name('{:26s}'.format(r['run_id']))} {style.dim(when)}  "
            f"{r['ok']}/{total} ok  {style.dim(str(len(r['files'])) + ' files')}"
            f"{style.warn(reports)}  [{tone(status)}]"
        )


@app.command("preset")
def preset_cmd(
    fetcher: str = typer.Argument(..., help="A pipeline fetcher's name"),
    file: Optional[str] = typer.Option(None, "-f", "--file", help="Manifest whose run.output_dir holds the runs"),
    output_dir: Optional[str] = typer.Option(None, "-o", "--output-dir", help="Base dir to find the newest run in (default: the -f manifest's output_dir, else <repo>/evidence)"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """Print the settings to enter when building the Paramify preset for a pipeline fetcher."""
    root = api.find_repo_root()
    out = Path(output_dir) if output_dir else None
    if out is None and file:
        try:
            manifest = api.read_manifest(api.resolve_manifest_path(root, file), must_exist=True)
        except (api.ManifestNotFound, OSError, ValueError) as e:
            _err(str(e))
            raise typer.Exit(1)
        configured = (manifest.get("run") or {}).get("output_dir")
        out = Path(configured) if configured else None
    try:
        sheet = api.preset_sheet(root, fetcher, output_dir=out)
    except KeyError:
        names = list(api.discover_fetchers(root))
        _err(f"Unknown fetcher: {fetcher}{api._did_you_mean(fetcher, names)}")
        raise typer.Exit(2)
    except ValueError as e:
        if json_out:
            typer.echo(json.dumps({"error": str(e)}, indent=2))
        else:
            _err(str(e))
        raise typer.Exit(1)
    if json_out:
        typer.echo(json.dumps(sheet, indent=2))
        return
    typer.echo(api.render_preset_sheet(sheet))


@app.command("evidence")
def evidence_cmd(
    path: str = typer.Argument(..., help="Path to an evidence JSON file, or an issue-report file"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """Read & display one evidence file (or the sidecar record of an issue report)."""
    p = Path(path)
    if p.parent.name == ISSUE_REPORTS_DIR:
        try:
            rec = api.read_issue_report(p)
        except ValueError as e:
            if json_out:
                typer.echo(json.dumps({"error": str(e)}, indent=2))
            else:
                _err(str(e))
            raise typer.Exit(1)
        if json_out:
            typer.echo(json.dumps(rec, indent=2, default=str))
            return
        typer.echo(api.preview_issue_report(p))
        return
    try:
        ev = api.read_evidence(path)
    except ValueError as e:
        if json_out:
            typer.echo(json.dumps({"error": str(e)}, indent=2))
        else:
            _err(str(e))
        raise typer.Exit(1)
    if json_out:
        typer.echo(json.dumps(ev, indent=2, default=str))
        return
    # ensure_ascii=False: this view is for a person reading their own evidence, and
    # \u00e9 / \u2014 in place of the characters a tenant actually uses makes names
    # unreadable and unsearchable. The file on disk is untouched either way.
    typer.echo(f"{style.dim('enveloped:')} {ev['enveloped']}")
    if ev["schema_version"]:
        typer.echo(f"{style.dim('schema_version:')} {ev['schema_version']}")
    if ev["metadata"]:
        typer.echo(style.head("metadata:"))
        rendered = json.dumps(ev["metadata"], indent=2, default=str, ensure_ascii=False)
        typer.echo("  " + style.highlight_json(rendered).replace("\n", "\n  "))
    typer.echo(style.head("payload:"))
    typer.echo(style.highlight_json(
        json.dumps(ev["payload"], indent=2, default=str, ensure_ascii=False)
    ))


# --------------------------------------------------------------------------- #
# Evidence samples
# --------------------------------------------------------------------------- #

@samples_app.command("status")
def samples_status(
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """Which evidence fetchers have a committed sample, and which still need one.

    A sample is `sample.json` beside the fetcher's fetcher.yaml. UNREVIEWED means
    a backfill wrote it and nobody has read it yet; OLD means it was captured
    from an earlier fetcher version, whose fields may have changed.
    """
    rows = api.sample_status(api.find_repo_root())
    if json_out:
        typer.echo(json.dumps({"ok": True, "fetchers": rows}, indent=2))
        return
    have = [r for r in rows if r["has_sample"]]
    width = max(len(r["fetcher"]) for r in rows)
    for r in rows:
        if not r["has_sample"]:
            typer.echo(f"  {style.dim('—')}  {style.dim(r['fetcher'])}")
            continue
        notes = []
        if not r["reviewed"]:
            notes.append(style.warn("UNREVIEWED"))
        if not r["current"]:
            notes.append(style.warn(f"OLD v{r['sample_version']}"))
        counts = ", ".join(f"{p} ×{n}" for p, n in r["records"].items() if n)
        typer.echo(
            f"  {style.ok('✓')}  {r['fetcher']:<{width}}  "
            + style.dim(f"{r['source']} {r['captured_on'] or ''}  {counts}")
            + (("  " + " ".join(notes)) if notes else "")
        )
    unreviewed = sum(1 for r in have if not r["reviewed"])
    typer.echo(
        f"\n{len(have)} of {len(rows)} evidence fetchers have a sample"
        + (f"; {unreviewed} unreviewed" if unreviewed else "") + "."
    )


def _complete_sampled_fetcher(incomplete: str) -> List[tuple]:
    """Tab completion for `samples show`: only fetchers that have a sample, each
    with its version and capture date as the hint. Outside the repo, nothing."""
    try:
        rows = api.sample_status(api.find_repo_root())
    except Exception:
        return []
    return [
        (r["fetcher"], f"v{r['sample_version']} {r['source']} {r['captured_on'] or ''}".rstrip())
        for r in rows
        if r["has_sample"] and r["fetcher"].startswith(incomplete)
    ]


@samples_app.command("show")
def samples_show(
    fetcher: str = typer.Argument(
        ..., help="Fetcher name", autocompletion=_complete_sampled_fetcher,
    ),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """Show one fetcher's sample: how many records were seen, how often each
    field was filled in, and the one record kept."""
    try:
        doc = api.read_sample(api.find_repo_root(), fetcher)
    except ValueError as e:
        if json_out:
            typer.echo(json.dumps({"error": str(e)}, indent=2))
        else:
            _err(str(e))
        raise typer.Exit(1)
    if json_out:
        typer.echo(json.dumps(doc, indent=2, ensure_ascii=False))
        return
    typer.echo(
        f"{style.name(doc['fetcher_name'])}  v{doc.get('fetcher_version')}  "
        + style.dim(f"{doc.get('source')} sample, captured {doc.get('captured_on')}")
        + ("" if doc.get("reviewed") else "  " + style.warn("UNREVIEWED"))
    )
    for c in doc.get("collections") or []:
        n = c["records"]
        typer.echo(style.head(f"\n{c['path']}") + style.dim(f"  — {n} seen, 1 kept"))
        for field_name, present in c["fields"].items():
            typer.echo(f"  {field_name:<40} " + style.dim(f"{present}/{n}"))
    typer.echo(style.head("\npayload:"))
    typer.echo(style.highlight_json(json.dumps(doc["payload"], indent=2, ensure_ascii=False)))


@samples_app.command("backfill")
def samples_backfill(
    evidence: str = typer.Option(
        "./evidence", "--evidence", "-e",
        help="Directory of past runs to draw from (searched recursively)",
    ),
    only: Optional[List[str]] = typer.Option(
        None, "--fetcher", help="Only this fetcher (repeatable)"
    ),
    scrub: Optional[List[str]] = typer.Option(
        None, "--scrub",
        help="A word to replace with 'example' wherever it appears, any case "
             "(repeatable) — an org or tenant name the rules cannot know",
    ),
    force: bool = typer.Option(False, "--force", help="Overwrite samples that already exist"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Report what would be written"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """Build `sample.json` for every fetcher with records in local evidence.

    For each fetcher it picks the best past file (has records, current version,
    succeeded, shows the most), keeps the most filled-in record of each
    repeated collection, and replaces identifiers (emails, names, account ids,
    UUIDs, IPs, target values) with stable fakes. A sample in which any known
    identifier survives is not written. Free text (descriptions, resource
    names) is not rewritten, so every sample starts unreviewed: read it before
    you commit it.
    """
    result = api.backfill_samples(
        api.find_repo_root(), evidence, only=only, scrub=scrub, force=force, dry_run=dry_run,
    )
    if json_out:
        typer.echo(json.dumps({"ok": not result["blocked"], **result}, indent=2))
        raise typer.Exit(1 if result["blocked"] else 0)
    verb = "would write" if dry_run else "wrote"
    for r in result["written"]:
        old = "" if r["current"] else "  " + style.warn(f"OLD v{r['sample_version']}")
        counts = ", ".join(f"{p} ×{n}" for p, n in r["records"].items() if n)
        typer.echo(f"  {style.ok('✓')}  {r['fetcher']}  " + style.dim(counts) + old)
    for r in result["blocked"]:
        _err(f"  {style.fail('✗')}  {r['fetcher']}  leaked: {', '.join(r['leaks'])}")
    typer.echo(
        f"\n{verb} {len(result['written'])}; "
        f"{len(result['skipped'])} already had a sample; "
        f"{len(result['no_records'])} had only empty evidence; "
        f"{len(result['blocked'])} blocked."
    )
    if result["written"] and not dry_run:
        typer.echo(style.dim("Read each sample before committing: paramify samples show <fetcher>"))
    raise typer.Exit(1 if result["blocked"] else 0)


# --------------------------------------------------------------------------- #
# Validate / run
# --------------------------------------------------------------------------- #

@app.command("validate")
def validate_cmd(
    manifest: str = typer.Argument(..., help="Path to manifest yaml"),
    online: bool = typer.Option(False, "--online", help="Also check each stack and owner in the manifest against the workspace (needs an API token)"),
    structure: bool = typer.Option(
        False, "--structure",
        help="Check everything but the values ${env:} references read, for a manifest without its .env: reads no .env, "
             "and an unset reference is no error. With --online, the API token is still read, .env included"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """Validate a manifest against the schema + discovered fetchers.

    With --structure, the ${env:} references are checked for shape, mixing and
    secret names but not read, so a manifest shared without its values can be
    checked; with --online, the API token is still read, .env included. Without
    it, validate reads each reference as the run does.
    """
    root = api.find_repo_root()
    try:
        mpath = api.resolve_manifest_path(root, manifest)
    except api.ManifestNotFound as e:
        msg = str(e)
        if json_out:
            typer.echo(json.dumps({"ok": False, "errors": [msg]}, indent=2))
        else:
            _err(f"Validation failed: {msg}")
        raise typer.Exit(1) from None
    try:
        m = api.read_manifest(mpath)
    except Exception as e:  # noqa: BLE001 — surface any load error to the user
        if json_out:
            typer.echo(json.dumps({"ok": False, "errors": [str(e)]}, indent=2))
        else:
            _err(f"Validation failed: {e}")
        raise typer.Exit(1)
    if not structure:
        api.refresh_env(root)  # a ${env:} reference reads a value kept in .env, as the run does
    discovered = {"fetchers": api.discover_fetchers(root), "platforms": api.discover_platforms(root)}
    errors = api.validate(m, root, **discovered, structure=structure)
    if online:
        try:
            errors += api.stack_errors(m, api.list_stacks(root))
        except Exception as e:  # noqa: BLE001
            errors.append(f"--online: {_upload_error_text(e)}")
    notes = api.validate_notes(m, root, **discovered, structure=structure)
    if online and api.manifest_owners(m):
        try:
            notes += api.owner_notes(m, api.list_channel_owners(root))
        except Exception as e:  # noqa: BLE001
            errors.append(f"--online: {_upload_error_text(e)}")
    if json_out:
        typer.echo(json.dumps({"ok": not errors, "errors": errors, "notes": notes}, indent=2))
        raise typer.Exit(0 if not errors else 1)
    if errors:
        for err in errors:
            _err(f"  {style.fail('ERROR')}  {err}")
        for note in notes:
            _err(f"  {style.dim('NOTE')}   {note}")
        raise typer.Exit(1)
    n = len(m.get("run", {}).get("fetchers", []))
    what = "manifest structure valid; ${env:} values not read" if structure else "manifest valid"
    typer.echo(
        f"{style.verdict(True, 'OK')}  {what}; {style.dim(str(n) + ' fetcher entries')}"
    )
    for note in notes:
        typer.echo(f"  {style.dim('NOTE')}   {note}")


def _save_secret(root: Path, name: str, replace: bool, json_out: bool) -> None:
    """`env --set NAME`. The value is never an argument: those stay in shell history and `ps`."""
    value = (typer.prompt(f"{name} (hidden)", hide_input=True, err=True) if sys.stdin.isatty() else sys.stdin.read()).strip()
    try:
        out = api.save_secret(root, name, value, replace)
    except ValueSet:
        _fail(None, f"{name} already has a value in .env. Add --replace to change it.", json_out)
    except (OSError, ValueError) as e:
        _fail(None, f"{name} not saved: {e}", json_out)
    if json_out:
        typer.echo(json.dumps({"ok": True, **out}, indent=2, default=str))
        return
    typer.echo(f"Saved {name} to {style.path(str(api.env_file(root)))}.")
    if out["shell_wins"]:
        typer.echo(style.warn(f"Your shell sets {name} to something else, and runs use that one."))


@app.command("env")
def env_cmd(
    manifest: Optional[str] = typer.Option(None, "--manifest", "-m", help=f"Manifest to read (default: {_DEFAULT_MANIFEST})"),
    write: bool = typer.Option(False, "--write", help="For local testing: add the missing variables to .env (existing lines are never changed)"),
    path: Optional[Path] = typer.Option(
        None, "--path",
        help="Another file to merge into (default: .env in the repo root, the one run and doctor read)"),
    set_name: Optional[str] = typer.Option(
        None, "--set", metavar="NAME", help="Save one variable's value to .env: asked for hidden, or read from stdin"),
    replace: bool = typer.Option(False, "--replace", help="With --set: replace the value .env already has"),
    json_out: bool = typer.Option(False, "--json", help="Emit the variables as JSON (names, never values)"),
):
    """Print the environment variables a manifest needs, grouped by tool.

    Only the variables a run reads: set them in your secret manager (--json
    lists them for a script), or, for local testing, add them to .env with
    --write (a value already there is never changed or shown). A run never
    needs .env; the environment wins.
    """
    root = api.find_repo_root()
    if set_name:
        _save_secret(root, set_name, replace, json_out)
        return
    mpath = _resolve_manifest_arg(root, manifest or _DEFAULT_MANIFEST, json_out)
    try:
        data = api.read_manifest(mpath, must_exist=True)
    except Exception as e:  # noqa: BLE001 — a setup error, reported as one line
        _fail(mpath, f"could not read {mpath}: {e}", json_out)
    res = api.generate_env(root, data, write=write, path=path)
    if json_out:
        doc = {k: v for k, v in res.items() if k != "text"}
        typer.echo(json.dumps({"ok": True, "manifest": str(mpath), "written": write and bool(res["added"]), **doc},
                              indent=2))
        return
    typer.echo(res["text"], nl=False)
    if res["text"]:
        typer.echo("")
    if write:
        typer.echo(f"Wrote {style.path(res['path'])}: {len(res['added'])} added, {len(res['already_set'])} already set.")
    else:
        typer.echo(f"Not written (add --write). {len(res['added'])} would be added, {len(res['already_set'])} already set in {style.path(res['path'])}.")
    if res["missing_values"]:
        typer.echo(style.warn("Still need a value: " + ", ".join(res["missing_values"])))
    if res["unmapped"]:
        typer.echo(style.warn("A run stops on these secrets whatever .env holds, until the manifest maps "
                              "each one:"))
        here = Path.cwd().resolve()
        shown = mpath.resolve().relative_to(here) if mpath.resolve().is_relative_to(here) else mpath
        for u in res["unmapped"]:
            if u["malformed"]:
                typer.echo(f"  {u['fetcher']} {u['secret']}: not a valid reference; write it as "
                           f"${{env:{u['env']}}} (uppercase letters, digits and _) in {shown}")
            elif not u["per_target"]:
                typer.echo(f"  paramify manifest set-secret -f {shown} {u['fetcher']} {u['secret']} {u['env']}")
            elif u["target"] is None:
                typer.echo(f"  paramify manifest add-target -f {shown} {u['fetcher']} <field>=<value> ... "
                           f"--secret {u['secret']}={u['env']}")
            else:
                typer.echo(f"  {u['fetcher']} target {u['target']}: add  {u['secret']}: ${{env:{u['env']}}}  "
                           f"under its secrets: in {shown}")


@app.command("run")
def run_cmd(
    manifest: str = typer.Argument(..., help="Path to manifest yaml"),
    only: Optional[List[str]] = typer.Option(
        None, "--only",
        help="Run only this manifest entry (entry key, or bare fetcher name for every "
             "entry of that fetcher). Repeatable. Comparator depends_on already in the "
             "manifest are pulled in.",
    ),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON summary"),
    print_run_dir: bool = typer.Option(
        False, "--print-run-dir",
        help="For scripts: print the progress to stderr and only the run directory to stdout",
    ),
):
    """Run a manifest; streams per-fetcher results (or a JSON summary with --json)."""
    if json_out and print_run_dir:
        raise typer.BadParameter("--json and --print-run-dir each set what stdout holds; use one",
                                 param_hint="--print-run-dir")
    root = api.find_repo_root()
    try:
        mpath = api.resolve_manifest_path(root, manifest)
    except api.ManifestNotFound as e:
        msg = str(e)
        if json_out:
            typer.echo(json.dumps({"ok": False, "error": msg}, indent=2))
        else:
            _err(f"Setup failed: {msg}")
        raise typer.Exit(1) from None
    try:
        m = api.read_manifest(mpath)
    except Exception as e:  # noqa: BLE001
        if json_out:
            typer.echo(json.dumps({"ok": False, "error": str(e)}, indent=2))
        else:
            _err(f"Setup failed: {e}")
        raise typer.Exit(1)
    # Said before the run, not after: collection can take a long time, and
    # discovering the upload token is missing at the end of it is the complaint
    # this answers. Advisory only — collecting without uploading is legitimate.
    if not json_out:
        readiness = api.upload_readiness(root)
        if not readiness["token_present"]:
            typer.echo(
                f"Note: no Paramify API token set, so `paramify upload` will need one "
                f"({paramify_auth.UPLOAD_TOKEN_ENV}). Collecting anyway.\n",
                err=print_run_dir,
            )

    try:
        with sigterm_exits():
            summary = api.run(
                m, root,
                on_event=None if json_out else _human_run_printer(err=print_run_dir),
                manifest_path=mpath,
                only=only,
            )
    except (ValueError, RuntimeError) as e:
        if json_out:
            typer.echo(json.dumps({"ok": False, "error": str(e)}, indent=2))
        else:
            _err(f"Run failed: {e}")
        raise typer.Exit(1)
    if json_out:
        typer.echo(json.dumps(summary, indent=2, default=str))
    elif print_run_dir:
        typer.echo(summary["run_dir"])
    raise typer.Exit(0 if summary["ok"] else 1)


@app.command("upload")
def upload_cmd(
    run_dir: Optional[str] = typer.Argument(
        None, help="Run directory to upload (default: the newest run that collected evidence)"
    ),
    output_dir: Optional[str] = typer.Option(
        None, "-o", "--output-dir",
        help="Base dir to find the run in (default: the -f manifest's output_dir, else ./evidence)",
    ),
    file: Optional[str] = typer.Option(
        None, "-f", "--file",
        help="Only runs this manifest produced; the plan notes its Paramify settings that differ from the run's",
    ),
    config: Optional[str] = typer.Option(None, "--config", help="Uploader config YAML"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Resolve and report what would upload; no API calls"),
    with_validators: bool = typer.Option(False, "--with-validators", help="Before delivery, sync validators for the sets this run produced (create-or-skip)"),
    no_tags: bool = typer.Option(False, "--no-tags", help="Skip the default custom tags for this run (PARAMIFY_CUSTOM_TAGS=off does the same from the environment)"),
    no_waf_check: bool = typer.Option(False, "--no-waf-check", hidden=True, help="Does nothing: the upload no longer checks files for WAF strings"),
    plan: bool = typer.Option(False, "--plan", help="Read the workspace and print the plan; apply nothing"),
    stack: Optional[str] = typer.Option(None, "--stack", help="Paramify stack (id or name) for every entry in this upload, over the one the manifest recorded"),
    owner: Optional[str] = typer.Option(None, "--owner", help="Paramify username whose channel to use when a stack has one channel per owner, over the one the manifest recorded"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON summary"),
):
    """Upload one evidence run to Paramify.

    Plans the upload, prints the plan, then applies it: one batch per manifest
    entry. Evidence only. Issue reports collected by the same run go to a
    different endpoint — see `paramify issues upload`.
    """
    if plan and dry_run:
        raise typer.BadParameter("--plan reads the workspace and --dry-run makes no API calls; use one", param_hint="--plan")
    if no_waf_check:
        _err(f"  {style.mark('WARN')}  --no-waf-check does nothing now: the upload no longer checks files for WAF strings")
    _upload_stage(
        run_dir=run_dir,
        output_dir=output_dir,
        config=config,
        dry_run=dry_run,
        json_out=json_out,
        preflight_fn=api.upload_preflight,
        upload_fn=api.upload_run,
        noun="file",
        log_name="upload_log.json",
        upload_kwargs={"custom_tags": not no_tags, "stack": stack, "owner": owner, "with_validators": with_validators},
        kind="evidence",
        manifest=file,
        plan_fn=api.plan_upload,
        plan_only=plan,
        pass_manifest=True,
    )


@app.command("stacks")
def stacks_cmd(
    config: Optional[str] = typer.Option(None, "--config", help="Uploader config YAML"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """List the stacks in the Paramify workspace (name, id). Needs an API token."""
    try:
        stacks = api.list_stacks(config_path=Path(config).resolve() if config else None)
    except Exception as e:  # noqa: BLE001 — setup and API errors read the same to a CLI user
        _fail(None, _upload_error_text(e), json_out)
    if json_out:
        typer.echo(json.dumps({"ok": True, "stacks": stacks}, indent=2))
        return
    if not stacks:
        typer.echo("No stacks in this workspace.")
        return
    width = max(len(s["name"]) for s in stacks)
    for s in stacks:
        typer.echo(f"{s['name']:<{width}}  {style.dim(s['id'])}")


@app.command("tools")
def tools_cmd(json_out: bool = typer.Option(False, "--json", help="Emit JSON")):
    """Say which tools in the Paramify workspace have fetchers. Read-only; needs an API token."""
    root = api.find_repo_root()
    categories = api.catalog(root)["categories"]
    try:
        out = api.find_tools(root, categories=categories)
    except RuntimeError as e:
        _fail(None, str(e), json_out)
    if json_out:
        typer.echo(json.dumps({"ok": True, **out}, indent=2))
        return
    shown = [(c.get("display_name") or c["name"], out["found"][c["name"]]) for c in categories if c["name"] in out["found"]]
    width = max((len(name) for name, _ in shown), default=0)
    for name, components in shown:
        typer.echo(f"{name:<{width}}  {style.dim(', '.join(components))}")
    if not shown:
        typer.echo("No component in this workspace matches a tool with fetchers.")
    if out["unmatched"]:
        typer.echo(f"No fetchers yet: {', '.join(out['unmatched'])}")


@app.command("applies")
def applies_cmd(
    category: str = typer.Argument(..., help="Category, for example aws"),
    values: Optional[List[str]] = typer.Argument(None, help="Where to look, as target field key=value pairs"),
    file: Optional[str] = typer.Option(None, "--file", "-f", help="Look where this manifest's fetchers read"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """Say which of a tool's fetchers have something to read in your account. Read-only; nothing is kept."""
    root = api.find_repo_root()
    categories = api.catalog(root)["categories"]
    path = _resolve_manifest_arg(root, file, json_out) if file else None
    m = _read_for_edit(path, json_out) if path else api.init_manifest()
    targets = [dict(_parse_kv(v, path, json_out) for v in values)] if values else next(
        (t.targets for t in api.tool_views(m, root, categories)["tools"] if t.category == category), [])
    try:
        out = api.check_tool(m, category, root, targets, categories)
    except ValueError as e:
        _fail(path, str(e), json_out)
    if json_out:
        typer.echo(json.dumps({"ok": True, **out, "fetchers": {n: vars(v) for n, v in out["fetchers"].items()}}, indent=2))
        return
    said = {"in_use": "in use", "always": "always applies", "unknown": "couldn't check", "nothing": "nothing here"}
    width = max(len(n) for n in out["fetchers"])
    typer.echo(f"Read as {out['account']}")
    for state, word in said.items():
        for name, v in out["fetchers"].items():
            if v.state == state:
                where = f"{v.count} in use" + (f" ({', '.join(v.regions)})" if v.regions else "") if v.count else word
                typer.echo(f"{name:<{width}}  {where}{style.dim(f'  {v.reason}') if v.reason else ''}")


_SCRIPT_LABELS = {"in_sync": "ok", "update": "update", "create": "create", "drift": "drift", "error": "error"}


def _status_cells(row: dict, online: bool, errors: Optional[dict] = None) -> List[str]:
    """One status row as text cells: fetcher, set, script, validators, capabilities, artifacts, ready.

    Offline, a workspace cell is "-" (not read). Online, a cell whose read
    failed is "?" (unknown), never a value that looks read.
    """
    errors = errors or {}
    evidence_set = row["evidence_set"]
    sets_unknown = evidence_set.get("exists") is None
    validators = row["validators"]
    paired = sum(v["paired"] is True for v in validators)
    if not validators:
        val = "none"
    elif not online:
        val = f"{len(validators)} in registry"
    elif any(v["paired"] is None for v in validators):
        val = f"?/{len(validators)}"
    else:
        val = f"{paired}/{len(validators)}"
    caps = len({p["capability_id"] for p in row["pairs"]})
    if not online:
        set_cell, script, cap_cell, arts = "-", "-", "-", "-"
    else:
        set_cell = "?" if sets_unknown else ("ok" if evidence_set["exists"] else "create")
        script = "?" if row["script"] is None and "scripts" in errors else _SCRIPT_LABELS.get(row["script"] or "", "-")
        cap_cell = "?" if "capabilities" in errors or sets_unknown else (str(caps) if caps else "-")
        arts = "?" if evidence_set["artifact_count"] is None else str(evidence_set["artifact_count"])
    return [row["label"], set_cell, script, val, cap_cell, arts, "READY" if row["ready"] else ""]


def status_totals(status: dict) -> str:
    """The grid's totals line: how far each setup step has come, across the fetchers.

    A count whose read failed is "?". Empty when nothing was read (no token):
    0/n would look like a count.
    """
    if not status["workspace"]["token"]:
        return ""
    rows = status["fetchers"]
    errors = status.get("errors") or {}
    n = len(rows)
    sets_known = "evidence_sets" not in errors

    def count(known: bool, value: int) -> str:
        return f"{value}/{n}" if known else f"?/{n}"

    sets = sum(r["evidence_set"].get("exists") is True for r in rows)
    scripts = sum(r["script"] == "in_sync" for r in rows)
    validators = sum(all(v["paired"] is True for v in r["validators"]) for r in rows)
    links = sum(len(r["pairs"]) for r in rows)
    uploaded = sum((r["evidence_set"]["artifact_count"] or 0) > 0 for r in rows)
    links_cell = f"{links}" if sets_known and "capabilities" not in errors else "?"
    return (f"evidence sets {count(sets_known, sets)}  scripts {count('scripts' not in errors, scripts)}  "
            f"validators {count(sets_known, validators)}  capabilities {links_cell} links  "
            f"uploaded {count(sets_known, uploaded)}")


def status_exit_code(status: dict) -> int:
    """`paramify status`'s exit code: 0 ready, 1 not ready yet, 2 cannot tell.

    2 is for what waiting will not fix, so a wait-until-ready loop stops on it:
    no token, a failed read (an expired token is a 401), a manifest entry that
    names no fetcher, or no evidence fetcher to check at all.
    """
    rows = status["fetchers"]
    if not status["workspace"]["token"] or status.get("errors") or status.get("skipped") or not rows:
        return 2
    return 0 if all(r["ready"] for r in rows) else 1


@app.command("status")
def status_cmd(
    manifest: str = typer.Argument(..., help="Manifest whose fetchers to check (path or bare name)"),
    config: Optional[str] = typer.Option(None, "--config", help="Uploader config YAML"),
    json_out: bool = typer.Option(False, "--json", help="Emit the status as JSON"),
):
    """What each manifest fetcher has in Paramify: evidence set, script,
    validators, capabilities, artifacts. Read-only.

    Exit 0 when every fetcher is ready, 1 when some are not yet, 2 when it
    cannot tell: a setup error, no token, a failed read, an unknown fetcher,
    or no evidence fetcher in the manifest.
    """
    try:
        root = api.find_repo_root()
        path = api.resolve_manifest_path(root, manifest)
        status = api.paramify_status(root, path, Path(config).resolve() if config else None)
    except Exception as e:  # noqa: BLE001 — a setup error, reported as one line
        if json_out:
            typer.echo(json.dumps({"ok": False, "errors": [str(e)]}, indent=2))
        else:
            _err(str(e))
        raise typer.Exit(2)
    code = status_exit_code(status)
    if json_out:
        typer.echo(json.dumps(status, indent=2))
        raise typer.Exit(code)

    ws = status["workspace"]
    online = ws["token"]
    errors = status["errors"]
    typer.echo(f"{ws['base_url']}  " + (style.ok("token set") if online else style.warn("no API token")))
    header = ["fetcher", "evidence set", "script", "validators", "capabilities", "artifacts", "ready"]
    table = [header] + [_status_cells(r, online, errors) for r in status["fetchers"]]
    widths = [max(len(row[i]) for row in table) for i in range(len(header))]
    for i, cells in enumerate(table):
        line = "  ".join(c.ljust(w) for c, w in zip(cells, widths)).rstrip()
        typer.echo(style.head(line) if i == 0 else line)
    totals = status_totals(status) if status["fetchers"] else ""
    if totals:
        typer.echo("")
        typer.echo(totals)
    if status["pipelines_count"]:
        typer.echo(style.dim(f"{status['pipelines_count']} scan-report fetcher(s): see `paramify issues`"))
    if not status["fetchers"]:
        typer.echo(style.warn("no evidence fetchers in the manifest to check"))
    for name in status["skipped"]:
        typer.echo(style.warn(f"skipped {name}: no such fetcher"))
    for part, message in errors.items():
        typer.echo(style.warn(f"could not read {part.replace('_', ' ')}: {message}"))
    if not online:
        typer.echo(style.warn("Set PARAMIFY_UPLOAD_API_TOKEN (or PARAMIFY_API_TOKEN) to read the workspace."))
    raise typer.Exit(code)


@validators_app.command("check")
def validators_check_cmd(
    select: Optional[str] = typer.Option(None, "-s", "--select", help="Only this validator key or evidence-set reference_id"),
    mode: str = typer.Option("api-today", "--mode", help="api-today (what a live tenant does) | as-designed"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """Run validators/_cases/ through the ECMAScript evaluator.

    Proves a validator can FAIL, not just pass — the failure modes here are
    silent, so a validator asserting the wrong thing looks identical to one that
    works until the evidence changes shape.
    """
    root = api.find_repo_root()
    report = api.check_validators(root, select=select, mode=mode)

    if json_out:
        typer.echo(json.dumps(report, indent=2))
        raise typer.Exit(0 if report["ok"] else 1)

    if report.get("error"):
        _err(report["error"])
        raise typer.Exit(1)

    for f in report["files"]:
        if f.get("error"):
            typer.echo(f"  {style.dim('SKIP')}  {f['file']}: {f['error']}")
            continue
        typer.echo(f"\n{style.head(f['target'])}  {style.dim(f['file'])}")
        for c in f["cases"]:
            mark = style.dim("ok  ") if c["ok"] else "FAIL"
            extra = ""
            if c["vacuous"]:
                extra = "  <- PASSED VACUOUSLY: a rule held having read nothing"
            elif not c["ok"]:
                extra = f"  (expected {c['expect']})"
            typer.echo(f"  {mark}  {style.name(c['name']):<38s} {c['got']}{extra}")

    s = report["summary"]
    typer.echo(
        f"\n{s['cases']} case(s) across {s['files']} file(s), "
        f"{s['failed']} failed, {s['vacuous_passes']} vacuous pass(es)"
    )
    if s["validators_without_cases"]:
        typer.echo(
            style.dim("no cases (nothing proves these can fail): ")
            + ", ".join(s["validators_without_cases"])
        )
    raise typer.Exit(0 if report["ok"] else 1)


@validators_app.command("sync")
def validators_sync_cmd(
    manifest: Optional[str] = typer.Option(None, "-m", "--manifest", help="Scope to validators for this manifest's fetchers (default: whole registry)"),
    config: Optional[str] = typer.Option(None, "--config", help="Syncer config YAML (base_url, lock_path)"),
    lock: Optional[str] = typer.Option(None, "--lock", help="Lock file path (default ./.paramify/validators-sync.lock.json)"),
    update: bool = typer.Option(False, "--update", help="Also PATCH existing validators (overwrites customer tuning)"),
    pair_existing: bool = typer.Option(False, "--pair-existing", help="Also pair validators already in Paramify with the evidence sets they lack (the TUI's sync does)"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Report planned actions; make no writes"),
    no_tags: bool = typer.Option(False, "--no-tags", help="Skip the default custom tags for this run (PARAMIFY_CUSTOM_TAGS=off does the same from the environment)"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON summary"),
):
    """Create/associate registry validators in Paramify. Create-or-skip by default."""
    root = api.find_repo_root()
    # Resolved OUTSIDE the try: a miss exits via _fail's typer.Exit, which the
    # broad `except Exception` below would otherwise catch and re-report as
    # "Validator sync failed: 1".
    mpath = _resolve_optional_manifest(root, manifest, json_out)
    try:
        summary = api.sync_validators(
            root,
            mpath,
            Path(config).resolve() if config else None,
            dry_run=dry_run,
            update=update,
            pair_existing=pair_existing,
            lock_path=lock,
            on_event=None if json_out else _human_validator_printer(),
            custom_tags=not no_tags,
        )
    except Exception as e:  # noqa: BLE001 — surface setup errors to CLI users
        if json_out:
            typer.echo(json.dumps({"ok": False, "errors": [str(e)]}, indent=2))
        else:
            _err(f"Validator sync failed: {e}")
        raise typer.Exit(1)
    if json_out:
        typer.echo(json.dumps(summary, indent=2, default=str))
    raise typer.Exit(0 if summary["ok"] else 1)


# --------------------------------------------------------------------------- #
# Scripts — sync fetcher entry scripts to Paramify + associate to evidence sets
# --------------------------------------------------------------------------- #

def _human_scripts_printer():
    """Return an on_event callback for Paramify scripts-sync progress."""
    _marks = {
        "create": "NEW", "update": "UPD", "noop": "OK", "drift_skipped": "DRIFT",
        "would_create": "DRY+", "would_update": "DRY~", "would_noop": "DRY=",
        "would_drift": "DRY!", "error": "FAIL",
    }

    def on_event(ev: dict) -> None:
        kind = ev["event"]
        if kind == "sync_start":
            mode = " (dry-run)" if ev.get("dry_run") else ""
            typer.echo(f"Sync {ev['fetchers']} fetcher script(s) → {ev['base_url']}{mode}\n")
        elif kind == "sync_item":
            mark = _marks.get(ev.get("outcome"), "?")
            assoc = " +assoc" if ev.get("associated") else ""
            reason = ev.get("reason") or ev.get("error")
            suffix = _tags_suffix(ev) + (f"  {reason}" if reason else "")
            typer.echo(f"        [{mark}] {ev.get('fetcher', '?')}  set={ev.get('reference_id')}{assoc}{suffix}")
        elif kind == "sync_complete":
            typer.echo(
                "\nDone: "
                f"created={ev['created']} updated={ev['updated']} drift={ev['drift']} "
                f"noop={ev['noop']} associated={ev['associated']} errors={ev['errors']}"
            )
            for line in _tags_done_lines(ev.get("tags")):
                typer.echo(line)
    return on_event


@scripts_app.command("sync")
def scripts_sync_cmd(
    manifest: Optional[str] = typer.Argument(None, help=f"Sync only the fetchers this manifest uses (default: {_DEFAULT_MANIFEST}). Ignored with --all."),
    config: Optional[str] = typer.Option(None, "--config", help="Uploader config YAML (base_url, overrides)"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Report the plan; read-only (no writes)"),
    force: bool = typer.Option(False, "--force", help="Push scripts whose code drifted without a version bump"),
    reassociate: bool = typer.Option(False, "--reassociate", help="Ensure the association for every fetcher, not just changed ones"),
    all_fetchers: bool = typer.Option(False, "--all", help="Sync every fetcher in the repo, not just the manifest's"),
    no_tags: bool = typer.Option(False, "--no-tags", help="Skip the default custom tags for this run (PARAMIFY_CUSTOM_TAGS=off does the same from the environment)"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON summary"),
):
    """Sync fetcher entry scripts to Paramify and associate them to evidence sets.

    Scoped to a manifest by default — it provisions scripts for the fetchers you
    actually collect, mirroring how `upload` is run-scoped. Use --all to push the
    whole catalog.
    """
    root = api.find_repo_root()
    config_path = Path(config).resolve() if config else None
    include = None
    if not all_fetchers:
        mpath = _resolve_optional_manifest(root, manifest, json_out) or (root / _DEFAULT_MANIFEST)
        if not mpath.is_file():
            # Read as empty, it would scope the sweep to nothing.
            msg = f"no manifest at {mpath}: name one, or pass --all to sync every fetcher"
            if json_out:
                typer.echo(json.dumps({"ok": False, "errors": [msg]}, indent=2))
            else:
                _err(msg)
            raise typer.Exit(1)
        m = api.read_manifest(mpath)
        entries = (m.get("run") or {}).get("fetchers") or []
        include = {e.get("use") for e in entries if e.get("use")}
    try:
        preflight = api.scripts_sync_preflight(root, config_path, dry_run=dry_run, include=include)
    except Exception as e:  # noqa: BLE001 — surface setup errors to CLI users
        if json_out:
            typer.echo(json.dumps({"ok": False, "errors": [str(e)]}, indent=2))
        else:
            _err(f"Scripts sync setup failed: {e}")
        raise typer.Exit(1)
    if not preflight["ok"]:
        if json_out:
            typer.echo(json.dumps(preflight, indent=2, default=str))
        else:
            for err in preflight["errors"]:
                _err(f"  ERROR  {err}")
        raise typer.Exit(1)

    try:
        summary = api.scripts_sync(
            root,
            config_path,
            dry_run=dry_run,
            force=force,
            reassociate=reassociate,
            include=include,
            on_event=None if json_out else _human_scripts_printer(),
            custom_tags=not no_tags,
        )
    except Exception as e:  # noqa: BLE001
        if json_out:
            typer.echo(json.dumps({"ok": False, "errors": [str(e)]}, indent=2))
        else:
            _err(f"Scripts sync failed: {e}")
        raise typer.Exit(1)
    if json_out:
        typer.echo(json.dumps(summary, indent=2, default=str))
    raise typer.Exit(0 if summary["ok"] else 1)


# --------------------------------------------------------------------------- #
# Manifest editing — every mutator emits {"ok", "path", "errors"} under --json
# --------------------------------------------------------------------------- #

def _read_for_edit(path: Path, json_out: bool) -> dict:
    try:
        return api.read_manifest(path)
    except Exception as e:  # noqa: BLE001
        if json_out:
            typer.echo(json.dumps({"ok": False, "path": str(path), "errors": [f"could not read {path}: {e}"]}, indent=2))
        else:
            _err(f"Could not read {path}: {e}")
        raise typer.Exit(1)


def _save_and_report(
    manifest: dict, path: Path, root: Path, json_out: bool, *, verb: str = "Wrote", extra: Optional[dict] = None,
) -> None:
    """Dump + validate, then report. Exit 0 even when not-yet-runnable (errors are
    surfaced) so a manifest can be built incrementally; exit 1 only if the dump is
    rejected as structurally invalid."""
    try:
        api.dump_manifest(manifest, path, root)
    except ValueError as e:
        if json_out:
            typer.echo(json.dumps({"ok": False, "path": str(path), "errors": [str(e)]}, indent=2))
        else:
            _err(f"Not written: {e}")
        raise typer.Exit(1)
    api.refresh_env(root)  # a ${env:} reference reads a value kept in .env, as the run does
    errors = api.validate(manifest, root)
    if json_out:
        typer.echo(json.dumps({"ok": not errors, "path": str(path), "errors": errors, **(extra or {})}, indent=2))
        return
    typer.echo(f"{style.dim(verb)} {style.path(str(path))}")
    if errors:
        _err(style.warn("  (manifest saved but not yet runnable):"))
        for err in errors:
            _err(style.dim(f"    {err}"))


@manifest_app.command("init")
def manifest_init(
    output_dir: str = typer.Option("./evidence", "--output-dir", help="Default run output dir"),
    file: str = typer.Option(_DEFAULT_MANIFEST, "-f", "--file", help="Manifest path"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """Create a new empty manifest file."""
    root = api.find_repo_root()
    m = api.init_manifest(output_dir)
    _save_and_report(m, api.resolve_manifest_path(root, file, must_exist=False), root, json_out)


@manifest_app.command("new")
def manifest_new(
    name: str = typer.Argument(..., help="Manifest name (created under manifests/<name>.yaml)"),
    output_dir: str = typer.Option("./evidence", "--output-dir", help="Default run output dir"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """Create a fresh manifest at manifests/<name>.yaml (the picker convention)."""
    root = api.find_repo_root()
    try:
        path = api.new_manifest_path(root, name, output_dir)
    except (FileExistsError, ValueError) as e:
        if json_out:
            typer.echo(json.dumps({"ok": False, "path": None, "errors": [str(e)]}, indent=2))
        else:
            _err(f"Not created: {e}")
        raise typer.Exit(1)
    api.refresh_env(root)
    errors = api.validate(api.read_manifest(path), root)
    if json_out:
        typer.echo(json.dumps({"ok": not errors, "path": str(path), "errors": errors}, indent=2))
        return
    typer.echo(f"Created {path}")
    if errors:
        _err("  (empty manifest — add fetchers before it can run)")


@manifest_app.command("add")
def manifest_add(
    fetcher: str = typer.Argument(..., help="Fetcher name to add"),
    file: str = typer.Option(_DEFAULT_MANIFEST, "-f", "--file", help="Manifest path"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """Add a fetcher entry to the manifest; for a comparator, its inputs too."""
    root = api.find_repo_root()
    path = _resolve_manifest_arg(root, file, json_out)
    m = _read_for_edit(path, json_out)
    added = api.add_entry(m, fetcher, api.discover(root)["fetchers"])
    if not json_out:
        for name, reader in added.items():
            typer.echo(f"added {style.name(name)}" + (style.dim(f" (input of {reader})") if reader else ""))
    _save_and_report(m, path, root, json_out,
                     extra={"added": [{"name": n, "input_of": r} for n, r in added.items()]})


@manifest_app.command("remove")
def manifest_remove(
    fetcher: str = typer.Argument(..., help="Fetcher name to remove"),
    file: str = typer.Option(_DEFAULT_MANIFEST, "-f", "--file", help="Manifest path"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """Remove a fetcher entry from the manifest."""
    root = api.find_repo_root()
    path = _resolve_manifest_arg(root, file, json_out)
    m = _read_for_edit(path, json_out)
    api.remove_entry(m, fetcher)
    _save_and_report(m, path, root, json_out)


@manifest_app.command("set-config")
def manifest_set_config(
    fetcher: str = typer.Argument(..., help="Fetcher name"),
    kv: str = typer.Argument(..., help="key=value"),
    file: str = typer.Option(_DEFAULT_MANIFEST, "-f", "--file", help="Manifest path"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """Set a config key on a fetcher entry."""
    root = api.find_repo_root()
    path = _resolve_manifest_arg(root, file, json_out)
    m = _read_for_edit(path, json_out)
    key, raw = _parse_kv(kv, path, json_out)
    value = _coerce_or_fail(raw, _config_type(root, fetcher, key), key, path, json_out)
    api.set_fetcher_config(m, fetcher, key, value)
    _save_and_report(m, path, root, json_out)


@manifest_app.command("unset-config")
def manifest_unset_config(
    fetcher: str = typer.Argument(..., help="Fetcher name"),
    key: str = typer.Argument(..., help="Config key"),
    file: str = typer.Option(_DEFAULT_MANIFEST, "-f", "--file", help="Manifest path"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """Drop a fetcher entry's own config value, so the category's or the default applies again."""
    root = api.find_repo_root()
    path = _resolve_manifest_arg(root, file, json_out)
    m = _read_for_edit(path, json_out)
    api.clear_fetcher_config(m, fetcher, key)
    _save_and_report(m, path, root, json_out)


@manifest_app.command("set-secret")
def manifest_set_secret(
    fetcher: str = typer.Argument(..., help="Fetcher name"),
    secret_name: str = typer.Argument(..., help="Secret declared in the fetcher's contract"),
    env_var: str = typer.Argument(..., help="ENV VAR NAME holding the secret (not the value)"),
    file: str = typer.Option(_DEFAULT_MANIFEST, "-f", "--file", help="Manifest path"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """Set a secret reference (${env:VAR}) on a fetcher entry."""
    root = api.find_repo_root()
    path = _resolve_manifest_arg(root, file, json_out)
    m = _read_for_edit(path, json_out)
    api.set_secret(m, fetcher, secret_name, env_var)
    _save_and_report(m, path, root, json_out)


@manifest_app.command("add-target")
def manifest_add_target(
    fetcher: str = typer.Argument(..., help="Fanout fetcher name"),
    values: Optional[List[str]] = typer.Argument(None, help="target field key=value pairs"),
    secret: Optional[List[str]] = typer.Option(None, "--secret", help="per_target secret name=ENV_VAR (repeatable)"),
    file: str = typer.Option(_DEFAULT_MANIFEST, "-f", "--file", help="Manifest path"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """Append a fanout target (with optional per-target secrets) to a fetcher."""
    root = api.find_repo_root()
    path = _resolve_manifest_arg(root, file, json_out)
    m = _read_for_edit(path, json_out)
    vals = {}
    for kv in (values or []):
        k, raw = _parse_kv(kv, path, json_out)
        vals[k] = _coerce_or_fail(raw, _target_field_type(root, fetcher, k), k, path, json_out, target=True)
    secret_env = {}
    for s in (secret or []):
        k, v = _parse_kv(s, path, json_out)
        secret_env[k] = v
    api.add_target(m, fetcher, vals, secret_env or None)
    _save_and_report(m, path, root, json_out)


@manifest_app.command("set-target")
def manifest_set_target(
    fetcher: str = typer.Argument(..., help="Fanout fetcher name"),
    index: int = typer.Argument(..., help="Zero-based index of the target to replace"),
    values: Optional[List[str]] = typer.Argument(None, help="target field key=value pairs"),
    secret: Optional[List[str]] = typer.Option(None, "--secret", help="per_target secret name=ENV_VAR (repeatable)"),
    file: str = typer.Option(_DEFAULT_MANIFEST, "-f", "--file", help="Manifest path"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """Replace the fanout target at the given index.

    A replace, not a merge: pass every field the target should end up with. Its
    per-target secrets are kept unless --secret is given.
    """
    root = api.find_repo_root()
    path = _resolve_manifest_arg(root, file, json_out)
    m = _read_for_edit(path, json_out)
    vals = {}
    for kv in (values or []):
        k, raw = _parse_kv(kv, path, json_out)
        vals[k] = _coerce_or_fail(raw, _target_field_type(root, fetcher, k), k, path, json_out, target=True)
    secret_env = {}
    for sv in (secret or []):
        k, v = _parse_kv(sv, path, json_out)
        secret_env[k] = v
    try:
        api.set_target(m, fetcher, index, vals, secret_env or None)
    except IndexError as exc:
        _fail(path, str(exc), json_out)
    _save_and_report(m, path, root, json_out)


@manifest_app.command("remove-target")
def manifest_remove_target(
    fetcher: str = typer.Argument(..., help="Fanout fetcher name"),
    index: int = typer.Argument(..., help="Zero-based index of the target to remove"),
    file: str = typer.Option(_DEFAULT_MANIFEST, "-f", "--file", help="Manifest path"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """Remove the fanout target at the given index from a fetcher entry."""
    root = api.find_repo_root()
    path = _resolve_manifest_arg(root, file, json_out)
    m = _read_for_edit(path, json_out)
    api.remove_target(m, fetcher, index)
    _save_and_report(m, path, root, json_out)


@manifest_app.command("set-platform-config")
def manifest_set_platform_config(
    category: str = typer.Argument(..., help="Platform category name"),
    kv: str = typer.Argument(..., help="key=value"),
    file: str = typer.Option(_DEFAULT_MANIFEST, "-f", "--file", help="Manifest path"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """Set a platform-wide config key for a category."""
    root = api.find_repo_root()
    path = _resolve_manifest_arg(root, file, json_out)
    m = _read_for_edit(path, json_out)
    key, raw = _parse_kv(kv, path, json_out)
    cat = api.catalog(root)
    typ = _platform_config_type(root, category, key, cat)
    fetcher_types = _category_fetcher_types(root, category, key, cat)
    if typ == "string" and patterns.TYPE in fetcher_types:
        typ = patterns.TYPE
    elif is_env_ref_attempt(raw) and typ == "string":
        typ = next((t for t in fetcher_types if t != "string"), typ)
    value = _coerce_or_fail(raw, typ, key, path, json_out)
    api.set_platform_config(m, category, key, value)
    _save_and_report(m, path, root, json_out)


@manifest_app.command("unset-platform-config")
def manifest_unset_platform_config(
    category: str = typer.Argument(..., help="Platform category name"),
    key: str = typer.Argument(..., help="Config key"),
    file: str = typer.Option(_DEFAULT_MANIFEST, "-f", "--file", help="Manifest path"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """Drop a platform-wide config value, so each fetcher's default applies again."""
    root = api.find_repo_root()
    path = _resolve_manifest_arg(root, file, json_out)
    m = _read_for_edit(path, json_out)
    api.clear_platform_config(m, category, key)
    _save_and_report(m, path, root, json_out)


@manifest_app.command("set-passthrough")
def manifest_set_passthrough(
    category: str = typer.Argument(..., help="Platform category name"),
    env_vars: List[str] = typer.Argument(..., help="Ambient ENV VAR names to pass through"),
    file: str = typer.Option(_DEFAULT_MANIFEST, "-f", "--file", help="Manifest path"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """Set the ambient passthrough env vars for a platform category."""
    root = api.find_repo_root()
    path = _resolve_manifest_arg(root, file, json_out)
    m = _read_for_edit(path, json_out)
    api.set_passthrough_env(m, category, env_vars)
    _save_and_report(m, path, root, json_out)


def _pattern_target(root: Path, target: str, path, json_out: bool):
    """(scope, fields, mixed, category): the category is the one a fetcher target inherits pattern lists from."""
    fetchers = api.discover_fetchers(root)
    try:
        scope, fields, mixed = api.pattern_fields(target, fetchers, api.discover_platforms(root))
    except LookupError as e:
        _fail(path, str(e), json_out)
    return scope, fields, mixed, api.platform_category(fetchers[target]) if scope == "entry" else None


def _pattern_names(items) -> str:
    return ", ".join(item.pattern for item in items)


@manifest_app.command("exclude")
def manifest_exclude(
    target: str = typer.Argument(..., help="A category (every fetcher of it) or a fetcher name"),
    pattern: str = typer.Argument(..., help="The pattern, such as location:eastus2 or rg:rg-sandbox-*"),
    reason: Optional[str] = typer.Option(None, "--reason", help="Why it is out of scope, kept with the pattern"),
    field: Optional[str] = typer.Option(None, "--field", help="The pattern list, when more than one takes it"),
    file: str = typer.Option(_DEFAULT_MANIFEST, "-f", "--file", help="Manifest path"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """Add a pattern to a category's or a fetcher's pattern list, such as its resource exclusions."""
    root = api.find_repo_root()
    path = _resolve_manifest_arg(root, file, json_out)
    m = _read_for_edit(path, json_out)
    scope, fields, mixed, category = _pattern_target(root, target, path, json_out)
    try:
        name = api.pick_pattern_field(fields, pattern, field)
        outcome, copied = api.add_pattern(m, scope, target, name, pattern, reason, category)
    except ValueError as e:
        hint = ""
        if mixed and (field in mixed or field is None and str(e).startswith("no pattern list")):
            hint = (f"; {', '.join(mixed)} takes different patterns in different {target} fetchers, so set it on "
                    f"each fetcher (paramify manifest exclude <fetcher> {pattern})")
        _fail(path, f"{e}{hint}", json_out)
    where = f"{api.pattern_location(scope, target)}.{name}"
    if copied and not json_out:
        typer.echo(f"Copied {len(copied)} platform pattern{'' if len(copied) == 1 else 's'} from "
                   f"platforms.{category}.config.{name} so {target} keeps them: {_pattern_names(copied)}")
    _save_and_report(m, path, root, json_out, verb=f"{outcome.capitalize()} {pattern} in {where}:",
                     extra={"field": name, "outcome": outcome, "copied": [c.pattern for c in copied]})


@manifest_app.command("unexclude")
def manifest_unexclude(
    target: str = typer.Argument(..., help="A category or a fetcher name"),
    pattern: Optional[str] = typer.Argument(None, help="The pattern to remove"),
    field: Optional[str] = typer.Option(None, "--field", help="The pattern list, when more than one holds it"),
    all_: bool = typer.Option(False, "--all", help="Remove every pattern from --field"),
    file: str = typer.Option(_DEFAULT_MANIFEST, "-f", "--file", help="Manifest path"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """Remove a pattern from a category's or a fetcher's pattern list."""
    root = api.find_repo_root()
    path = _resolve_manifest_arg(root, file, json_out)
    m = _read_for_edit(path, json_out)
    scope, fields, mixed, category = _pattern_target(root, target, path, json_out)
    names = [field] if field else [*fields, *mixed]
    if all_ and (pattern is not None or not field) or not all_ and pattern is None:
        _fail(path, "give a pattern, or --all with --field", json_out)
    if field and field not in fields and field not in mixed:
        _fail(path, f"{field!r} is not a pattern list of {target}", json_out)
    # A list held as a reference is refused; without --field, only when no other list holds the pattern.
    removed, refused = {}, []
    for n in names:
        try:
            removed[n] = api.remove_pattern(m, scope, target, n, None if all_ else pattern, category)
        except ValueError as e:
            if field:
                _fail(path, str(e), json_out)
            refused.append(str(e))
    hit = [n for n, k in removed.items() if k is not None]
    own = next((e.get("config") or {} for e in m["run"].get("fetchers") or [] if e.get("use") == target), {})
    if not hit:
        refused += [f"{target} takes platforms.{category}.config.{n}, which reads {api.category_value(m, category, n)}; "
                    f"edit {patterns.reference(api.category_value(m, category, n))} in .env. paramify doesn't edit .env"
                    for n in names if scope == "entry" and n not in own
                    and patterns.is_reference(api.category_value(m, category, n))]
        _fail(path, refused[0] if refused else f"{pattern or field} is not in {target}'s pattern lists", json_out)
    # An emptied fetcher list stays as [] while its category lists patterns, so they don't come back to it.
    kept_empty = [n for n in hit if scope == "entry" and own.get(n) == []]
    if not json_out:
        for n in kept_empty:
            typer.echo(f"{target} keeps {n}: [], so platforms.{category}.config.{n} still doesn't apply to it "
                       f"({patterns.display(api.category_value(m, category, n))}); to take it again, delete "
                       f"{n} from {target}'s config")
    gone = ", ".join(f"{api.pattern_location(scope, target)}.{n}" for n in hit)
    _save_and_report(m, path, root, json_out, verb=f"Removed {pattern or 'every pattern'} from {gone}:",
                     extra={"fields": hit, "removed": sum(removed[n] or 0 for n in hit), "kept_empty": kept_empty})


@manifest_app.command("set-output-dir")
def manifest_set_output_dir(
    output_dir: str = typer.Argument(..., help="Output directory for run artifacts"),
    file: str = typer.Option(_DEFAULT_MANIFEST, "-f", "--file", help="Manifest path"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """Set the manifest's run output directory."""
    root = api.find_repo_root()
    path = _resolve_manifest_arg(root, file, json_out)
    m = _read_for_edit(path, json_out)
    api.set_output_dir(m, output_dir)
    _save_and_report(m, path, root, json_out)


@manifest_app.command("set-stack")
def manifest_set_stack(
    manifest: str = typer.Argument(..., help="Path to manifest yaml"),
    stack: str = typer.Argument(..., help="Stack id or name"),
    fetcher: Optional[str] = typer.Option(None, "--fetcher", help="Set it for this fetcher entry only (a fetcher name or an entry key such as aws_iam_mfa#1)"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """Record the Paramify stack that uploads go to.

    With an API token, STACK is looked up in the workspace (an id first, then a
    name) and both are stored. Without one it is stored as given and checked at
    the next `paramify upload --plan` or `paramify validate --online`.
    """
    root = api.find_repo_root()
    path = _resolve_manifest_arg(root, manifest, json_out)
    m = _read_for_edit(path, json_out)
    stack_id, stack_name, note = stack, None, None
    if api.upload_readiness(root)["token_present"]:
        try:
            found = api.resolve_stack(api.list_stacks(root), stack)
        except Exception as e:  # noqa: BLE001
            _fail(path, _upload_error_text(e), json_out)
        stack_id, stack_name = found["id"], found["name"]
    else:
        note = f"no API token, so {stack!r} was stored as given and not checked against the workspace"
    try:
        api.set_stack(m, stack_id, stack_name, use=fetcher)
    except ValueError as e:
        _fail(path, str(e), json_out)
    if note and not json_out:
        _err(f"Note: {note}")
    _save_and_report(m, path, root, json_out, extra={"stack": stack_id, "stack_name": stack_name})


@manifest_app.command("set-frequency")
def manifest_set_frequency(
    manifest: str = typer.Argument(..., help="Path to manifest yaml"),
    frequency: str = typer.Argument(..., help="DAILY, THREE_DAY, WEEKLY, BIWEEKLY, MONTHLY, QUARTERLY, BIANNUAL or ANNUAL; an empty string removes it"),
    fetcher: Optional[str] = typer.Option(None, "--fetcher", help="Set it for this fetcher entry only (a fetcher name or an entry key such as aws_iam_mfa#1)"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """Record how often evidence sets expect a new artifact.

    Manifest-wide it is how often the manifest runs (run.schedule.every); with
    --fetcher it overrides that for one entry. The next upload changes the
    frequency on evidence sets that already exist. upload.yaml's per-fetcher
    `frequency` and `defaults.frequency` sit between the two.
    """
    root = api.find_repo_root()
    path = _resolve_manifest_arg(root, manifest, json_out)
    m = _read_for_edit(path, json_out)
    try:
        api.set_frequency(m, frequency, use=fetcher)
    except ValueError as e:
        _fail(path, str(e), json_out)
    _save_and_report(m, path, root, json_out, extra={"frequency": frequency.strip().upper() or None})


@manifest_app.command("set-owner")
def manifest_set_owner(
    manifest: str = typer.Argument(..., help="Path to manifest yaml"),
    owner: str = typer.Argument(..., help="Paramify username; an empty string removes it"),
    fetcher: Optional[str] = typer.Option(None, "--fetcher", help="Set it for this fetcher entry only (a fetcher name or an entry key such as aws_iam_mfa#1)"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """Record whose channel uploads use when a stack has one channel per owner.

    Paramify makes a channel for each owner on each stack. The owner is read
    only where an evidence set has several channels on the upload's stack; a
    set with one channel there uses it, whoever owns it. With an API token,
    OWNER is checked against the owners of the workspace's channels (case does
    not matter, and the workspace's spelling is stored).
    """
    root = api.find_repo_root()
    path = _resolve_manifest_arg(root, manifest, json_out)
    m = _read_for_edit(path, json_out)
    value, note = owner.strip() or None, None
    if value and api.upload_readiness(root)["token_present"]:
        try:
            owners = api.list_channel_owners(root)
        except Exception as e:  # noqa: BLE001
            _fail(path, _upload_error_text(e), json_out)
        match = next((o["owner"] for o in owners if o["owner"].casefold() == value.casefold()), None)
        if match is None:
            names = ", ".join(o["owner"] for o in owners) or "none"
            _fail(path, f"no channel in this workspace is owned by {value!r} (owners: {names})", json_out)
        value = match
    elif value:
        note = f"no API token, so {value!r} was stored as given and not checked against the workspace"
    try:
        api.set_owner(m, value, use=fetcher)
    except ValueError as e:
        _fail(path, str(e), json_out)
    if note and not json_out:
        _err(f"Note: {note}")
    _save_and_report(m, path, root, json_out, extra={"owner": value})


@manifest_app.command("show")
def manifest_show(
    file: str = typer.Option(_DEFAULT_MANIFEST, "-f", "--file", help="Manifest path"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """Print the current manifest (YAML, or JSON with --json). No write, no validation."""
    root = api.find_repo_root()
    path = _resolve_manifest_arg(root, file, json_out)
    try:
        m = api.read_manifest(path)
    except Exception as e:  # noqa: BLE001
        _err(f"Could not read {path}: {e}")
        raise typer.Exit(1)
    if json_out:
        typer.echo(json.dumps(m, indent=2))
    else:
        import yaml
        typer.echo(yaml.safe_dump(m, sort_keys=False))


# --------------------------------------------------------------------------- #
# Launch the other front-ends — one CLI steers everything
# --------------------------------------------------------------------------- #

@app.command("tui")
def tui_cmd(
    manifest: Optional[str] = typer.Option(None, "--manifest", help="Manifest to open directly, skipping the welcome screen"),
    at: Optional[str] = typer.Option(None, "--at", help="Repo root override (default: discovered by walking up)"),
    practice: bool = typer.Option(False, "--practice", help="Start with a practice run: made-up data, and nothing leaves your computer"),
    theme: Optional[str] = typer.Option(None, "--theme", help="Colors: dark (the default) or light. PARAMIFY_TUI_THEME sets it for good"),
):
    """Launch the interactive terminal UI."""
    if theme is not None:
        if theme not in ("dark", "light"):
            _err(f"--theme is dark or light, not {theme}")
            raise typer.Exit(2)
        os.environ["PARAMIFY_TUI_THEME"] = theme  # read once, when the TUI's palette is imported
    try:
        from framework.tui.__main__ import launch
    except ImportError as e:
        _err(
            "The TUI requires the 'tui' extra (textual). Install it from the repo "
            "root:  pip install -e '.[tui]'\n"
            "  (do NOT run `pip install 'paramify[tui]'` — this project isn't on "
            "PyPI, and that name resolves to an unrelated package.)\n"
            f"  ({e})"
        )
        raise typer.Exit(1)
    launch(manifest, at, practice)

# --------------------------------------------------------------------------- #
# Paramify workspace — pick programs by name, target them by UUID
#
# The API only accepts project UUIDs; people know their programs by name. These
# commands close that gap: list what's in the workspace, let the operator choose,
# then reuse the manifest mutators to write the targets. Selection is interactive
# by default and fully flag-driven under --json, so an AI caller never hits a
# prompt it can't answer.
# --------------------------------------------------------------------------- #

def _is_iso_datish(value: str) -> bool:
    """Accept what the fetchers' date parser accepts: an ISO date or timestamp,
    with a trailing Z allowed. Mirrors ver_common._parse_iso — fetchers aren't an
    importable package, so the rule is restated rather than shared."""
    try:
        datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return False
    return True


def _can_prompt(json_out: bool) -> bool:
    """--json has no way to answer a prompt, and neither does a piped stdin."""
    return not json_out and sys.stdin.isatty()


def _config_origin(state: dict) -> str:
    """Where a shared config field's value comes from, for the line above its
    prompt. The value itself is the prompt's default, so this says only what the
    bracketed default can't: whether it's already stored, and where — an entry's
    own config outranks the category value this command writes."""
    labels = ", ".join(
        "this entry's own config" if s == "entry" else
        "the fetcher default" if s == "default" else s
        for s in state["sources"]
    )
    if state["conflict"]:
        return f"differs across entries ({labels}) — one value replaces them all"
    return f"set in {labels}" if labels else "not set yet"


def _programs_or_exit(json_out: bool) -> List[dict]:
    try:
        return api.list_programs()
    except RuntimeError as e:
        _fail(None, str(e), json_out)


def _manifest_label(path, root: Path) -> str:
    """How a manifest is named in output. Manifest names are arbitrary, so the
    label is the path relative to the repo root, never a stem."""
    try:
        return str(Path(path).relative_to(root))
    except ValueError:
        return str(path)


def _manifest_choices(root: Path, fetchers: dict) -> List[dict]:
    """The discovered manifests, each annotated with how many of its entries take
    a program — the one fact that decides whether this command has anything to do
    with a given file."""
    choices: List[dict] = []
    for item in api.list_manifests(root):
        path = Path(item["path"])
        entries: Optional[int] = None
        if item["readable"]:
            try:
                entries = len(api.program_target_fetchers(api.read_manifest(path), root, fetchers))
            except Exception:  # noqa: BLE001
                entries = None  # unparseable: still offer it, just unannotated
        choices.append({**item, "label": _manifest_label(path, root), "program_entries": entries})
    return choices


def _manifest_choice_note(choice: dict) -> str:
    if not choice["readable"]:
        return "unreadable"
    n = choice["program_entries"]
    if n is None:
        return ""  # readable, but its entries couldn't be counted
    if not n:
        return "no program entries"
    return f"{n} program {'entry' if n == 1 else 'entries'}"


def _resolve_manifest_arg(root: Path, file: str, json_out: bool) -> Path:
    """Resolve an explicit -f value, reporting a miss the way the CLI reports
    argument errors: {ok, path, errors} under --json, a styled line otherwise.

    The ladder itself lives in api.resolve_manifest_path — the console resolves
    the same way, and the two disagreeing is what let a bare name fork a
    manifest. This function is only the presentation half.
    """
    try:
        return api.resolve_manifest_path(root, file)
    except api.ManifestNotFound:
        known = ", ".join(_manifest_label(i["path"], root) for i in api.list_manifests(root))
        _fail(
            Path(file).resolve(),
            f"no such manifest: {file}"
            + (f" (discovered: {known})" if known else " (no manifests discovered)"),
            json_out,
        )


def _resolve_optional_manifest(root: Path, file: Optional[str], json_out: bool) -> Optional[Path]:
    """Resolve an optional manifest argument. None passes through.

    A supplied value that resolves to nothing is an error. It used to become an
    empty manifest, which reads downstream as "this manifest selects nothing" —
    so `validators sync -m typo` collected zero validators and reported ok with
    a valid token in hand, and `scripts sync typo` failed complaining about the
    manifest's contents rather than the path.
    """
    return _resolve_manifest_arg(root, file, json_out) if file else None


def _manifest_for_edit(root: Path, file: Optional[str], json_out: bool, fetchers: dict) -> Path:
    """The manifest to edit: the -f path if given, else chosen from the discovered
    set. One manifest is used outright (named, so the write is never a surprise);
    several are offered as a numbered pick list, because the file names carry no
    convention this command could guess from."""
    if file:
        return _resolve_manifest_arg(root, file, json_out)

    choices = _manifest_choices(root, fetchers)
    if not choices:
        _fail(
            None,
            f"No manifests found (looked in {root}/manifests/*.yaml and "
            f"{root}/manifest.yaml). Create one with: paramify manifest new <name>",
            json_out,
        )
    if len(choices) == 1:
        if not json_out:
            typer.echo(f"{style.dim('Manifest:')} {style.path(choices[0]['label'])}")
        return Path(choices[0]["path"]).resolve()
    labels = ", ".join(c["label"] for c in choices)
    if not _can_prompt(json_out):
        _fail(
            None,
            f"{len(choices)} manifests found and no terminal to choose on: "
            f"pass -f <path>. Discovered: {labels}",
            json_out,
        )

    typer.echo("Manifests in this workspace\n")
    width = max(len(c["label"]) for c in choices)
    for i, c in enumerate(choices, 1):
        label = style.name(c["label"].ljust(width))
        count = style.dim(f"{c['fetcher_count']:2d} fetchers")
        note = _manifest_choice_note(c)
        line = f"  {i:>3}. {label}  {count}"
        typer.echo(f"{line}  {style.dim(note)}" if note else line)
    typer.echo("")
    choice = typer.prompt("Select a manifest", type=int)
    if not 1 <= choice <= len(choices):
        _fail(None, f"Invalid selection: {choice} is outside 1-{len(choices)}", json_out)
    return Path(choices[choice - 1]["path"]).resolve()


def _parse_selection(raw: str, count: int) -> List[int]:
    """Parse "1,3,5", "1-3", "2 4", or "all" into zero-based indices.

    Raises ValueError on anything out of range so a typo can't silently target
    the wrong program.
    """
    text = raw.strip().lower()
    if text in ("all", "*"):
        return list(range(count))
    picked: List[int] = []
    for token in re.split(r"[,\s]+", text):
        if not token:
            continue
        lo_s, _, hi_s = token.partition("-")
        lo, hi = int(lo_s), int(hi_s or lo_s)
        if not 1 <= lo <= hi <= count:
            raise ValueError(f"{token!r} is outside 1-{count}")
        picked.extend(range(lo - 1, hi))
    ordered = list(dict.fromkeys(picked))  # de-dupe, keep the order typed
    if not ordered:
        raise ValueError("no programs selected")
    return ordered


@programs_app.command("list")
def programs_list(json_out: bool = typer.Option(False, "--json", help="Emit JSON")):
    """List the programs in the Paramify workspace (name + id)."""
    programs = _programs_or_exit(json_out)
    if json_out:
        typer.echo(json.dumps({"ok": True, "programs": programs}, indent=2))
        return
    if not programs:
        typer.echo("No programs found in this workspace.")
        return
    width = max(len(api.program_display_name(p)) for p in programs)
    typer.echo(f"{len(programs)} program(s):\n")
    for p in programs:
        short = f"  [{p['short_name']}]" if p["short_name"] else ""
        typer.echo(f"  {api.program_display_name(p):<{width}}  {p['id']}{short}")


@programs_app.command("target")
def programs_target(
    fetchers: Optional[List[str]] = typer.Argument(
        None, help="Fanout fetcher(s) to add targets to. Default: every manifest entry that takes a program."
    ),
    program: Optional[List[str]] = typer.Option(
        None, "--program", "-p", help="Program name or id (repeatable). Omit to choose interactively."
    ),
    all_programs: bool = typer.Option(False, "--all", help="Target every program in the workspace"),
    cert_uri: Optional[str] = typer.Option(
        None, "--cert-uri",
        help="Certification Package Overview URI for the workspace. Set once as category "
             "config; shown for confirmation on every interactive run.",
    ),
    report_from: Optional[str] = typer.Option(
        None, "--report-from",
        help="Report period start (ISO date, e.g. 2026-01-01). Set once as category "
             "config; shown for confirmation on every interactive run.",
    ),
    file: Optional[str] = typer.Option(
        None, "-f", "--file",
        help="Manifest to edit. A bare name resolves under manifests/. Omit to "
             "choose from the discovered manifests.",
    ),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """Select programs from the workspace and add them as manifest targets."""
    root = api.find_repo_root()
    # Discovered once and threaded through every api call below. Each of these
    # walks + schema-validates all ~125 fetcher.yaml files; the tree is immutable
    # for the life of the command, so one pass is enough.
    discovered = api.discover(root)
    path = _manifest_for_edit(root, file, json_out, discovered["fetchers"])
    m = _read_for_edit(path, json_out)

    uses = list(fetchers or [])
    if not uses:
        uses = api.program_target_fetchers(m, root, discovered["fetchers"])
        if not uses:
            _fail(
                path,
                "No manifest entry takes a program as a target. Add one first "
                "(e.g. paramify manifest add paramify_accepted_vulnerabilities), "
                "or name the fetcher explicitly.",
                json_out,
            )

    programs = _programs_or_exit(json_out)
    if not programs:
        _fail(path, "No programs found in this workspace.", json_out)

    # --- selection ---------------------------------------------------------- #
    selected: List[dict] = []
    if all_programs:
        selected = programs
    elif program:
        for selector in program:
            try:
                selected.append(api.resolve_program(programs, selector))
            except (LookupError, ValueError) as e:
                _fail(path, str(e), json_out)
        selected = list({p["id"]: p for p in selected}.values())
    else:
        if not _can_prompt(json_out):
            _fail(
                path,
                "No programs chosen and no terminal to prompt on: pass --program "
                "NAME|ID (repeatable) or --all.",
                json_out,
            )
        typer.echo(f"Programs in this workspace (targeting: {', '.join(uses)})\n")
        for i, p in enumerate(programs, 1):
            short = f"  [{p['short_name']}]" if p["short_name"] else ""
            typer.echo(f"  {i:>3}. {api.program_display_name(p)}{short}")
        typer.echo("")
        try:
            indices = _parse_selection(
                typer.prompt("Select programs (e.g. 1,3 or 1-3 or all)"), len(programs)
            )
        except ValueError as e:
            _fail(path, f"Invalid selection: {e}", json_out)
        selected = [programs[i] for i in indices]

    # --- shared config ------------------------------------------------------- #
    # Values that don't vary per program are written once to
    # platforms.<category>.config, where every fetcher in the category picks them
    # up. Interactively each one is shown on every run with the value in force as
    # the prompt default, because a re-run is also how you fix a wrong URI or roll
    # the report window forward — enter keeps what's there and writes nothing.
    # Nothing is asked when the flag supplied it (that's an override) or when
    # there's no terminal, where only a genuinely missing value is an error.
    fields = [
        (name, flag, prompt_text, is_date, supplied,
         api.shared_config_state(m, uses, name, root, **discovered))
        for name, flag, prompt_text, is_date, supplied in (
            ("cert_package_uri", "--cert-uri",
             "Certification Package Overview URI (used for every program)", False, cert_uri),
            ("report_from", "--report-from",
             "Report period start — ISO date, e.g. 2026-01-01 (used for every program)", True, report_from),
        )
    ]
    # The header promises "enter keeps it" only when something is actually stored
    # to keep — on a first run there is nothing to show and every prompt is bare.
    header = "\nShared config — one value for every program." + (
        " Enter keeps what's shown." if any(s["value"] for *_, s in fields) else ""
    )
    announced = False
    for field_name, flag, prompt_text, is_date, supplied, state in fields:
        if not state["categories"]:
            continue
        current = "" if state["conflict"] else str(state["value"] or "")
        value = (supplied or "").strip()
        if not value:
            if not _can_prompt(json_out):
                if state["missing"]:
                    _fail(
                        path,
                        f"{field_name} is not set for "
                        + ", ".join(f"platforms.{c}.config" for c in state["missing"])
                        + f". Pass {flag} <value>.",
                        json_out,
                    )
                continue
            if not announced:
                typer.echo(header)
                announced = True
            typer.echo(f"\n  {field_name}: {_config_origin(state)}")
            value = typer.prompt(prompt_text, default=current or None).strip()
            if not value:
                _fail(path, f"No {field_name} given; nothing written.", json_out)
        if is_date and not _is_iso_datish(value):
            # A date the fetcher can't parse yields an empty report window, which
            # silently drops every closed issue rather than failing — so reject it
            # here, where it's still a typo instead of a wrong report.
            _fail(
                path,
                f"{field_name}: {value!r} is not an ISO date or timestamp "
                "(e.g. 2026-01-01 or 2026-01-01T00:00:00Z).",
                json_out,
            )
        if value == current and not state["missing"] and not supplied:
            continue  # enter on a value already in force everywhere: leave it be
        for category in state["categories"]:
            api.set_platform_config(m, category, field_name, value)

    report = api.add_program_targets(m, uses, selected, fetchers=discovered["fetchers"])
    if not json_out:
        for rec in report["added"]:
            typer.echo(f"  + {rec['use']}  ->  {rec['program_name']} ({rec['program_id']})")
        for rec in report["skipped"]:
            typer.echo(f"  = {rec['use']}  ->  {rec['program_name']} ({rec['reason']})")
    _save_and_report(m, path, root, json_out, verb="Updated")


# --------------------------------------------------------------------------- #
# Assessments — pick an assessment by name, store its UUID
#
# The same gap the programs commands close, for issue reports: the intake
# endpoint takes an assessment UUID, and operators know their assessments by
# name. `select` writes the UUID into the manifest so nobody copies one by hand.
# --------------------------------------------------------------------------- #

def _assessments_or_exit(json_out: bool, assessment_type: Optional[str] = None) -> List[dict]:
    try:
        return api.list_assessments(assessment_type)
    except (RuntimeError, ValueError) as e:
        _fail(None, str(e), json_out)


def _assessment_line(a: dict) -> str:
    """One assessment as a single readable line. Two assessments often differ
    only by mechanism or frequency, so both are shown."""
    bits = [b for b in (a.get("type"), a.get("frequency"), a.get("mechanism_name")) if b]
    return f"{api.assessment_display_name(a)}" + (f"  ({', '.join(bits)})" if bits else "")


@assessments_app.command("list")
def assessments_list(
    assessment_type: Optional[str] = typer.Option(
        None, "--type", "-t",
        help="Only VULNERABILITY or only CONFIGURATION assessments.",
    ),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """List the assessments in the Paramify workspace (name + id)."""
    normalized = assessment_type.upper() if assessment_type else None
    assessments = _assessments_or_exit(json_out, normalized)
    if json_out:
        typer.echo(json.dumps({"ok": True, "assessments": assessments}, indent=2))
        return
    if not assessments:
        scope = f" of type {normalized}" if normalized else ""
        typer.echo(f"No assessments{scope} found in this workspace.")
        return
    width = max(len(api.assessment_display_name(a)) for a in assessments)
    typer.echo(f"{len(assessments)} assessment(s):\n")
    for a in assessments:
        bits = [b for b in (a.get("type"), a.get("frequency"), a.get("mechanism_name")) if b]
        note = f"  [{', '.join(bits)}]" if bits else ""
        typer.echo(
            f"  {api.assessment_display_name(a):<{width}}  {a['id']}{style.dim(note)}"
        )


@assessments_app.command("select")
def assessments_select(
    fetchers: Optional[List[str]] = typer.Argument(
        None,
        help="Issue-report fetcher(s) to point at an assessment. "
             "Default: every issue-report entry in the manifest.",
    ),
    assessment: Optional[str] = typer.Option(
        None, "--assessment", "-a",
        help="Assessment name or id. Omit to choose interactively.",
    ),
    file: Optional[str] = typer.Option(
        None, "-f", "--file",
        help="Manifest to edit. A bare name resolves under manifests/. Omit to "
             "choose from the discovered manifests.",
    ),
    close_cycle: Optional[str] = typer.Option(
        None, "--close-cycle",
        help="after_run: close the cycle after each complete run (one report per "
             "cycle). never: process only; close in Paramify or with `paramify "
             "issues close`. Omit to be asked.",
    ),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """Point issue-report fetchers at a Paramify assessment."""
    if close_cycle is not None and close_cycle not in CLOSE_CYCLE_VALUES:
        _fail(None, f"--close-cycle must be {' or '.join(CLOSE_CYCLE_VALUES)}", json_out)
    root = api.find_repo_root()
    discovered = api.discover(root)
    path = _manifest_for_edit(root, file, json_out, discovered["fetchers"])
    m = _read_for_edit(path, json_out)

    uses = list(fetchers or [])
    if not uses:
        uses = api.issue_report_fetchers(m, root, discovered["fetchers"])
        if not uses:
            _fail(
                path,
                "No issue-report fetcher in this manifest. Add one first "
                "(paramify manifest add <fetcher>), or name it explicitly.",
                json_out,
            )

    # Every named entry must be an issue report, or the assessment_id written
    # would sit in the manifest doing nothing — a silent no-op is worse than a
    # refusal here.
    not_issue_reports = [
        u for u in uses
        if (f := discovered["fetchers"].get(u)) is not None and not f.is_issue_report
    ]
    if not_issue_reports:
        _fail(
            path,
            f"not issue-report fetchers, so an assessment means nothing to them: "
            f"{', '.join(not_issue_reports)}",
            json_out,
        )
    unknown = [u for u in uses if u not in discovered["fetchers"]]
    if unknown:
        _fail(path, f"unknown fetcher(s): {', '.join(unknown)}", json_out)

    # Filter the list by what these fetchers can actually feed, so a CSPM report
    # is never offered a vulnerability assessment. Mixed kinds in one invocation
    # means no single filter applies, so nothing is filtered.
    types = {
        discovered["fetchers"][u].issue_report.assessment_type
        for u in uses if discovered["fetchers"][u].issue_report
    }
    type_filter = types.pop() if len(types) == 1 else None

    assessments = _assessments_or_exit(json_out, type_filter)
    if not assessments:
        scope = f" of type {type_filter}" if type_filter else ""
        _fail(path, f"No assessments{scope} found in this workspace.", json_out)

    if assessment:
        try:
            chosen = api.resolve_assessment(assessments, assessment)
        except (LookupError, ValueError) as e:
            _fail(path, str(e), json_out)
    elif len(assessments) == 1:
        chosen = assessments[0]
        if not json_out:
            typer.echo(f"{style.dim('Assessment:')} {_assessment_line(chosen)}")
    else:
        if not _can_prompt(json_out):
            _fail(
                path,
                "No assessment chosen and no terminal to prompt on: pass "
                "--assessment NAME|ID.",
                json_out,
            )
        scope = f" ({type_filter})" if type_filter else ""
        typer.echo(f"Assessments in this workspace{scope} (for: {', '.join(uses)})\n")
        for i, a in enumerate(assessments, 1):
            typer.echo(f"  {i:>3}. {_assessment_line(a)}")
        typer.echo("")
        choice = typer.prompt("Select an assessment", type=int)
        if not 1 <= choice <= len(assessments):
            _fail(
                path,
                f"Invalid selection: {choice} is outside 1-{len(assessments)}",
                json_out,
            )
        chosen = assessments[choice - 1]

    # The close policy is asked here, beside the assessment, because it is a fact
    # about how this customer fills that assessment's cycles. Not prompted when the
    # entries already carry one — re-pointing at a new assessment keeps it.
    view = api.effective_config(m, uses, root, discovered["fetchers"])
    unset = [
        u for u in uses
        if not next((d["value"] for d in view.get(u, []) if d["name"] == CLOSE_CYCLE_FIELD), None)
    ]
    if close_cycle is None and unset and _can_prompt(json_out):
        typer.echo(
            "\nHow is this assessment's cycle closed?\n"
            "  1. after_run  one report per cycle: close after each complete run\n"
            "  2. never      several files per cycle: close in Paramify or with "
            "`paramify issues close`\n"
            "Closing auto-closes open issues the cycle never saw.\n"
        )
        pick = typer.prompt("Select", type=int)
        if pick not in (1, 2):
            _fail(path, f"Invalid selection: {pick}", json_out)
        close_cycle = CLOSE_CYCLE_VALUES[pick - 1]

    for use in uses:
        api.set_assessment(m, use, chosen, close_cycle)
        if not json_out:
            policy = f"  close_cycle={close_cycle}" if close_cycle else ""
            typer.echo(
                f"  + {use}  ->  {api.assessment_display_name(chosen)} ({chosen['id']}){policy}"
            )
    _save_and_report(m, path, root, json_out, verb="Updated")


# --------------------------------------------------------------------------- #
# Capabilities — read the narrative a validator is supposed to prove
# --------------------------------------------------------------------------- #

def _capabilities_or_exit(json_out: bool) -> List[dict]:
    try:
        return api.list_capabilities()
    except RuntimeError as e:
        _fail(None, str(e), json_out)


def _capability_ref(c: dict) -> str:
    """The identifier to show beside the name. A workspace that has not
    renumbered its template capabilities serves referenceId as null, so the
    template id is the only one there is."""
    return c["reference_id"] or c["template_reference_id"] or ""


@capabilities_app.command("list")
def capabilities_list(
    family: Optional[str] = typer.Option(
        None, "--family", "-F", help="Only capabilities in this family (case-insensitive substring)"
    ),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """List the solution capabilities in the Paramify workspace."""
    capabilities = _capabilities_or_exit(json_out)
    if family:
        needle = family.lower()
        capabilities = [
            c for c in capabilities
            if needle in (c["family"] or "").lower() or needle in (c["subfamily"] or "").lower()
        ]
    if json_out:
        typer.echo(json.dumps({"ok": True, "capabilities": capabilities}, indent=2))
        return
    if not capabilities:
        scope = f" in family matching {family!r}" if family else ""
        typer.echo(f"No solution capabilities{scope} found in this workspace.")
        return
    width = max(len(api.capability_display_name(c)) for c in capabilities)
    n = len(capabilities)
    typer.echo(f"{n} {'capability' if n == 1 else 'capabilities'}:\n")
    for c in capabilities:
        ref = _capability_ref(c)
        written = len(api.capability_narratives(c))
        bits = [b for b in (ref, c["family"], c["implementation_status"]) if b]
        bits.append(f"{written} narrative{'' if written == 1 else 's'}")
        typer.echo(
            f"  {api.capability_display_name(c):<{width}}  "
            + style.dim(f"[{', '.join(bits)}]")
        )
    typer.echo(style.dim("\n  paramify capabilities show <name|id> — the narrative text"))


@capabilities_app.command("show")
def capabilities_show(
    capability: str = typer.Argument(..., help="Capability name, reference id, or UUID"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """Show one capability and the narratives it claims.

    The narrative is the sentence a validator has to substantiate, so this is
    the input to authoring one — not the fetcher's description, which says what
    was collected rather than what it is meant to prove.
    """
    capabilities = _capabilities_or_exit(json_out)
    try:
        chosen = api.resolve_capability(capabilities, capability)
    except (LookupError, ValueError) as e:
        _fail(None, str(e), json_out)
    if json_out:
        typer.echo(json.dumps({"ok": True, "capability": chosen}, indent=2))
        return

    typer.echo(style.head(api.capability_display_name(chosen)))
    ref = _capability_ref(chosen)
    for label, value in (
        ("reference", ref),
        ("id", chosen["id"]),
        ("family", " / ".join(b for b in (chosen["family"], chosen["subfamily"]) if b)),
        ("risk", " / ".join(b for b in (chosen["risk_family"], chosen["risk"]) if b)),
        ("component", chosen["main_component"]),
        ("status", chosen["implementation_status"]),
    ):
        if value:
            typer.echo(f"  {label:<10} {value}")

    written = api.capability_narratives(chosen)
    if not written:
        typer.echo(style.warn("\n  No narrative written on this capability yet."))
        typer.echo(style.dim("  There is no claim to validate against until one is."))
        return
    typer.echo("")
    for fn in written:
        header = " · ".join(b for b in (fn["type"], fn["name"]) if b)
        typer.echo(style.name(f"  {header}"))
        for line in textwrap.wrap(fn["narrative"], width=76) or [""]:
            typer.echo(f"    {line}")
        typer.echo("")


# --------------------------------------------------------------------------- #
# Artifacts — what is already attached in the workspace
#
# The mirror of `paramify upload`: read back what is on an evidence set,
# including artifacts this repo never produced. `paramify evidence <path>`
# stays the local-file reader.
# --------------------------------------------------------------------------- #

_PULL_DIR = "./evidence/pulled"


def _evidence_sets_or_exit(json_out: bool) -> List[dict]:
    try:
        return api.list_evidence_sets()
    except RuntimeError as e:
        _fail(None, str(e), json_out)


def _resolve_set_or_exit(sets: List[dict], selector: str, json_out: bool) -> dict:
    try:
        return api.resolve_evidence_set(sets, selector)
    except (LookupError, ValueError) as e:
        _fail(None, str(e), json_out)


def _artifacts_or_exit(evidence_set_id: str, json_out: bool) -> List[dict]:
    try:
        return api.list_artifacts(evidence_set_id)
    except RuntimeError as e:
        _fail(None, str(e), json_out)


def _artifact_line(a: dict) -> str:
    """One artifact's headline. Validator verdicts are deliberately NOT folded in
    here: a set under active authoring carries four or five, and crammed onto one
    line they are the least readable part of the output."""
    bits = [b for b in (a["file_type"], (a["created_at"] or "")[:10], a["created_by"]) if b]
    label = a["title"] or a["file_name"] or a["id"]
    return f"{label}  " + style.dim(f"[{', '.join(bits)}]" if bits else "")


@artifacts_app.command("list")
def artifacts_list(
    evidence_set: Optional[str] = typer.Argument(
        None, help="Evidence set reference id, name, or UUID. Omit to list every set."
    ),
    with_artifacts: bool = typer.Option(
        False, "--with-artifacts", "-w",
        help="Only sets that have at least one artifact (most of a workspace is empty)",
    ),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """List an evidence set's artifacts, or every evidence set with its count.

    With no argument this is the picker: which sets have anything attached at
    all. With one, it is that set's artifacts, newest first.
    """
    sets = _evidence_sets_or_exit(json_out)

    if evidence_set is None:
        total = len(sets)
        if with_artifacts:
            sets = [e for e in sets if e["artifact_count"]]
        if json_out:
            typer.echo(json.dumps({"ok": True, "evidence_sets": sets}, indent=2))
            return
        if not sets:
            scope = " with artifacts" if with_artifacts else ""
            typer.echo(f"No evidence sets{scope} found in this workspace.")
            return
        width = max(len(api.evidence_set_display_name(e)) for e in sets)
        scope = f" of {total} have artifacts" if with_artifacts else ""
        typer.echo(f"{len(sets)} evidence set(s){scope}:\n")
        for e in sets:
            n = e["artifact_count"]
            note = f"{n} artifact{'' if n == 1 else 's'}" if n else "empty"
            name = e["name"] if e["name"] and e["name"] != e["reference_id"] else ""
            typer.echo(
                f"  {api.evidence_set_display_name(e):<{width}}  "
                + style.dim(f"[{note}]")
                + (f"  {name}" if name else "")
            )
        hint = "  paramify artifacts list <set> — the artifacts on one set"
        if not with_artifacts and total and len(sets) == total:
            hint += "\n  -w — only the sets that have any"
        typer.echo(style.dim("\n" + hint))
        return

    chosen = _resolve_set_or_exit(sets, evidence_set, json_out)
    artifacts = _artifacts_or_exit(chosen["id"], json_out)
    if json_out:
        typer.echo(json.dumps(
            {"ok": True, "evidence_set": chosen, "artifacts": artifacts}, indent=2
        ))
        return
    label = api.evidence_set_display_name(chosen)
    if not artifacts:
        typer.echo(f"{label} has no artifacts attached.")
        return
    typer.echo(f"{label} — {len(artifacts)} artifact(s), newest first:\n")
    for a in artifacts:
        typer.echo(f"  {_artifact_line(a)}")
        typer.echo(style.dim(f"    {a['id']}"))
        for v in a["validators"]:
            if v["result"]:
                typer.echo(f"    {style.verdict(v['result'] == 'PASS', v['result']):<6} {v['name']}")


@artifacts_app.command("pull")
def artifacts_pull(
    evidence_set: str = typer.Argument(..., help="Evidence set reference id, name, or UUID"),
    artifact: Optional[str] = typer.Option(
        None, "--artifact", "-a", help="Artifact UUID (default: the newest on the set)"
    ),
    out: str = typer.Option(
        _PULL_DIR, "-o", "--out",
        help=f"Directory to write into (default {_PULL_DIR}, gitignored)",
    ),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """Download one artifact from an evidence set to a local file.

    Writes under ./evidence/ — gitignored, and outside the run-* tree so a
    pulled artifact is never mistaken for a local run. What lands is real
    workspace evidence: it carries account ids and resource names, so it stays
    out of commits and out of validator case files.
    """
    sets = _evidence_sets_or_exit(json_out)
    chosen = _resolve_set_or_exit(sets, evidence_set, json_out)
    artifacts = _artifacts_or_exit(chosen["id"], json_out)
    if not artifacts:
        _fail(None, f"{api.evidence_set_display_name(chosen)} has no artifacts to pull", json_out)

    if artifact:
        match = next((a for a in artifacts if a["id"] == artifact), None)
        if match is None:
            _fail(None, f"no artifact {artifact!r} on {api.evidence_set_display_name(chosen)}", json_out)
    else:
        match = artifacts[0]  # list_artifacts sorts newest first

    try:
        result = api.pull_artifact(chosen, match, out)
    except (RuntimeError, ValueError) as e:
        _fail(None, str(e), json_out)

    if json_out:
        typer.echo(json.dumps({"ok": True, **result}, indent=2))
        return

    base_url, _ = paramify_auth.resolve_base_url()
    where = paramify_auth.describe_base_url(base_url)
    kb = max(1, result["bytes"] // 1024)
    typer.echo(
        f"{style.ok('Pulled')} {result['evidence_set']} artifact "
        f"{style.dim(result['artifact_id'])} from {where}"
    )
    typer.echo(f"  {style.path(result['path'])}  ({kb} KB, {result['file_type'] or 'unknown type'})")
    if result["enveloped"]:
        typer.echo(style.dim("  enveloped fetcher evidence — a regex validator can be authored against it"))
    else:
        missing = result.get("missing_envelope_keys") or []
        why = f" (missing {', '.join(missing)})" if missing else ""
        typer.echo(style.warn(
            f"  not an enveloped fetcher artifact{why} — a regex validator authored "
            "here would run against a shape this repo does not produce"
        ))


# --------------------------------------------------------------------------- #
# Issues — send raw issue reports into assessment pipelines
# --------------------------------------------------------------------------- #

@issues_app.command("upload")
def issues_upload_cmd(
    run_dir: Optional[str] = typer.Argument(
        None, help="Run directory to upload (default: the newest run that collected issue reports)"
    ),
    output_dir: Optional[str] = typer.Option(
        None, "-o", "--output-dir",
        help="Base dir to find the run in (default: the -f manifest's output_dir, else ./evidence)",
    ),
    file: Optional[str] = typer.Option(
        None, "-f", "--file", help="Only runs this manifest produced",
    ),
    config: Optional[str] = typer.Option(None, "--config", help="Uploader config YAML"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Resolve and report what would upload; no API calls"),
    force: bool = typer.Option(
        False, "--force",
        help="Re-send and re-process reports already in this run's _intake_log.json",
    ),
    no_wait: bool = typer.Option(
        False, "--no-wait", help="Queue processing and exit without waiting for the job",
    ),
    wait_timeout: Optional[float] = typer.Option(
        None, "--wait-timeout", help="Seconds to wait for each job (default 900)",
    ),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON summary"),
):
    """Send a run's issue reports into their assessments' Paramify pipelines.

    Per assessment: upload every report, then one process call over exactly
    those files, then wait for the job. The cycle is closed in the same call only
    when the assessment's close_cycle is after_run and every target in the run
    succeeded — closing auto-closes open issues the cycle never saw.

    The counterpart to `paramify upload`, which handles evidence. A run
    containing both kinds needs both commands.
    """
    _upload_stage(
        run_dir=run_dir,
        output_dir=output_dir,
        config=config,
        dry_run=dry_run,
        json_out=json_out,
        preflight_fn=api.issues_upload_preflight,
        upload_fn=api.issues_upload_run,
        noun="report",
        log_name="_intake_log.json",
        upload_kwargs={"force": force, "wait": not no_wait, "wait_timeout": wait_timeout},
        kind="issue_report",
        manifest=file,
    )


@issues_app.command("jobs")
def issues_jobs_cmd(
    assessment: Optional[str] = typer.Option(
        None, "--assessment", "-a", help="Only this assessment's jobs (id)"
    ),
    status: Optional[str] = typer.Option(
        None, "--status", help="Only jobs in this status (QUEUED, IN_PROGRESS, COMPLETED, FAILED, CANCELLED)"
    ),
    limit: int = typer.Option(20, "--limit", help="How many jobs, newest first"),
    retry: Optional[str] = typer.Option(None, "--retry", help="Retry this failed job"),
    cancel: Optional[str] = typer.Option(
        None, "--cancel",
        help="Cancel this job — and every unfinished job queued behind it on the assessment",
    ),
    config: Optional[str] = typer.Option(None, "--config", help="Uploader config YAML"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """List pipeline jobs, or retry / cancel one.

    A failed job blocks every job queued behind it on the same assessment until
    it is retried or cancelled. Neither happens automatically: which is right
    depends on why it failed.
    """
    root = api.find_repo_root()
    config_path = Path(config).resolve() if config else None
    if retry and cancel:
        _fail(None, "pass --retry or --cancel, not both", json_out)
    try:
        if retry or cancel:
            job_id, action = (retry, "retry") if retry else (cancel or "", "cancel")
            job = api.issues_job_action(root, job_id, action, config_path)
            if json_out:
                typer.echo(json.dumps({"ok": True, "job": job}, indent=2))
            else:
                typer.echo(f"{action}: {_job_line(job)}")
            raise typer.Exit(0)
        jobs = api.issues_jobs(
            root, config_path, assessment_id=assessment, status=status, limit=limit
        )
    except typer.Exit:
        raise
    except Exception as e:  # noqa: BLE001 — surface API errors to CLI users
        _fail(None, str(e), json_out)
    if json_out:
        typer.echo(json.dumps({"ok": True, "jobs": jobs}, indent=2))
        return
    if not jobs:
        typer.echo("No pipeline jobs found.")
        return
    for job in jobs:
        typer.echo(
            f"{style.dim((job.get('created_at') or '')[:19])}  {job.get('type') or '?':<13} "
            f"{style.env(job.get('assessment_id') or '')}\n    {_job_line(job)}"
        )


@issues_app.command("close")
def issues_close_cmd(
    assessment: str = typer.Argument(..., help="Assessment (pipeline) id whose current cycle to close"),
    yes: bool = typer.Option(False, "--yes", "-y", help="Do not ask for confirmation"),
    no_wait: bool = typer.Option(False, "--no-wait", help="Queue the close and exit"),
    config: Optional[str] = typer.Option(None, "--config", help="Uploader config YAML"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON"),
):
    """Close an assessment's current cycle.

    For assessments filled by several runs (close_cycle: never), once the last
    file has been processed. Closing auto-closes every open issue the cycle never
    saw, and the pipeline's next upload opens a new cycle.
    """
    root = api.find_repo_root()
    config_path = Path(config).resolve() if config else None
    if not yes:
        if not _can_prompt(json_out):
            _fail(None, "closing a cycle needs confirmation: pass --yes", json_out)
        typer.echo(
            f"Close the current cycle of assessment {assessment}?\n"
            "Every open issue the cycle never saw will be auto-closed as resolved."
        )
        if not typer.confirm("Close it", default=False):
            raise typer.Exit(1)
    try:
        job = api.issues_close(root, assessment, config_path, wait=not no_wait)
    except Exception as e:  # noqa: BLE001
        _fail(None, str(e), json_out)
    ok = no_wait or job.get("status") == "COMPLETED"
    if json_out:
        typer.echo(json.dumps({"ok": ok, "job": job}, indent=2))
    else:
        typer.echo(_job_line(job))
    raise typer.Exit(0 if ok else 1)


app.command("update")(update_cmd)


if __name__ == "__main__":
    app()
