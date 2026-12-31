"""Run a whole manifest: which entry runs when, what the caller is told, what the run dir holds.

run_manifest is the only way in; api.run calls it. The executor runs one entry. This
module puts the entries in order (one after another, or one category beside another),
and records each one's outcome: envelopes, issue-report records, events and
_run_metadata.json.
"""

import json
import secrets
import shutil
import threading
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import datetime, timezone
from functools import partial
from pathlib import Path
from typing import (
    Any,
    Callable,
    Dict,
    List,
    Mapping,
    NamedTuple,
    Optional,
    Sequence,
)

from framework.clock import utc_now
from framework.code_stamp import CodeStamp
from framework.code_stamp import stamp as code_stamp
from framework.contract import (
    Fetcher,
    InvocationResult,
    Manifest,
    ManifestEntry,
    PlatformSpec,
    platform_for,
)
from framework.envelope import wrap_outputs
from framework.issue_reports import (
    ISSUE_REPORTS_DIR,
    assessment_for,
    record_failed_entry,
    record_skipped,
)
from framework.issue_reports import record_outputs as record_issue_reports
from framework.runner import dependency_graph, executor, manifest_loader
from framework.runner.scan_destinations import (
    entry_assessment,
    scans_run,
    skipped_scans,
)
from framework.targets import target_collisions

_STDERR_TAIL_CHARS = 4000

#: Delivers one event: now, or once the entries before this one are done.
Send = Callable[[Callable[[], None]], None]


def run_manifest(
    manifest: Manifest,
    root: Path,
    fetchers: Mapping[str, Fetcher],
    platforms: Mapping[str, PlatformSpec],
    *,
    on_event: Optional[Callable[[dict], None]] = None,
    manifest_id: Optional[str] = None,
    only: Optional[Sequence[str]] = None,
) -> dict:
    """Run the manifest's entries into a new run directory and return the summary api.run documents.

    `manifest_id` names the manifest in the run metadata. `only` is api.run's; it raises
    ValueError before a run directory is made when a name matches nothing.
    """
    only = list(only) if only is not None else None
    selected = manifest.entries if only is None else manifest_loader.select_only_entries(
        manifest.entries, only, fetchers)
    run = _ManifestRun(manifest, root, fetchers, platforms, selected, on_event)
    run.announce(only)
    started_at = utc_now()
    run.run_entries()
    return run.close(started_at, manifest_id, only)


class _Outcome(NamedTuple):
    """How one entry ended: `results`, or the `error` that stopped it before any invocation."""
    results: List[InvocationResult]
    error: Optional[Exception]
    assessment: Optional[Dict[str, Any]]


class _ManifestRun:
    """One run and what it has recorded so far.

    `finish` and `skip` write the record. They are called on the run's own thread, in
    manifest order, also when entries run at once.
    """

    def __init__(self, manifest: Manifest, root: Path, fetchers: Mapping[str, Fetcher],
                 platforms: Mapping[str, PlatformSpec], selected: Sequence[ManifestEntry],
                 on_event: Optional[Callable[[dict], None]]) -> None:
        self.manifest = manifest
        self.fetchers = fetchers
        self.platforms = platforms
        self._on_event = on_event
        # Keyed off the full manifest, so a partial run still names `foo#1` the same way a full run would.
        self.keys = {id(e): k for e, k in zip(manifest.entries, manifest_loader.entry_keys(manifest.entries))}
        # The whole manifest's: no entry may read a secret of one that --only left out.
        self.secret_vars = executor.secret_env_vars(fetchers.values(), platforms.values(), manifest.entries)

        # The suffix keeps two runs started in the same second apart.
        self.run_id = f"{datetime.now(timezone.utc):%Y-%m-%dT%H-%M-%SZ}-{secrets.token_hex(2)}"
        self.run_dir = manifest.output_dir.resolve() / f"run-{self.run_id}"
        self.run_dir.mkdir(parents=True, exist_ok=False)
        # Read once per run: every envelope and sidecar record of the run carries the same stamp.
        self.code = code_stamp(root)

        # Two phases: every fetcher in manifest order, then every comparator.
        self.entries = dependency_graph.order(selected, fetchers)
        self._problems = dependency_graph.problems(fetchers)
        self._collisions = target_collisions([(self.key(e), e) for e in self.entries], fetchers, self.secret_vars)

        self.ok = True
        self.results: List[InvocationResult] = []
        # Entries that end with no invocation, and notes that must not be silent.
        # The summary carries them, so a caller that reads no events still sees them.
        self.skipped: List[dict] = []
        self.setup_errors: List[dict] = []
        self.notes: List[dict] = []
        # What each fetcher collected, for the comparators that read it.
        self._collected: Dict[str, List[dict]] = {}

    def key(self, entry: ManifestEntry) -> str:
        """Two entries can use one fetcher; the key (`x`, `x#1`) tells them apart."""
        return self.keys[id(entry)]

    def emit(self, event: dict) -> None:
        if self._on_event is not None:
            self._on_event(event)

    def announce(self, only: Optional[Sequence[str]]) -> None:
        event = {
            "event": "run_start",
            "run_id": self.run_id,
            "run_dir": str(self.run_dir),
            "fetchers": [e.use for e in self.entries],
            "entry_keys": [self.key(e) for e in self.entries],
            "code": self.code.fields(),
            **({"code_note": self.code.note} if self.code.note else {}),
        }
        if only is not None:
            event["only"] = only
        self.emit(event)

    def run_entries(self) -> None:
        if self.manifest.concurrent_categories <= 1:
            self._run_in_order(self.entries)
            return
        # Comparators read what the fetchers wrote, so they still run last, in order.
        comparators = [e for e in self.entries if e.use in self.fetchers and self.fetchers[e.use].is_comparator]
        reads = {id(e) for e in comparators}
        _CategoryLanes(self, [e for e in self.entries if id(e) not in reads]).run()
        self._run_in_order(comparators)

    def _run_in_order(self, batch: Sequence[ManifestEntry]) -> None:
        for entry in batch:
            if not self.skip(entry):
                self.finish(entry, self.execute(entry, self.run_dir, _now), _now)

    # -- one entry ---------------------------------------------------------- #

    def skip_reason(self, entry: ManifestEntry) -> Optional[str]:
        return "not discovered" if entry.use not in self.fetchers else self._problems.get(entry.use)

    def skip(self, entry: ManifestEntry) -> bool:
        """Record an entry that can't run. False when it can."""
        reason = self.skip_reason(entry)
        if not reason:
            return False
        key = self.key(entry)
        self.emit({"event": "fetcher_skip", "fetcher": entry.use, "entry_key": key, "reason": reason})
        self.skipped.append({"entry_key": key, "fetcher": entry.use, "reason": reason})
        self.ok = False
        return True

    def execute(self, entry: ManifestEntry, out_dir: Path, send: Send,
                running: Optional[executor._Running] = None) -> _Outcome:
        """Start one entry and run it into out_dir. Records nothing but its notes: finish does that.

        Every event goes through `send`, which calls what it is given now or,
        for an entry running alongside an earlier one, once the earlier one is done.
        """
        fetcher, key = self.fetchers[entry.use], self.key(entry)
        spec, platform_cfg = platform_for(fetcher, self.platforms), platform_for(fetcher, self.manifest.platforms)
        # An ambient run (supports_targets, no targets[]) is a single invocation.
        n_targets = len(entry.targets) if (fetcher.supports_targets and entry.targets) else 1
        start_event = {
            "event": "fetcher_start",
            "fetcher": entry.use,
            "entry_key": key,
            "targets": n_targets,
            "fanout": fetcher.supports_targets,
        }
        if fetcher.is_comparator:
            start_event["depends_on"] = list(fetcher.depends_on)
        send(partial(self.emit, start_event))

        def on_line(line: str) -> None:
            send(partial(self.emit, {"event": "log_line", "fetcher": entry.use, "entry_key": key, "line": line}))

        # Its own event, not a log_line: consumers drop log_line by default, and
        # a dropped credential has to reach the operator.
        def on_note(note: str) -> None:
            def deliver() -> None:
                self.emit({"event": "fetcher_note", "fetcher": entry.use, "entry_key": key, "note": note})
                self.notes.append({"entry_key": key, "fetcher": entry.use, "note": note})
            send(deliver)

        inputs_index = self._inputs_index(fetcher) if fetcher.is_comparator else None
        assessment = entry_assessment(fetcher, entry, spec, platform_cfg, self.secret_vars)
        try:
            results = executor.run_entry(
                fetcher,
                entry,
                out_dir,
                spec,
                platform_cfg,
                on_line=on_line,
                on_note=on_note,
                inputs_index=inputs_index,
                secret_vars=self.secret_vars,
                entry_key=key,
                running=running,
                refused={i: why for (k, i), why in self._collisions.items() if k == key},
            )
        except (RuntimeError, ValueError) as e:
            return _Outcome([], e, assessment)
        return _Outcome(results, None, assessment)

    def finish(self, entry: ManifestEntry, outcome: _Outcome, send: Send) -> None:
        """Record one entry's outcome, once its files are in the run dir: envelopes, sidecars, result events.

        Only the events go through `send`, so the files are written without
        holding up other categories' log lines.
        """
        if outcome.error is not None:
            self._finish_setup_failure(entry, str(outcome.error), outcome.assessment, send)
            return
        fetcher, results = self.fetchers[entry.use], outcome.results
        self._collected.setdefault(entry.use, []).extend(_input_record(r) for r in results)
        if fetcher.is_comparator:
            for r in results:
                r.inputs = self._metadata_inputs(fetcher)
        # Exactly one of these applies: an issue report is never enveloped
        # (wrap_outputs returns early on kind), and only an issue report gets
        # a sidecar record.
        _wrap_results(results, fetcher, self.run_id, self.run_dir, self.code)
        for r in results:
            if fetcher.is_issue_report:
                record_issue_reports(r, fetcher, self.run_id, self.run_dir,
                                     assessment_for(r.target, outcome.assessment), self.code)
            if r.exit_code != 0:
                self.ok = False
            send(partial(self.emit, {
                "event": "fetcher_result",
                "fetcher": entry.use,
                "entry_key": self.key(entry),
                "exit_code": r.exit_code,
                "duration_sec": r.duration_sec,
                "target": r.target,
                "outputs": r.outputs,
                **_failure(r),
            }))
        self.results.extend(results)

    def _finish_setup_failure(self, entry: ManifestEntry, error: str, assessment: Optional[Dict[str, Any]],
                              send: Send) -> None:
        fetcher, key = self.fetchers[entry.use], self.key(entry)
        send(partial(self.emit, {"event": "fetcher_error", "fetcher": entry.use, "entry_key": key, "error": error}))
        self.setup_errors.append({"entry_key": key, "fetcher": entry.use, "error": error})
        self.ok = False
        self._collected.setdefault(entry.use, []).append(_setup_failure_record(error))
        if fetcher.is_issue_report:
            # No invocation ran, so nothing else records it — and a cycle
            # must not close on a run this entry was part of.
            record_failed_entry(fetcher, self.run_id, self.run_dir, error, assessment)

    # -- what a comparator reads -------------------------------------------- #

    def _inputs_index(self, fetcher: Fetcher) -> dict:
        """The $COMPARATOR_INPUTS index: each input's invocations and the paths of their files."""
        in_manifest = {e.use for e in self.entries}
        return {
            "run_id": self.run_id,
            "run_dir": str(self.run_dir),
            "inputs": {
                dep: {
                    "in_manifest": dep in in_manifest,
                    "invocations": [
                        {**{k: v for k, v in rec.items() if k != "outputs"},
                         "files": [str(self.run_dir / name) for name in rec["outputs"]]}
                        for rec in self._collected.get(dep, [])
                    ],
                }
                for dep in fetcher.depends_on
            },
        }

    def _metadata_inputs(self, fetcher: Fetcher) -> List[dict]:
        """`metadata.inputs`: one row per input file, or one per input that has none."""
        rows: List[dict] = []
        for dep in fetcher.depends_on:
            records = self._collected.get(dep)
            if not records:
                rows.append({"fetcher_name": dep, "target": None, "run_id": None,
                             "collected_at": None, "status": "missing", "file": None})
                continue
            for rec in records:
                for name in rec["outputs"] or [None]:
                    rows.append({"fetcher_name": dep, "target": rec["target"], "run_id": self.run_id,
                                 "collected_at": rec["collected_at"], "status": rec["status"],
                                 "file": name})
        return rows

    # -- the end of the run ------------------------------------------------- #

    def close(self, started_at: str, manifest_id: Optional[str], only: Optional[Sequence[str]]) -> dict:
        """Write _run_metadata.json, send run_complete and return the summary."""
        record_skipped(self.run_dir,
                       skipped_scans(self.manifest.entries, self.keys, self.entries, self.skip_reason, self.fetchers,
                                     self.platforms, self.manifest.platforms, self.secret_vars),
                       scans_run(self.results, self.setup_errors, self.fetchers))
        completed_at = utc_now()
        invocations = [_invocation_record(r) for r in self.results]
        metadata: Dict[str, Any] = {
            "run_id": self.run_id,
            "manifest": manifest_id,
            "started_at": started_at,
            "completed_at": completed_at,
            "invocations": invocations,
            # With the reason when it is unknown; this file is never uploaded.
            "code": self.code.record(),
            # The upload reads `every` as the frequency of each set no entry or upload.yaml sets.
            "schedule": dict(self.manifest.schedule),
            "paramify": {
                self.key(e): {"use": e.use, **manifest_loader.resolved_paramify(
                    self.manifest, e, pipeline=e.use in self.fetchers and self.fetchers[e.use].is_pipeline)}
                for e in self.entries
            },
        }
        if only is not None:
            metadata["only"] = only
        metadata_path = self.run_dir / "_run_metadata.json"
        metadata_path.write_text(json.dumps(metadata, indent=2, default=str))

        summary = {
            "run_id": self.run_id,
            "run_dir": str(self.run_dir),
            "metadata_path": str(metadata_path),
            "ok": self.ok,
            "started_at": started_at,
            "completed_at": completed_at,
            "invocations": invocations,
            "skipped": self.skipped,
            "setup_errors": self.setup_errors,
            "notes": self.notes,
            # Issue reports go to a different endpoint, so a run that collected any is
            # not finished after `paramify upload`. Counted here so every front-end can
            # say so without re-reading the run dir.
            "issue_reports": sum(
                1 for r in self.results for name in r.outputs
                if name.startswith(f"{ISSUE_REPORTS_DIR}/")
            ),
        }
        self.emit({"event": "run_complete", **summary})
        return summary


class _CategoryLanes:
    """Runs each category's entries one after another, and up to
    run.concurrent_categories categories at once. Categories start in the
    order they first appear in the manifest, each as a worker frees up.

    Each entry writes to its own staging dir. Its events are held until
    every entry before it in the manifest is done, then its files are moved
    into the run dir, so the run dir, events, notes and _run_metadata.json
    come out as a run in manifest order leaves them. The entry at the head
    of that order streams its events live.
    """

    def __init__(self, run: _ManifestRun, batch: Sequence[ManifestEntry]) -> None:
        self._run = run
        self._batch = batch
        self._gate = _OrderedSends()
        self._group = executor._Running()
        self._stop = threading.Event()
        self._futures: Dict[int, "Future[_Outcome]"] = {i: Future() for i in range(len(batch))}
        self._stages: Dict[int, Path] = {}

    def run(self) -> None:
        lanes: Dict[str, List[int]] = {}
        for i, entry in enumerate(self._batch):
            if not self._run.skip_reason(entry):
                lanes.setdefault(self._run.fetchers[entry.use].category or "", []).append(i)
        workers = max(1, min(self._run.manifest.concurrent_categories, len(lanes)))
        try:
            # A worker never waits on the run's thread (held events are buffered,
            # not blocked on), so capping the workers cannot deadlock the in-order
            # merge. The pool starts lanes in the order they are submitted.
            with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="paramify-run") as pool:
                for indexes in lanes.values():
                    pool.submit(self._run_lane, indexes)
                try:
                    self._finish_in_order()
                except BaseException:
                    # Ctrl-C, a SIGTERM turned into SystemExit, or a runner bug: start
                    # no more entries and stop every fetcher still running in any
                    # category. Leaving the pool then waits for the lanes, whose
                    # fetchers are now killed.
                    self._stop.set()
                    pool.shutdown(wait=False, cancel_futures=True)
                    self._group.stop()
                    raise
        finally:
            for stage in self._stages.values():
                shutil.rmtree(stage, ignore_errors=True)

    def _run_lane(self, indexes: Sequence[int]) -> None:
        """One category, on a worker thread."""
        for i in indexes:
            future = self._futures[i]
            if self._stop.is_set():
                future.cancel()
                continue
            try:
                self._stages[i] = executor.entry_staging_dir(self._run.run_dir, i)
                future.set_result(self._run.execute(self._batch[i], self._stages[i],
                                                    partial(self._gate.send, i), self._group))
            except BaseException as e:  # noqa: BLE001 — re-raised on the run's thread, in order
                future.set_exception(e)

    def _finish_in_order(self) -> None:
        for i, entry in enumerate(self._batch):
            self._gate.advance(i)
            if self._run.skip(entry):
                continue
            outcome = self._futures[i].result()
            if outcome.error is None:
                executor.merge_staged_entry(outcome.results, self._stages[i], self._run.run_dir)
            self._run.finish(entry, outcome, partial(self._gate.send, i))


class _OrderedSends:
    """Deliver each entry's events in manifest order while entries run at once.

    The entry at the head of the order delivers as it goes; a later one's are
    held until it becomes the head. Delivery happens under one lock, so the
    event callback is never called from two threads at once.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._head: Optional[int] = None
        self._held: Dict[int, List[Callable[[], None]]] = {}

    def send(self, index: int, fn: Callable[[], None]) -> None:
        with self._lock:
            if index == self._head:
                fn()
            else:
                self._held.setdefault(index, []).append(fn)

    def advance(self, index: int) -> None:
        with self._lock:
            self._head = index
            for fn in self._held.pop(index, []):
                fn()


def _now(fn: Callable[[], None]) -> None:
    fn()


def _last_line(text: Optional[str]) -> str:
    """Last non-blank line of `text`, or ''."""
    for line in reversed((text or "").splitlines()):
        if line.strip():
            return line.strip()
    return ""


def _failure(r: InvocationResult) -> Dict[str, str]:
    """Why an invocation failed, as its event and its metadata record give it: what the fetcher
    reported via $FETCHER_STATUS_FILE, else the last line it wrote to stderr. {} for a success."""
    if r.exit_code == 0:
        return {}
    reason = r.error or _last_line(r.stderr)
    return {**({"error": reason} if reason else {}), **({"error_code": r.error_code} if r.error_code else {})}


def _invocation_record(r: InvocationResult) -> dict:
    """One invocation in _run_metadata.json and the summary."""
    record: Dict[str, Any] = {
        "fetcher_name": r.fetcher_name,
        "fetcher_version": r.fetcher_version,
        "target": r.target,
        "started_at": r.started_at,
        "completed_at": r.completed_at,
        "duration_sec": r.duration_sec,
        "exit_code": r.exit_code,
        "outputs": r.outputs,
    }
    if r.exit_code != 0 and r.stderr:
        record["stderr_tail"] = r.stderr[-_STDERR_TAIL_CHARS:]
    record.update(_failure(r))
    if r.inputs is not None:
        record["inputs"] = r.inputs
    if r.overwritten:
        record["overwritten"] = r.overwritten
    record["entry_key"] = r.entry_key
    return record


def _input_record(r: InvocationResult) -> dict:
    """What a comparator is told about one invocation of its input; from the result, never the payload."""
    failed = r.exit_code != 0
    return {
        "target": r.target,
        "status": "failed" if failed else "success",
        "exit_code": r.exit_code,
        "error": _failure(r).get("error"),
        "error_code": r.error_code if failed else None,
        "collected_at": r.completed_at,
        "outputs": [o for o in r.outputs if o.endswith(".json")],
    }


def _setup_failure_record(error: str) -> dict:
    """The same, for an input that failed before any invocation."""
    return {
        "target": None, "status": "failed", "exit_code": None, "error": error,
        "error_code": "runner_setup_failed", "collected_at": None, "outputs": [],
    }


def _wrap_results(results, fetcher, run_id: str, run_dir: Path, code: Optional[CodeStamp] = None) -> None:
    """Envelope the outputs of one entry's invocations, all targets at once.

    Every target of an entry runs before any is wrapped. So when a later target
    wrote over an earlier target's file, the earlier result still names it, and
    wrapping it would label the later target's data with the earlier target and
    status. Such a file is left raw; the later invocation already failed for it.
    """
    skip = frozenset(name for r in results for name in r.overwritten)
    for r in results:
        wrap_outputs(r, fetcher, run_id, run_dir, skip=skip, code=code)
