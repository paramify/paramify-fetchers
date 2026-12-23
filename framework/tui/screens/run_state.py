"""What the Run tab knows: api.run's events turned into one Result per fetcher entry, and into lines.

No widget and no writes, so it is tested with events alone.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from rich.text import Text

from framework.issue_reports import ISSUE_REPORTS_DIR
from framework.run_failures import Diagnosis, classify
from framework.tool_setup import ToolView, fetcher_label
from framework.tui import palette
from framework.tui.components import brand
from framework.tui.components.rows import NAME, Row, action, cells, dot, heading
from framework.tui.words import plural

RUN, READY, FAILED, REPORTS = "run", "ready", "failed", "reports"  # the ids of the lines that do something
WIDEST = 40  # columns the names may take before what came of them
BAD = ("failed", "partial", "timeout", "error", "skipped")
_MARK = {"ok": ("✓", palette.OK), "queued": ("·", palette.MUTED), "running": ("●", palette.WARN),
         "skipped": ("⊘", palette.WARN)}


@dataclass
class Result:
    key: str
    use: str
    tool: str = "Other"  # the tool's title
    category: str = ""
    status: str = "queued"
    targets: int = 1
    ok: int = 0
    fail: int = 0
    files: List[str] = field(default_factory=list)
    secs: float = 0
    passed_at: Optional[float] = None  # when it passed, on the monotonic clock
    failures: List[Tuple[Optional[dict], str, Optional[str], int]] = field(default_factory=list)
    log: List[str] = field(default_factory=list)

    @property
    def name(self) -> str:
        return fetcher_label(self.key, self.category) if self.category else self.key

    @property
    def why(self) -> Optional[Diagnosis]:
        """The first failure explained. For several targets the rest usually repeat it, and the card lists them all."""
        if self.status not in BAD or not self.failures:
            return None
        target, error, code, exit_code = self.failures[0]
        return classify(error, code, tool=self.tool if self.category else "The service", target=target,
                        exit_code=exit_code)

    def short(self) -> str:
        """The second cell: what came of it."""
        if self.status == "queued":
            return "waiting"
        if self.status == "running":
            return f"{self.ok + self.fail} of {self.targets} targets" if self.targets > 1 else "running…"
        if self.status == "ok":
            files = plural(len(self.files), "file") if self.files else "no files"
            return f"{plural(self.targets, 'target')}, {files}" if self.targets > 1 else files
        d = self.why
        said = "" if d is None else (d.what if d.kind != "unknown" else self.failures[0][1] or "failed, with no reason")
        if self.targets > 1:
            return f"{self.fail} of {self.targets} targets failed. {said}"
        return f"Skipped: {said}" if self.status == "skipped" else said


@dataclass
class RunFolder:
    dir: str
    collected: int = 0  # entries that left evidence in it
    uploaded: bool = False


class RunState:
    """The results on screen. Running some of them again replaces those and keeps the rest."""

    def __init__(self, views: Sequence[ToolView] = ()) -> None:
        self.results: Dict[str, Result] = {}
        self.folders: List[RunFolder] = []
        self.running = False
        self.note = ""  # about the run itself: a code stamp that couldn't be read, or why it stopped
        self.stopped = False  # it ended before its last fetcher
        self.reports = 0
        self._tools = {e.key: (v.title, v.category) for v in views for e in v.entries}

    # -- events ------------------------------------------------------------- #

    def _result(self, ev: Mapping[str, Any]) -> Result:
        key = ev.get("entry") or ev.get("fetcher") or "?"
        if key not in self.results:
            title, category = self._tools.get(key, ("Other", ""))
            self.results[key] = Result(key, ev.get("fetcher") or key, title, category)
        return self.results[key]

    def apply(self, ev: Mapping[str, Any]) -> bool:
        """Take one api.run event. False when nothing on the list changed (a log line)."""
        kind = ev.get("event")
        if kind == "run_start":
            self.running, self.stopped, self.note = True, False, ev.get("code_note") or ""
            self.folders.append(RunFolder(ev.get("run_dir") or ""))
            for key, use in zip(ev.get("entries") or ev["fetchers"], ev["fetchers"]):
                self.results.pop(key, None)
                self._result({"entry": key, "fetcher": use})
            return True
        if kind in ("run_complete", "_run_failed"):
            self.running = False
            self.reports += ev.get("issue_reports") or 0
            if kind == "_run_failed":
                self.stopped, self.note = True, ev.get("error") or "no reason given"
                for r in self.results.values():
                    if r.status in ("queued", "running"):
                        r.status = "skipped"
                        r.failures.append((None, "the run stopped before it", None, 1))
            return True
        if kind not in ("fetcher_start", "log_line", "fetcher_note", "fetcher_result", "fetcher_skip", "fetcher_error"):
            return False
        r = self._result(ev)
        if kind == "fetcher_start":
            r.status, r.targets = "running", ev.get("targets") or 1
        elif kind == "log_line":
            r.log.append(ev.get("line") or "")
            return False
        elif kind == "fetcher_note":
            r.log.append(f"Note: {ev.get('note')}")
            return False
        elif kind in ("fetcher_skip", "fetcher_error"):
            r.status = "skipped" if kind == "fetcher_skip" else "error"
            r.failures.append((None, ev.get("reason") or ev.get("error") or "", None, 1))
        else:
            self._finished(r, ev)
        return True

    def _finished(self, r: Result, ev: Mapping[str, Any]) -> None:
        code = ev.get("exit_code", 1)
        r.secs += ev.get("duration_sec") or 0
        if code == 0:
            r.ok += 1
            new = [str(f) for f in ev.get("outputs") or []]
            if any(not f.startswith(f"{ISSUE_REPORTS_DIR}/") for f in new) and self.folders and not any(
                    not f.startswith(f"{ISSUE_REPORTS_DIR}/") for f in r.files):
                self.folders[-1].collected += 1
            r.files += new
        else:
            r.fail += 1
            r.failures.append((ev.get("target"), ev.get("error") or "", ev.get("error_code"), code))
        if r.ok + r.fail >= r.targets:
            r.passed_at = None if r.fail else time.monotonic()
            r.status = ("ok" if not r.fail else "partial" if r.ok else "timeout" if code == 124 else "failed")

    # -- what it adds up to --------------------------------------------------- #

    @property
    def bad(self) -> List[Result]:
        return [r for r in self.results.values() if r.status in BAD]

    @property
    def current(self) -> Optional[str]:
        """The entry running now."""
        return next((r.key for r in self.results.values() if r.status == "running"), None)

    def summary(self) -> Text:
        results = list(self.results.values())
        if self.running:
            done = sum(r.status not in ("queued", "running") for r in results)
            return Text(f"Running: {done} of {len(results)} done", style=palette.WARN)
        good = len(results) - len(self.bad)
        if self.stopped and not good:
            return Text(f"✗ The run stopped: {self.note}", style=palette.FAIL)
        if self.bad:
            return Text(f"✗ Run finished: {good} collected, {len(self.bad)} failed", style=palette.FAIL)
        return Text(f"✓ Run complete: {good} collected", style=palette.OK)

    # -- lines ---------------------------------------------------------------- #

    def rows(self, views: Sequence[ToolView]) -> List[Row]:
        out: List[Row] = []
        if not self.running:
            if self.bad:
                n = len(self.bad)
                out.append(action(FAILED, f"▶ Run the {n} that failed again" if n > 1 else "▶ Run the failed one again",
                                  "Everything else stays as it is."))
            for i, f in enumerate(self.folders):
                if f.collected:
                    what = plural(f.collected, "result")
                    where = f"In {f.dir}."
                    out.append(Row(f"upload:{i}", Text(f"  ✓ Uploaded {what}", style=palette.MUTED_LIGHT), where)
                               if f.uploaded else action(f"upload:{i}", f"↑ Upload {what} to Paramify",
                                                         f"Shows what it will send first. {where}"))
            if self.reports:
                out.append(action(REPORTS, f"↑ Send {plural(self.reports, 'scan report')} to Paramify",
                                  "Scan reports go through Scan reports on the Paramify tab."))
            out += start_rows(views, again=True)
        width = self._width()
        tools: Dict[str, List[Result]] = {}
        for r in self.results.values():
            tools.setdefault(r.tool, []).append(r)
        ordered = sorted(tools.items(), key=lambda t: self.running or not any(r.status in BAD for r in t[1]))
        for title, results in ordered:
            out.append(self._tool(title, results))
            if not self.running:
                results = sorted(results, key=lambda r: r.status not in BAD)
            out += [self._row(r, width) for r in results]
        if not self.running:
            waiting = [v for v in views if any(e.blocked and e.key not in self.results for e in v.entries)]
            if waiting:
                out += [heading("Not run"), *(tool_row(v) for v in waiting)]
        return out

    @staticmethod
    def _tool(title: str, results: Sequence[Result]) -> Row:
        """A tool's name over its fetchers, with how far it is."""
        done = [(r.ok + r.fail) / r.targets if r.status == "running" else float(r.status != "queued") for r in results]
        bad = sum(r.status in BAD for r in results)
        note = brand.bar(sum(done) / len(results), bad / len(results))
        note.append(f"  {sum(r.status == 'ok' for r in results)} of {len(results)}", style=palette.MUTED_LIGHT)
        return Row(f"h:{title}", cells(title, note, style=palette.HEADING, mark=Text(), width=NAME), heading=True)

    def moving(self, now: float) -> Dict[str, Text]:
        """The lines that look different from one moment to the next, by id: what runs, and what just passed."""
        out, width = {}, self._width()
        for r in self.results.values():
            if r.status == "running":
                name = brand.shimmer(r.name, now)
            elif r.passed_at is not None:
                lit = 1 - (now - r.passed_at) / brand.FLASH
                name = Text(r.name, style=brand.blend(palette.FG, palette.FLASH, lit))
                if lit <= 0:
                    r.passed_at = None  # drawn plain, for the last time
            else:
                continue
            row = self._row(r, width)
            start = row.text.plain.index(r.name)
            out[row.id] = Text.assemble(row.text[:start], name, row.text[start + len(r.name):], no_wrap=True,
                                        overflow="ellipsis")
        return out

    def _width(self) -> int:
        return min(max((len(r.name) for r in self.results.values()), default=0) + 2, WIDEST)

    def _row(self, r: Result, width: int) -> Row:
        mark, style = _MARK.get(r.status, ("✗", palette.FAIL))
        d = r.why
        help_ = f"{d.what} {d.fix}" if d is not None and d.kind != "unknown" else r.short()
        return Row(f"result:{r.key}", cells(r.name, r.short(), mark=Text(f"{mark} ", style=style), width=width), help_)


# -- before a run ------------------------------------------------------------- #


def split(views: Sequence[ToolView]) -> Tuple[List[str], List[str]]:
    """The entry keys that can run, and those that would fail."""
    entries = [e for v in views for e in v.entries]
    return [e.key for e in entries if not e.blocked], [e.key for e in entries if e.blocked]


def start_rows(views: Sequence[ToolView], again: bool = False) -> List[Row]:
    ready, blocked = split(views)
    if not ready and not blocked:
        return []
    if not blocked:
        return [action(RUN, f"▶ Run everything{' again' if again else ''} ({plural(len(ready), 'fetcher')})")]
    if not ready:
        return []
    return [action(READY, f"▶ Run what's ready{' again' if again else ''} ({len(ready)} of {plural(len(ready) + len(blocked), 'fetcher')})",
                   "Leaves out the ones that still need something.")]


def tool_row(view: ToolView) -> Row:
    stuck = sum(e.blocked for e in view.entries)
    if not stuck:
        return Row(f"tool:{view.category}", cells(view.title, plural(len(view.entries), "fetcher"), mark=dot(True)),
                   "Enter opens it on the Set up tab.")
    needs = Text(f"Needs {', '.join(view.needs)}" if view.needs else "Not ready", style=palette.WARN)
    return Row(f"tool:{view.category}", cells(view.title, needs, mark=dot(False)),
               f"Enter goes to what's missing on the Set up tab. {plural(stuck, 'fetcher')} can't run without it.")


