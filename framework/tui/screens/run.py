"""Run: what is ready to run, then how it went, then sending it to Paramify.

One list, like Set up: enter does what the line says. Before a run it holds the tools and what each still needs;
after one it holds every result, grouped by tool with the failures first. run_state.py turns events into lines and
run_result.py is the card behind one result. There is no stop: api.run has no way to cancel, only each fetcher's own
time limit.
"""

from __future__ import annotations

import time
from copy import deepcopy
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence

from rich.text import Text
from textual import on, work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical
from textual.message import Message
from textual.widgets import OptionList, Static

from framework import api
from framework.paramify_auth import UPLOAD_TOKEN_ENV
from framework.tool_setup import ToolView
from framework.tui import palette
from framework.tui.components import brand
from framework.tui.components.rows import TOP, Row, RowList, action
from framework.tui.modals import ConfirmModal, PreviewModal
from framework.tui.screens.paramify import ParamifyPage
from framework.tui.screens.results import ResultsPage
from framework.tui.screens.run_result import AGAIN, EVIDENCE, SETUP, ResultCard
from framework.tui.screens.run_state import (
    FAILED,
    READY,
    REPORTS,
    RUN,
    RunState,
    split,
    start_rows,
    tool_row,
)
from framework.tui.words import plural


class RunEvent(Message):
    """Carries one api.run() event dict from the worker thread to the UI thread."""

    def __init__(self, ev: dict) -> None:
        self.ev = ev
        super().__init__()


class RunPage(Vertical):
    HINTS = [("↑↓", "move"), ("enter", "open")]

    BINDINGS = [Binding("ctrl+r", "run_manifest", "Run"), Binding("l", "log", "Show the whole log")]

    class Leave(Message):
        """Go to another tab and do something there. The workspace owns the tabs."""

        def __init__(self, tab: str, then: Optional[Callable] = None) -> None:
            self.tab, self.then = tab, then
            super().__init__()

    def compose(self) -> ComposeResult:
        yield Static("", id="run-banner")
        yield RowList(id="run-rows")
        yield Static("", id="run-help")

    def on_mount(self) -> None:
        self.state = RunState()
        self._rows: Dict[str, Row] = {}
        self._refused: List[str] = []  # what a run was last refused for, until that changes
        self._ran = None  # the manifest whose results these are
        self._followed: Optional[str] = None  # the line the cursor was put on during a run
        self._motion = self.set_interval(1 / 15, self._move, pause=True)

    @property
    def _list(self) -> RowList:
        return self.query_one("#run-rows", RowList)

    @property
    def _setup(self):
        return self.screen.query_one("#setup-page")

    def _views(self) -> List[ToolView]:
        """The tools as Set up shows them, read again: .env or the shell may have changed."""
        self._setup.rebuild()
        return [v for v in self._setup.views if v.entries]

    def focus_default(self) -> None:
        if not self.state.running:
            self.draw()
        self._list.focus()

    def reset_state(self) -> None:
        """Forget the results, for another manifest. A run in flight keeps its page until it ends."""
        if not self.state.running:
            self.state = RunState()
            self._banner(Text(""))

    # -- drawing ------------------------------------------------------------- #

    def draw(self, keep: Optional[str] = None) -> None:
        views = [] if self.state.running else self._views()
        if self.state.results:
            rows = self.state.rows(views)
            self._banner(self.state.summary())
        elif views:
            rows = [*start_rows(views), *(tool_row(v) for v in views)]
            ready, blocked = split(views)
            if not blocked:
                self._banner(Text("Ready to run", style=palette.OK))
            else:
                said = f"{len(ready)} of {plural(len(ready) + len(blocked), 'fetcher')} ready"
                self._banner(Text(self._refusal(views) if blocked == self._refused else said, style=palette.WARN))
        else:
            rows = [action("setup", "Pick what to collect on the Set up tab")]
            self._banner(Text("Nothing to run yet"))
        self._rows = {r.id: r for r in rows}
        self._list.show(rows, keep=keep)

    def _move(self) -> None:
        """Redraw only the lines that move, and stop once none does."""
        lines = self.state.moving(time.monotonic())
        for id_, text in lines.items():
            if id_ in self._rows:
                self._list.replace_option_prompt(id_, text)
        if not lines and not self.state.running:
            self._motion.pause()

    def _banner(self, text: Text) -> None:
        self.query_one("#run-banner", Static).update(text)

    @on(OptionList.OptionHighlighted, "#run-rows")
    def _help(self) -> None:
        row = self._rows.get(self._list.current or "")
        self.query_one("#run-help", Static).update(Text(row.help if row else ""))

    # -- what enter does ------------------------------------------------------ #

    @on(OptionList.OptionSelected, "#run-rows")
    def _open(self, event: OptionList.OptionSelected) -> None:
        kind, _, rest = (event.option_id or "").partition(":")
        if kind == RUN:
            self.action_run_manifest()
        elif kind == READY:
            self.run_ready()
        elif kind == FAILED:
            self.run_failed_again()
        elif kind == "upload":
            self._upload(self.state.folders[int(rest)].dir)
        elif kind == REPORTS:
            self.post_message(self.Leave("tab-paramify", lambda: self.screen.query_one(ParamifyPage).show_view("pipelines-page")))
        elif kind == "result":
            self._open_result(rest)
        else:  # a tool, or the line that says there is none
            self.post_message(self.Leave("tab-setup", (lambda: self._setup.open_tool(rest)) if rest else None))

    def _open_result(self, key: str) -> None:
        r = self.state.results[key]
        d = (self.app.found.get("fetchers") or {}).get(r.use)

        def done(chosen: Optional[str]) -> None:
            if chosen == AGAIN:
                self._start_run([key], again=True)
            elif chosen == SETUP:
                refused = r.why is not None and r.why.kind in ("auth_failed", "missing_credentials")
                self.post_message(self.Leave("tab-setup", lambda: self._setup.open_tool(r.category, key, sign_in=refused)))
            elif chosen == EVIDENCE:
                self.post_message(self.Leave("tab-results", lambda: self.screen.query_one(ResultsPage).show_view("evidence-page")))

        self.app.push_screen(ResultCard(r, getattr(d, "description", "") or "", self.app.root_path,
                                        can_run=not self.state.running), done)

    def action_log(self) -> None:
        lines = [f"{r.use}: {line}" for r in self.state.results.values() for line in r.log]
        if self.state.note:
            lines.insert(0, self.state.note)
        self.app.push_screen(PreviewModal("\n".join(lines) or "Nothing has run yet.", title="Log of the last run"))

    def _upload(self, run_dir: str) -> None:
        """Send one run. Without a token, ask for it and carry on."""
        def go() -> None:
            self.post_message(self.Leave("tab-paramify", lambda: self.screen.query_one("#paramify-page").upload(run_dir)))

        if UPLOAD_TOKEN_ENV in api.value_sources(self.app.root_path, [UPLOAD_TOKEN_ENV]):
            go()
        else:
            self._setup.ask_credential(UPLOAD_TOKEN_ENV, go)

    def uploaded(self, run_dir: str) -> None:
        for f in self.state.folders:
            f.uploaded = f.uploaded or f.dir == run_dir

    # -- running --------------------------------------------------------------- #

    def action_run_manifest(self) -> None:
        """Run everything. With something missing it doesn't start: it says what, with the cursor on what can run."""
        if self.state.running:
            self.notify("A run is already in progress.")
            return
        if self.app.manifest is None or self.app.root_path is None:
            return
        views = self._views()
        self._refused = split(views)[1]
        if self._refused:
            self.state = RunState()
            self.draw(keep=TOP)
            return
        api.refresh_env(self.app.root_path)  # a ${env:} reference reads .env, as the run does
        errors = api.validate(self.app.manifest, self.app.root_path)
        if errors:
            shown = "\n".join(f"• {e}" for e in errors[:4])
            self.app.push_screen(
                ConfirmModal(f"The manifest has {plural(len(errors), 'problem')}:\n{shown}\n\nRun anyway?"),
                lambda ok: self._start_run() if ok else None)
        elif not views and not (self.app.manifest.get("run") or {}).get("fetchers"):
            self.draw(keep=TOP)
        else:
            self._start_run()

    @staticmethod
    def _refusal(views: Sequence[ToolView]) -> str:
        stuck = [v for v in views if any(e.blocked for e in v.entries)]
        needs = "; ".join(f"{v.title} needs {', '.join(v.needs[:2])}" for v in stuck[:2])
        return f"Didn't start: {needs}" + (f"; and {plural(len(stuck) - 2, 'more tool')}" if len(stuck) > 2 else "")

    def run_ready(self) -> None:
        self._start_run(split(self._views())[0])

    def run_failed_again(self) -> None:
        self._start_run([r.key for r in self.state.bad], again=True)

    def _start_run(self, only: Optional[Sequence[str]] = None, again: bool = False) -> None:
        """Run all of the manifest, or the entries `only`. `again` keeps the other results on screen."""
        if self.state.running:  # a second enter, before the first run has drawn anything
            return
        if not again:
            self.state = RunState(self._views())
            self._ran = self.app.manifest_path
        # A bare name would mean every entry of that fetcher; these are exact.
        only = only and [k if "#" in k else f"{k}#0" for k in only]
        self.state.running, self._followed = True, None
        self._banner(Text("Starting…", style=palette.WARN))
        # A copy: the worker is on another thread, and Set up can change the manifest during the run.
        self._run_worker(deepcopy(self.app.manifest), self.app.root_path, self.app.manifest_path, only)

    @work(thread=True, exclusive=True)
    def _run_worker(self, manifest: dict, root, manifest_path=None, only: Optional[Sequence[str]] = None) -> None:
        try:
            api.run(manifest, root, on_event=lambda ev: self.post_message(RunEvent(ev)),
                    manifest_path=manifest_path, only=only)
        except Exception as exc:  # e.g. schema-invalid manifest -> ValueError
            self.post_message(RunEvent({"event": "_run_failed", "error": str(exc)}))

    def on_run_event(self, message: RunEvent) -> None:
        self._handle_event(message.ev)

    def _handle_event(self, ev: dict) -> None:
        if not self.state.apply(ev):
            return
        if brand.moves(self.app):
            self._motion.resume()
        if self.state.running:
            # The cursor goes along with the run until the user moves it.
            now = f"result:{self.state.current}" if self.state.current else None
            follow = now if now and self._followed in (None, self._list.current) else None
            self.draw(keep=follow)
            self._followed = follow or self._followed
            return
        if self._ran != self.app.manifest_path:
            # Its lines would run or upload against the manifest that is open now.
            self.notify(f"The run of {Path(self._ran).name if self._ran else 'the other manifest'} ended: "
                        f"{self.state.summary()}. Open it to see the results.", timeout=12)
            self.reset_state()
            self.draw(keep=TOP)
            return
        bad = self.state.bad
        self.draw(keep=f"result:{bad[0].key}" if bad else TOP)
        if self.state.note and not self.state.results:
            self._banner(self.state.summary())
