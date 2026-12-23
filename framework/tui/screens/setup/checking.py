"""Checking which of a tool's fetchers have something to read, for the Set up page (api.check_tool).

It takes about a minute, so it runs in the background and the page stays usable. A tool with nothing ticked gets
what applies ticked; one the user has already chosen for only gets the offer. Nothing is ever unticked.
"""

from __future__ import annotations

from time import monotonic
from typing import Dict, List, Optional

from rich.text import Text
from textual import work
from textual.widgets import Static

from framework import api
from framework.in_use import NOTHING, Verdict
from framework.run_failures import classify
from framework.tool_setup import shared_fields
from framework.tui import palette
from framework.tui.modals import FormModal
from framework.tui.screens.setup import rows as R
from framework.tui.words import plural


class ToolCheck:
    """Mixin for SetupPage."""

    def _forget_checks(self) -> None:
        self._found: Dict[str, Dict[str, Verdict]] = {}
        self._suggests: Dict[str, List[str]] = {}
        self._checking: Dict[str, float] = {}  # category: when it started

    def _suggested(self, category: str) -> List[str]:
        """The fetchers the last check says to tick that aren't."""
        view = self._views.get(category)
        have = {e.use for e in view.entries} if view else set()
        return [n for n in self._suggests.get(category, []) if n not in have]

    def _check_status(self) -> Text:
        seconds = int(monotonic() - self._checking[self._place])
        return Text(f"Checking what you use in {self._title(self._place)}: {seconds}s, takes about a minute", style=palette.INFO)

    def _tick_clock(self) -> None:
        if self._place in self._checking and self._fetcher is None:
            self.query_one("#setup-status", Static).update(self._check_status())

    def check(self) -> None:
        """Check the accounts the tool reads. One that has none yet is asked which login to use."""
        category = self._place
        if category in self._checking:
            return
        targets = self._shared.get(category) or []
        fetchers = self._categories[category]["fetchers"]
        asked = {f["name"] for f in api.discovery_of(self._categories[category])["target_schema"]}
        fields = [f for f in shared_fields([f for f in fetchers if f["kind"] != "discovery"])[0] if f["name"] in asked]
        if targets or not fields:
            self._start_check(category, targets)
            return

        def done(result: Optional[dict]) -> None:
            if result is None:
                return
            target = {k: v for k, v in (result.get("values") or {}).items() if v not in (None, "")}
            # Kept as the tool's own, so what gets ticked reads the same account.
            self._shared[category] = [target] if target else []
            self._start_check(category, self._shared[category])

        title = self._title(category)
        self.app.push_screen(FormModal(f"Which {title} account?", {"values": [R.single_field(f, None) for f in fields]},
                                       subtitle=f"Leave both blank to use the {title} login you have now.", save_label="Check"), done)

    def _start_check(self, category: str, targets: List[dict]) -> None:
        self._checking[category] = monotonic()
        self._draw_page()
        self._run_check(category, targets, self._path)

    @work(thread=True, group="tool-check")
    def _run_check(self, category: str, targets: List[dict], path) -> None:
        try:
            out, problem = api.check_tool(self._manifest, category, self.app.root_path, targets,
                                          list(self._categories.values())), ""
        except Exception as exc:  # anything a login, a CLI or a network can do
            said = classify(str(exc), tool=self._title(category), target=targets[0] if targets else None)
            out, problem = None, str(exc) if said.kind == "unknown" else f"{said.what} {said.fix}"
        self.app.call_from_thread(self._checked, category, path, out, problem)

    def _checked(self, category: str, path, out: Optional[dict], problem: str) -> None:
        if path != self._path:
            return  # another manifest is open now
        self._checking.pop(category, None)
        if category not in self._views and category not in self._new:
            return  # the tool was removed meanwhile
        title = self._title(category)
        if out is None:
            self.notify(problem, title=f"Couldn't check {title}", severity="error", timeout=15)
            self._draw_page()
            return
        self._found[category], self._suggests[category] = out["fetchers"], out["suggested"]
        nothing = sum(v.state == NOTHING for v in out["fetchers"].values())
        said = f"{plural(nothing, 'fetcher')} would find nothing in this account."
        if category not in self._views and (names := self._suggested(category)):
            self._add(names, category)
            said = f"Ticked {plural(len(names), 'fetcher')}. {said}"
        else:
            self._draw_page()
        if category == self._place and self._fetcher is None:
            self._list.show(list(self._rows.values()), keep=self._first_need() or "check")
        self.notify(said, title=f"Checked {title}")
