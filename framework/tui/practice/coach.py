"""The panel that says what to do next in a practice run.

It keeps no progress of its own: the current step is the first one the screens don't show as done, so it is right
after an undo and when someone goes their own way.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Callable, List, Optional

from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical
from textual.widgets import Static

from framework.tui import palette
from framework.tui.practice import SET_UP_MINE
from framework.tui.screens.paramify import ParamifyPage
from framework.tui.screens.run import RunPage
from framework.tui.screens.run_state import RunState, split
from framework.tui.screens.setup.page import SetupPage
from framework.tui.screens.workspace import WorkspaceScreen

TOOL, TOKEN = "okta", "OKTA_API_TOKEN"
PICKS = ["okta_phishing_resistant_mfa", "okta_least_privilege"]


@dataclass(frozen=True)
class Step:
    title: str
    text: Callable[[], str]
    done: Callable[[], bool]
    do: Callable[[], None]


class Coach(Vertical):
    DEFAULT_CSS = """
    Coach { height: auto; margin: 0 1; padding: 0 1; border: round $primary; border-title-color: $foreground;
            border-title-style: bold; border-subtitle-color: $text-muted; }
    Coach > Static { height: auto; min-height: 2; }
    """

    def __init__(self) -> None:
        super().__init__(id="coach")
        self.finished = False
        self._refused, self._runs = "", 0  # the token the last run failed with, and how many runs there were
        self.steps: List[Step] = [
            Step("Add a tool", lambda: "This company uses Okta. Press a, and Okta is ticked already because Paramify "
                                       "lists it. Press enter to add it.",
                 lambda: bool(self._setup.placed), lambda: self._setup.open_tool(TOOL)),
            Step("Pick what to collect", lambda: "Each line is a fetcher: a small script that collects one piece of "
                                                 "evidence. Tick one with space.",
                 lambda: any(v.entries for v in self._setup.views), self._pick),
            Step("Save a credential", self._credential_text,
                 lambda: bool(split(self._setup.views)[0]), lambda: self._save("practice-token-1")),
            Step("Run", lambda: "Running. Each fetcher shows its result as it finishes." if self._state.running
                 else "Everything it needs is there. Press ctrl+r to collect the evidence.",
                 lambda: bool(self._state.folders) and not (self._state.running and len(self._state.folders) == 1),
                 self._run),
            Step("Fix a failure", self._failure_text,
                 lambda: not self._state.running and not self._state.bad, self._fix),
            Step("Send the scripts", lambda: "It worked. An assessor also wants to see how evidence was collected, so each "
                                             "script goes next to its evidence. On the Paramify tab (4), press s, then y.",
                 lambda: self._paramify_has(lambda r: r["script"] == "in_sync"),
                 lambda: self._on_paramify(ParamifyPage.action_sync_scripts)),
            Step("Add the validators", lambda: "A validator is a rule, such as \"every account has MFA\". Paramify checks each "
                                               "file as it arrives, so they go in first. Press v, then y.",
                 lambda: self._paramify_has(lambda r: all(v["paired"] for v in r["validators"])),
                 lambda: self._on_paramify(ParamifyPage.action_sync_validators)),
            Step("Upload to Paramify", lambda: "Now the evidence. On the Paramify tab (4), press u. It shows what goes "
                                               "where. Press y to send it.",
                 lambda: any(f.uploaded for f in self._state.folders), self._upload),
        ]

    def compose(self) -> ComposeResult:
        yield Static("", markup=False)

    def on_mount(self) -> None:
        self.refresh_step()
        self.set_interval(0.2, self.refresh_step)

    # -- what the screens show ------------------------------------------------ #

    @property
    def _setup(self) -> SetupPage:
        return self.screen.query_one(SetupPage)

    @property
    def _run_page(self) -> RunPage:
        return self.screen.query_one(RunPage)

    @property
    def _paramify(self) -> ParamifyPage:
        return self.screen.query_one(ParamifyPage)

    @property
    def _state(self) -> RunState:
        return self._run_page.state

    @property
    def step(self) -> Optional[Step]:
        """The current step, or None at the end. Uploading once ends it, whatever is run after that."""
        now = None if self.finished else next((s for s in self.steps if not s.done()), None)
        self.finished = now is None
        return now

    def refresh_step(self) -> None:
        if not self.is_attached or not self.screen.query(RunPage) or not hasattr(self._run_page, "state"):
            return
        if self._state.bad and not self._state.running and len(self._state.folders) != self._runs:
            self._refused, self._runs = os.environ.get(TOKEN, ""), len(self._state.folders)
        step = self.step
        if step is None:
            title, keys = "That's the whole loop", "g set up mine · q leave"
            text = self._ending()
        else:
            title = f"{self.steps.index(step) + 1} of {len(self.steps)} · {step.title}"
            keys, text = "g do it for me · q leave", step.text()
        self.border_title, self.border_subtitle = title, keys
        self.query_one(Static).update(text)

    def _paramify_has(self, what: Callable[[dict], bool]) -> bool:
        rows = self._paramify.rows
        return bool(rows) and all(what(r) for r in rows)

    # -- what to say ------------------------------------------------------------ #

    def _ending(self) -> str:
        found = ("\"1 failing\" is on purpose: an account has no MFA. That is a finding to fix in Okta, not a failed run. "
                 if self._paramify.failing else "")
        return f"{found}Yours works the same way. Press g to set it up; the practice data is deleted."

    def _credential_text(self) -> str:
        view = next((v for v in self._setup.views if v.entries), None)
        if view is None or view.category == TOOL:
            return ("Tick more if you like. They all need a token: press enter on API token (↑) and type anything. It goes to "
                    "a practice .env, never to yours.")
        return f"{view.title} still needs: {', '.join(view.needs)}. Press enter on that line and type anything."

    def _failure_text(self) -> str:
        if self._state.running:
            return "Running again. What worked before stays as it is."
        if os.environ.get(TOKEN, "") == self._refused:
            return ("Okta refused the token, as it does when one has expired. Press enter on a red line, then on Change its "
                    "settings, then on API token. Type a different one and press y to replace it.")
        return "The new token is saved. On the Run tab (2), press enter on ▶ to run what failed again."

    # -- doing it for them -------------------------------------------------------- #

    def do_step(self) -> None:
        if self.step is not None and not self._state.running:
            self.step.do()
            self.refresh_step()

    def _pick(self) -> None:
        self._setup.open_tool(TOOL)
        self._setup.add(PICKS)

    def _save(self, value: str) -> None:
        self._setup.open_tool(TOOL)
        self._setup.add(PICKS)
        self._setup.save_value(TOKEN, value, replace=True)
        self._setup.rebuild()

    def _go(self, tab: str, then: Callable[[], None]) -> None:
        self._run_page.post_message(RunPage.Leave(tab, then))

    def _run(self) -> None:
        self._go("tab-run", self._run_page.run_ready)

    def _fix(self) -> None:
        self._setup.save_value(TOKEN, "practice-token-2", replace=True)
        self._go("tab-run", self._run_page.run_failed_again)

    def _on_paramify(self, action: Callable[[ParamifyPage], None]) -> None:
        """Go to the tab, and act once it has read the workspace."""
        def when_read() -> None:
            if self._paramify.rows:
                action(self._paramify)
            else:
                self.set_timer(0.2, when_read)

        self._go("tab-paramify", when_read)

    def _upload(self) -> None:
        newest = next(f for f in reversed(self._state.folders) if f.collected)
        self._go("tab-paramify", lambda: self._paramify.upload(newest.dir))


class PracticeScreen(WorkspaceScreen):
    """The workspace with the coach under its header."""

    DEFAULT_CSS = "PracticeScreen #app-header-crumb { visibility: hidden; }"  # there is one manifest, and it is not theirs

    BINDINGS = [Binding("g", "coach", "Do this step for me")]

    def compose(self) -> ComposeResult:
        parts = iter(super().compose())
        yield next(parts)
        yield Coach()
        yield from parts

    def on_mount(self) -> None:
        self.query_one("#app-header-left", Static).update(Text.assemble(
            ("◆ ", palette.LOGO), (" PRACTICE ", palette.PARAMIFY_PILL), (" made-up data, nothing leaves your computer", palette.MUTED)))

    def action_coach(self) -> None:
        coach = self.query_one(Coach)
        if coach.finished:
            self.app.exit(return_code=SET_UP_MINE)
        else:
            coach.do_step()
