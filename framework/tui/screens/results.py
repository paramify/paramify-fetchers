"""Results: the evidence past runs collected, and the validators that read it."""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import Vertical
from textual.widgets import ContentSwitcher

from framework.tui.components.views import VIEW_BINDINGS, Views
from framework.tui.screens.evidence import EvidencePage
from framework.tui.screens.validators import ValidatorsPage


class ResultsPage(Views, Vertical):
    VIEWS = {"evidence-page": "Evidence", "validators-page": "Validators [$warning]beta[/]"}
    HINTS = [Views.VIEW_HINT]
    BINDINGS = VIEW_BINDINGS

    def compose(self) -> ComposeResult:
        yield from self.compose_strip()
        with ContentSwitcher(initial="evidence-page", id=self.switcher_id):
            yield EvidencePage(id="evidence-page")
            yield ValidatorsPage(id="validators-page")

    def view_shown(self, focus: bool) -> None:
        if focus:
            self.focus_default()

    def focus_default(self) -> None:
        self.query_one(f"#{self.view}").focus_default()
