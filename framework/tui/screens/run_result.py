"""One result of a run: what happened, the likely fix, and what to do next. Enter on a line of the Run tab opens it."""

from __future__ import annotations

from typing import List, Optional, Tuple

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Label, OptionList, Static
from textual.widgets.option_list import Option

from framework import ask_claude
from framework.tui import palette
from framework.tui.components.claude import AskClaude
from framework.tui.components.rows import target_text
from framework.tui.modals import PreviewModal
from framework.tui.screens.run_state import Result
from framework.tui.words import plural

AGAIN, SETUP, EVIDENCE = "again", "setup", "evidence"  # what the page does with the answer
_ASK, _LOG = "ask", "log"  # done here


class ResultCard(AskClaude, ModalScreen[Optional[str]]):
    """Returns AGAIN, SETUP or EVIDENCE, or None when closed."""

    BINDINGS = [Binding("escape", "close", "Close")]
    CLAUDE_PANEL, CLAUDE_SCROLL = "#result-claude", "#result-body"
    NOT_INSTALLED = "The full log has everything it would be asked about."

    def __init__(self, result: Result, about: str, root, can_run: bool) -> None:
        super().__init__()
        self.result, self.about, self.root, self._can_run = result, about, root, can_run

    def _actions(self) -> List[Tuple[str, str]]:
        r, out = self.result, []
        failed = r.why is not None
        change = (SETUP, f"Change its settings ({r.tool})")
        # A credential that was refused is refused again: fixing it comes before trying again.
        first = failed and r.why.kind in ("auth_failed", "missing_credentials", "bad_config")
        if first and r.category:
            out.append(change)
        if self._can_run:
            out.append((AGAIN, "Run it again"))
        if r.ok:
            out.append((EVIDENCE, "See the evidence"))
        if not first and r.category:
            out.append(change)
        if failed and ask_claude.enabled():
            out.append((_ASK, "Ask Claude"))
        out.append((_LOG, "Full log"))
        return out

    def compose(self) -> ComposeResult:
        r = self.result
        with Vertical(id="modal-card", classes="result"):
            yield Label(f"{r.tool}  ›  {r.name}", id="modal-title", markup=False)
            with VerticalScroll(id="result-body", can_focus=False):
                yield Static(self._story(), id="result-story")
                yield Static("", id="result-claude")
            yield OptionList(*(Option(text, id=id_) for id_, text in self._actions()), id="result-actions")

    def on_mount(self) -> None:
        actions = self.query_one("#result-actions", OptionList)
        actions.highlighted = 0
        actions.focus()

    def on_unmount(self) -> None:
        self.leave_claude()

    def _story(self) -> Text:
        r, out = self.result, Text()

        def part(title: str, text: str, style: str = "") -> None:
            out.append(f"\n{title}\n", style=f"bold {palette.INFO}")
            out.append(f"{text}\n", style=style)

        d = r.why
        if d is None:
            out.append(f"{r.short()}  ·  {r.secs:.0f}s\n", style=palette.OK if r.status == "ok" else palette.WARN)
            if r.files:
                part("Files", "\n".join(r.files))
            return out
        part("What happened", d.what)
        part("Likely fix", d.fix)
        for term in d.terms:
            out.highlight_words([term], style=f"bold {palette.INFO}")
        errors = [(target_text(t) if isinstance(t, dict) else "", e) for t, e, _, _ in r.failures]
        part("The error" if len(errors) == 1 else plural(len(errors), "error"),
             "\n".join(f"{where}: {e}" if where else e or "It gave no reason. The full log may say more."
                       for where, e in errors), palette.MUTED_LIGHT)
        return out

    def _prompt(self) -> str:
        r = self.result
        return ask_claude.build_run_prompt(r.use, r.tool, self.about, [e for _, e, _, _ in r.failures], r.log)

    @on(OptionList.OptionSelected, "#result-actions")
    def _do(self, event: OptionList.OptionSelected) -> None:
        if event.option_id == _LOG:
            text = "\n".join(self.result.log) or "It wrote nothing."
            self.app.push_screen(PreviewModal(text, title=f"{self.result.use}: log"))
        elif event.option_id == _ASK:
            self.ask_claude_about(self._prompt(), "what the fetcher does, its error, and the end of its log. "
                                                  "Credentials are already taken out")
        else:
            self.dismiss(event.option_id)

    def action_close(self) -> None:
        if not self.stop_claude():
            self.dismiss(None)
