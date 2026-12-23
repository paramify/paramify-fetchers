"""Ask Claude inside a window: say what is sent, ask once per session, stream the answer.

A window mixes in AskClaude, names the Static the answer goes in, and calls ask_claude_about(prompt, sends).
Claude gets no tools and none of the user's secrets (framework.ask_claude): the prompt is all it sees.
"""

from __future__ import annotations

import os
import re
import threading
import time
from typing import Any, Optional

from rich.console import Group, RenderableType
from rich.text import Text
from textual import work
from textual.widgets import Static

from framework import ask_claude
from framework.tui import palette
from framework.tui.modals import ReportModal

CONFIRM_SEND = "Send this to Claude using your Claude Code login?"
_CODE = re.compile(r"`([^`]+)`")
_LABEL = re.compile(r"^(Why|Regex|Fix):", re.M)


def render_answer(text: str) -> Text:
    """Claude's answer as Rich text: `code` in cyan, the labels in the accent."""
    out = Text()
    pos = 0
    for m in _CODE.finditer(text):
        out.append(text[pos:m.start()])
        out.append(m.group(1), style=f"bold {palette.INFO}")
        pos = m.end()
    out.append(text[pos:])
    for m in _LABEL.finditer(out.plain):
        out.stylize(f"bold {palette.ACCENT}", m.start(), m.end())
    return out


class AskClaude:
    """The asking, for a ModalScreen with a `root` (the checkout). `asking` and `answer` say where it is."""

    CLAUDE_PANEL = "#claude"
    CLAUDE_SCROLL = ""  # the scroller to bring the panel into view in
    NOT_INSTALLED = ""  # what to do instead when Claude Code isn't here

    asking = False
    answer = ""
    _cancel: Optional[threading.Event] = None
    _started = 0.0
    _step = ""
    _ticker = None

    # -- for the window to fill in ----------------------------------------- #

    def claude_check(self, answer: str) -> Any:
        """Work on a finished answer in the worker thread, before it is shown. Its result goes to claude_result."""
        return None

    def claude_result(self, checked: Any) -> tuple:
        """What to show of the finished answer: (its text, lines below it)."""
        return self.answer, ()

    def claude_changed(self) -> None:
        """Asking started, stopped or said something: redraw the window's own keys."""

    # -- asking ------------------------------------------------------------- #

    def ask_claude_about(self, prompt: str, sends: str) -> None:
        if self.asking:
            self.notify("Claude is already on it. esc stops it.")
            return
        exe = ask_claude.find_claude()
        if exe is None:
            self._show_claude(Text(f"{ask_claude.INSTALL_HINT} {self.NOT_INSTALLED}".strip(), style=palette.WARN))
            return
        if getattr(self.app, "ask_claude_confirmed", False):
            self._start_ask(exe, prompt)
            return

        def done(ok: Optional[bool]) -> None:
            if ok:
                self.app.ask_claude_confirmed = True  # once per session
                self._start_ask(exe, prompt)

        self.app.push_screen(ReportModal(
            prompt, "Ask Claude",
            f"This is everything that is sent: {sends}. Claude gets no tools and runs in an empty folder without "
            "your .env or the manifest's secrets, so it can't read anything else of yours.",
            CONFIRM_SEND, "Send"), done)

    def stop_claude(self) -> bool:
        """Stop an answer that is being written. False when there is none."""
        if self.asking:
            self._cancel.set()
            self._set_step("stopping")
        return self.asking

    def leave_claude(self) -> None:
        """Never leave a claude running behind a closed window: call it from on_unmount."""
        if self._cancel is not None:
            self._cancel.set()

    def _start_ask(self, exe: str, prompt: str) -> None:
        self.asking, self.answer = True, ""
        self._cancel, self._started = threading.Event(), time.monotonic()
        self._step = "starting claude -p"
        self._show_claude(self._status())
        self._ticker = self.set_interval(0.5, self._tick)
        self._ask_worker(exe, prompt)

    @work(thread=True, exclusive=True, group="ask-claude")
    def _ask_worker(self, exe: str, prompt: str) -> None:
        outcome = ask_claude.ask(
            prompt, exe=exe, cancel=self._cancel,
            model=os.environ.get(ask_claude.ENV_MODEL) or None,
            drop=ask_claude.secret_names(self.root, getattr(self.app, "manifest", None)),
            on_event=lambda ev: self.app.call_from_thread(self._on_claude, ev),
        )
        checked = self.claude_check(outcome.answer) if outcome.ok else None
        self.app.call_from_thread(self._on_done, outcome, checked)

    def _status(self) -> Text:
        t = Text()
        t.append("● ", style=palette.WARN)
        t.append(f"{self._step}…  ")
        t.append(f"{int(time.monotonic() - self._started)}s · read-only · esc stops", style=palette.MUTED)
        return t

    def _set_step(self, step: str) -> None:
        self._step = step
        self._tick()

    def _tick(self) -> None:
        if self.asking:
            self._show_claude(self._status(), render_answer(self.answer), scroll=False)

    def _on_claude(self, ev: ask_claude.Event) -> None:
        if not self.asking:
            return
        if ev.kind == "turn":
            self.answer, self._step = "", "thinking"
        elif ev.kind == "text":
            self.answer += ev.text
            self._step = "writing"
        elif ev.kind in ("text_full", "final"):
            self.answer = ev.text or self.answer
        elif ev.kind == "tool":
            self._step = ev.text
        self._tick()

    def _on_done(self, outcome: ask_claude.Outcome, checked: Any) -> None:
        if self._ticker is not None:
            self._ticker.stop()
            self._ticker = None
        if not self.asking:
            return
        self.asking = False
        if outcome.ok:
            self.answer = outcome.answer
            text, below = self.claude_result(checked)
            secs = int(time.monotonic() - self._started)
            self._show_claude(Text(f"claude -p · read-only · {secs}s", style=palette.MUTED), render_answer(text), *below)
        elif outcome.cancelled:
            self._show_claude(Text("Stopped.", style=palette.WARN))
        elif outcome.timed_out:
            self._show_claude(Text(f"Claude didn't answer in time ({outcome.error}).", style=palette.WARN))
        else:
            self._show_claude(Text(f"Claude couldn't answer: {outcome.error}", style=palette.WARN))
        self.claude_changed()

    def _show_claude(self, *lines: RenderableType, scroll: bool = True) -> None:
        panel = self.query_one(self.CLAUDE_PANEL, Static)
        panel.add_class("shown")
        panel.update(Group(Text("ask claude", style=f"bold {palette.INFO}"), *lines))
        self.claude_changed()
        if scroll and self.CLAUDE_SCROLL:
            self.call_after_refresh(self.query_one(self.CLAUDE_SCROLL).scroll_to_widget, panel, animate=False, top=True)
