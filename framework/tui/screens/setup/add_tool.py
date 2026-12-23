"""Choosing the tools to set up. Returns their category names, the ticked ones in list order.

With a Paramify API key, the client's own tools come first, ticked, each with the components that point to it.
Everything else stays in the list, and the list works while the lookup runs and when it fails.
"""

from __future__ import annotations

from typing import Callable, Dict, List, Mapping, Optional, Sequence

from rich.text import Text
from textual import on, work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.message import Message
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Label, OptionList, Static
from textual.widgets.option_list import Option
from textual.worker import get_current_worker

from framework.tool_setup import label
from framework.tui import palette
from framework.tui.components.keys import FILTER_NAV_BINDINGS, FilterListNav
from framework.tui.components.rows import tick
from framework.tui.words import plural

FIND = "\0find"  # the row that asks for a key; no category has this name


class ToolFilter(Input):
    """A filter that leaves space to the list. An Input otherwise takes every printable key, even one bound with
    priority."""

    def check_consume_key(self, key: str, character: Optional[str]) -> bool:
        return key != "space" and super().check_consume_key(key, character)


class AddToolModal(FilterListNav, ModalScreen[Optional[List[str]]]):
    """A filter box over the tools. Space ticks one, enter adds what is ticked, or the one it is on.

    `find` reads the workspace (api.find_tools; it blocks). `ask_key(after)` asks for a key and calls `after` once one
    is saved. `has_key`: look right away. `ask`: without one, ask for it right away.
    """

    BINDINGS = [Binding("escape", "cancel", "Cancel"), Binding("space", "tick", "Tick", priority=True),
                *FILTER_NAV_BINDINGS]
    FILTER_NAV = ("#tools-filter", "#tools-list")

    def __init__(self, categories: Sequence[Mapping], find: Callable[[], dict],
                 ask_key: Callable[[Callable[[], None]], None], has_key: bool,
                 ask: bool = False) -> None:
        super().__init__()
        self._find, self._ask_key, self._has_key = find, ask_key, has_key
        self._ask = ask
        self._offer = not has_key  # show the row that asks for a key
        self._found: Dict[str, List[str]] = {}
        self._categories = sorted(categories, key=lambda c: self._title(c).lower())
        self._ticked: set = set()

    @staticmethod
    def _title(category: Mapping) -> str:
        return category.get("display_name") or label(category["name"])

    def compose(self) -> ComposeResult:
        with Vertical(id="modal-card", classes="wide"):
            yield Label("Which tools do you use?", id="modal-title")
            yield Label("Type to filter. Space ticks, enter adds.", id="modal-subtitle")
            yield Static("", id="tools-status")
            yield ToolFilter(placeholder="Filter", id="tools-filter")
            yield OptionList(id="tools-list")
            yield Static("", id="tools-unmatched")
            with Horizontal(id="modal-buttons"):
                yield Button("Add", variant="primary", id="tools-add")
                yield Button("Cancel", id="tools-cancel")

    def on_mount(self) -> None:
        self._draw("")
        self.query_one("#tools-filter", Input).focus()
        if self._has_key:
            self._look()
        elif self._ask:
            self._ask_key(self._look)

    # -- the client's own tools ------------------------------------------------ #

    def _say(self, text: str, style: str = palette.MUTED_LIGHT) -> None:
        self.query_one("#tools-status", Static).update(Text(text, style=style))

    def _look(self) -> None:
        self._offer = False
        self._draw(self.query_one("#tools-filter", Input).value)
        self._say("Looking for your tools in Paramify…")
        self._read_workspace()

    @work(thread=True, exclusive=True, group="find-tools")
    def _read_workspace(self) -> None:
        worker = get_current_worker()
        try:
            out, problem = self._find(), ""
        except Exception as exc:  # noqa: BLE001 — the list below works without it
            out, problem = {}, str(exc)
        if not worker.is_cancelled:
            self.app.call_from_thread(self._show_found, out, problem)

    def _show_found(self, out: Mapping, problem: str) -> None:
        if not self.is_mounted:
            return
        if problem:
            self._offer = True
            self._say(f"Couldn't read your tools: {problem}", palette.WARN)
        else:
            here = {c["name"] for c in self._categories}
            self._found = {name: parts for name, parts in out["found"].items() if name in here}
            self._ticked |= set(self._found)
            self._categories.sort(key=lambda c: c["name"] not in self._found)
            if self._found:
                self._say(f"Found {plural(len(self._found), 'tool')} you use, ticked below. "
                          "Untick any you don't want.", palette.OK)
            else:
                self._say("Every tool Paramify lists for you is already added." if out["found"]
                          else "Paramify lists no tool that has fetchers. Pick yours below.")
            if out["unmatched"]:
                self.query_one("#tools-unmatched", Static).update(
                    Text(f"No fetchers yet for {len(out['unmatched'])}: {', '.join(out['unmatched'])}",
                         style=palette.MUTED_LIGHT, no_wrap=True, overflow="ellipsis"))
        self._draw(self.query_one("#tools-filter", Input).value, keep=self._current() if not self._found else None)

    # -- the list -------------------------------------------------------------- #

    def _draw(self, text: str, keep: Optional[str] = None) -> None:
        ol = self.query_one("#tools-list", OptionList)
        ol.clear_options()
        text = text.strip().lower()
        shown = [c for c in self._categories if text in self._title(c).lower() or text in c["name"]]
        rows = [c["name"] for c in shown]
        if self._offer and not text:
            rows.insert(0, FIND)
            ol.add_option(Option(Text("Find my tools with a Paramify API token", style=palette.ACCENT), id=FIND))
        for c in shown:
            line = Text(no_wrap=True, overflow="ellipsis")
            line.append_text(tick(c["name"] in self._ticked))
            line.append(self._title(c).ljust(26))
            parts = self._found.get(c["name"])
            line.append(", ".join(parts) if parts else plural(len(c["fetchers"]), "fetcher"), style=palette.MUTED_LIGHT)
            ol.add_option(Option(line, id=c["name"]))
        count = len(self._ticked)
        self.query_one("#tools-add", Button).label = f"Add {count}" if count else "Add"
        if not rows:
            ol.add_option(Option("No tool with that name", disabled=True))
            return
        ol.highlighted = rows.index(keep) if keep in rows else 0

    @on(Input.Changed, "#tools-filter")
    def _filter(self, event: Input.Changed) -> None:
        self._draw(event.value)

    def _current(self) -> Optional[str]:
        ol = self.query_one("#tools-list", OptionList)
        return ol.get_option_at_index(ol.highlighted).id if ol.highlighted is not None else None

    def action_tick(self) -> None:
        if isinstance(self.focused, Button):
            self.focused.press()
        elif (name := self._current()) == FIND:
            self._ask_key(self._look)
        elif name is not None:
            self._ticked ^= {name}
            self._draw(self.query_one("#tools-filter", Input).value, keep=name)

    @on(Input.Submitted, "#tools-filter")
    @on(OptionList.OptionSelected, "#tools-list")
    @on(Button.Pressed, "#tools-add")
    def _add(self, event: Message) -> None:
        name, box = self._current(), self.query_one("#tools-filter", Input)
        if name == FIND and not isinstance(event, Button.Pressed):
            self._ask_key(self._look)
            return
        if box.value and self._ticked and name is not None and name not in self._ticked:
            # Typed to find one more: it joins the others, and the list shows them all again.
            self._ticked.add(name)
            box.value = ""
            return
        chosen = self._ticked or {name} - {None, FIND}
        if chosen:
            self.dismiss([c["name"] for c in self._categories if c["name"] in chosen])

    @on(Button.Pressed, "#tools-cancel")
    def action_cancel(self) -> None:
        self.dismiss(None)
