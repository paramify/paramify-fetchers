"""Choosing the tools to set up. Returns their category names, the ticked ones in catalog order."""

from __future__ import annotations

from typing import List, Mapping, Optional, Sequence

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Label, OptionList
from textual.widgets.option_list import Option

from framework.tool_setup import label
from framework.tui import palette
from framework.tui.components.keys import FILTER_NAV_BINDINGS, FilterListNav
from framework.tui.words import plural


class AddToolModal(FilterListNav, ModalScreen[Optional[List[str]]]):
    """A filter box over the tools. Space ticks one, enter adds what is ticked, or the one it is on."""

    BINDINGS = [Binding("escape", "cancel", "Cancel"), Binding("space", "tick", "Tick", priority=True),
                *FILTER_NAV_BINDINGS]
    FILTER_NAV = ("#tools-filter", "#tools-list")

    def __init__(self, categories: Sequence[Mapping]) -> None:
        super().__init__()
        self._categories = sorted(categories, key=lambda c: self._title(c).lower())
        self._ticked: set = set()

    @staticmethod
    def _title(category: Mapping) -> str:
        return category.get("display_name") or label(category["name"])

    def compose(self) -> ComposeResult:
        with Vertical(id="modal-card", classes="wide"):
            yield Label("Which tools do you use?", id="modal-title")
            yield Label("Type to filter. Space ticks, enter adds.", id="modal-subtitle")
            yield Input(placeholder="Filter", id="tools-filter")
            yield OptionList(id="tools-list")
            with Horizontal(id="modal-buttons"):
                yield Button("Add", variant="primary", id="tools-add")
                yield Button("Cancel", id="tools-cancel")

    def on_mount(self) -> None:
        self._draw("")
        self.query_one("#tools-filter", Input).focus()

    def _draw(self, text: str, keep: Optional[str] = None) -> None:
        ol = self.query_one("#tools-list", OptionList)
        ol.clear_options()
        text = text.strip().lower()
        shown = [c for c in self._categories if text in self._title(c).lower() or text in c["name"]]
        for c in shown:
            line = Text(no_wrap=True, overflow="ellipsis")
            on_ = c["name"] in self._ticked
            line.append("[x] " if on_ else "[ ] ", style=palette.OK if on_ else palette.MUTED_LIGHT)
            line.append(self._title(c).ljust(26))
            line.append(plural(len(c["fetchers"]), "fetcher"), style=palette.MUTED_LIGHT)
            ol.add_option(Option(line, id=c["name"]))
        if not shown:
            ol.add_option(Option("No tool with that name", disabled=True))
            return
        ol.highlighted = next((i for i, c in enumerate(shown) if c["name"] == keep), 0)

    @on(Input.Changed, "#tools-filter")
    def _filter(self, event: Input.Changed) -> None:
        self._draw(event.value)

    def _current(self) -> Optional[str]:
        ol = self.query_one("#tools-list", OptionList)
        return ol.get_option_at_index(ol.highlighted).id if ol.highlighted is not None else None

    def action_tick(self) -> None:
        if isinstance(self.focused, Button):
            self.focused.press()
        elif (name := self._current()) is not None:
            self._ticked ^= {name}
            self._draw(self.query_one("#tools-filter", Input).value, keep=name)

    @on(Input.Submitted, "#tools-filter")
    @on(OptionList.OptionSelected, "#tools-list")
    @on(Button.Pressed, "#tools-add")
    def _add(self) -> None:
        chosen = self._ticked or {self._current()} - {None}
        if chosen:
            self.dismiss([c["name"] for c in self._categories if c["name"] in chosen])

    @on(Button.Pressed, "#tools-cancel")
    def action_cancel(self) -> None:
        self.dismiss(None)
