"""Every fetcher of every tool, with all the details of the one the cursor is on.

Opened to look around, to find one fetcher (`/`), and to read about one from its tool's page. The cursor starts in
the list, where space ticks right away, as on the page. Anything else typed there goes to the filter, where a space
is a space. Returns the fetcher to go to, or None.
"""

from __future__ import annotations

from typing import Callable, List, Mapping, Optional, Sequence, Set, Tuple

from rich.text import Text
from textual import events, on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.message import Message
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Label, OptionList, Static

from framework.tool_setup import fetcher_label, label
from framework.tui import kinds, palette
from framework.tui.components.rows import Row, RowList, heading, tick
from framework.tui.words import plural

Found = Tuple[str, str]  # a category and one of its fetchers


def matching(categories: Sequence[Mapping], text: str) -> List[Tuple[Mapping, List[Mapping]]]:
    """The fetchers with every word of `text` in their tool, name or description, by tool. Those named so come
    before those that only mention it."""
    words = text.lower().split()
    out = []
    for c in categories:
        named, mention = [], []
        for f in c["fetchers"]:
            if f["kind"] == "discovery":
                continue
            name = f"{c.get('display_name') or ''} {f['name']} {fetcher_label(f['name'], c['name'])}".lower()
            if all(w in name for w in words):
                named.append(f)
            elif all(w in f"{name} {(f.get('description') or '').lower()}" for w in words):
                mention.append(f)
        if named or mention:
            out.append((not named, c, named + mention))
    return [(c, fetchers) for _, c, fetchers in sorted(out, key=lambda o: o[0])]


class BrowseModal(ModalScreen[Optional[Found]]):
    """`ticked()` names the fetchers in the manifest, `toggle(category, fetcher)` ticks or unticks one, and
    `about(category, fetcher)` is its details. `start`: the fetcher to open on."""

    BINDINGS = [Binding("escape", "cancel", "Close"), Binding("down,left", "to_list", "To the list", show=False),
                Binding("right", "to_details", "To the details", show=False)]

    def __init__(self, categories: Sequence[Mapping], ticked: Callable[[], Set[str]],
                 toggle: Callable[[str, str], None], about: Callable[[Mapping, Mapping], Text],
                 start: Optional[str] = None) -> None:
        super().__init__()
        self._categories = sorted(categories, key=lambda c: self._title(c).lower())
        self._ticked, self._toggle, self._about, self._start = ticked, toggle, about, start
        self._by_name = {f["name"]: (c, f) for c in categories for f in c["fetchers"]}
        self._shown: Optional[str] = None  # whose details are on the right

    @staticmethod
    def _title(category: Mapping) -> str:
        return category.get("display_name") or label(category["name"])

    def compose(self) -> ComposeResult:
        with Vertical(id="modal-card", classes="browse"):
            yield Label("Browse fetchers", id="modal-title")
            yield Label("Type to filter, space to tick. → scrolls the details, ← comes back.", id="modal-subtitle")
            with Horizontal(id="browse-body"):
                with Vertical(id="browse-left"):
                    yield Input(placeholder="Tool, name or what it does", id="browse-filter", select_on_focus=False)
                    yield RowList(id="browse-list")
                    yield Static("", id="browse-count")
                with VerticalScroll(id="browse-right"):
                    yield Static("", id="browse-about")
            with Horizontal(id="modal-buttons"):
                yield Button("Add", variant="primary", id="browse-go")
                yield Button("Close", id="browse-close")

    def on_mount(self) -> None:
        self._draw(keep=self._start)
        self._list.focus()

    def on_key(self, event: events.Key) -> None:
        if self._list.has_focus and event.is_printable and event.character and event.key != "space":
            event.stop()
            box = self.query_one("#browse-filter", Input)
            box.focus()
            box.insert_text_at_cursor(event.character)

    def action_to_list(self) -> None:
        self._list.focus()

    def action_to_details(self) -> None:
        self.query_one("#browse-right", VerticalScroll).focus()

    def redraw(self) -> None:
        """The manifest changed. The page calls this, since unticking may ask first."""
        if self.is_mounted:
            self._draw()

    @property
    def _list(self) -> RowList:
        return self.query_one("#browse-list", RowList)

    def _current(self) -> Optional[str]:
        return self._list.current if self._list.current in self._by_name else None

    def _draw(self, keep: Optional[str] = None) -> None:
        have, rows, count = self._ticked(), [], 0
        for c, fetchers in matching(self._categories, self.query_one("#browse-filter", Input).value):
            rows.append(heading(self._title(c), str(len(fetchers))))
            count += len(fetchers)
            for f in fetchers:
                text = Text(no_wrap=True, overflow="ellipsis").append_text(tick(f["name"] in have))
                text.append(fetcher_label(f["name"], c["name"]))
                if kinds.kind_of(f) != kinds.EVIDENCE:
                    text.append(f"  {kinds.noun(kinds.kind_of(f))}", style=palette.MUTED_LIGHT)
                text.append_text(palette.fetcher_tags(f))
                rows.append(Row(f["name"], text))
        self._list.show(rows or [Row("info", Text("No fetcher matches"))], keep=keep)
        n = len(have & self._by_name.keys())
        self.query_one("#browse-count", Static).update(f"{plural(count, 'fetcher')}, {n} ticked in all")
        self._show_about()

    def _show_about(self) -> None:
        name = self._current()
        go = self.query_one("#browse-go", Button)
        go.disabled = name is None
        go.label = "Set up" if name in self._ticked() else "Add"
        if name != self._shown:
            self._shown = name
            self.query_one("#browse-about", Static).update(self._about(*self._by_name[name]) if name else "")
            self.query_one("#browse-right", VerticalScroll).scroll_home(animate=False)

    @on(Input.Changed, "#browse-filter")
    def _filter(self) -> None:
        # What was typed decides where the cursor goes, except on opening, when nothing was.
        self._draw(keep="" if self.query_one("#browse-filter", Input).value else None)

    @on(OptionList.OptionHighlighted, "#browse-list")
    def _moved(self) -> None:
        self._show_about()

    @on(RowList.Ticked)
    def _tick(self) -> None:
        if (name := self._current()) is not None:
            self._toggle(self._by_name[name][0]["name"], name)

    @on(Input.Submitted, "#browse-filter")
    @on(OptionList.OptionSelected, "#browse-list")
    @on(Button.Pressed, "#browse-go")
    def _go(self, event: Message) -> None:
        if (name := self._current()) is not None:
            self.dismiss((self._by_name[name][0]["name"], name))

    @on(Button.Pressed, "#browse-close")
    def action_cancel(self) -> None:
        self.dismiss(None)
