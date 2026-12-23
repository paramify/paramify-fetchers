"""Lines of a page: what one reads (Row), and the list that shows them (RowList). The arrows move, enter opens,
space ticks. The Set up and Run tabs are both one of these lists."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, List, Mapping, Optional

from rich.text import Text
from textual.binding import Binding
from textual.message import Message
from textual.widgets import OptionList
from textual.widgets.option_list import Option

from framework.tui import palette

NAME = 25  # columns for the first cell
TOP = "\0top"  # no row has this id, so RowList.show() starts at the first one


@dataclass(frozen=True)
class Row:
    id: str
    text: Text
    help: str = ""  # shown under the list while the row is highlighted
    heading: bool = False


def cells(first: str, second: "Text | str" = "", style: str = "", mark: Optional[Text] = None,
          width: int = NAME) -> Text:
    out = Text(no_wrap=True, overflow="ellipsis")
    out.append_text(Text("  ") if mark is None else mark)
    out.append(first.ljust(width) if len(first) < width else f"{first}  ", style=style)
    out.append_text(second if isinstance(second, Text) else Text(second, style=palette.MUTED_LIGHT))
    return out


def heading(text: str, note: str = "") -> Row:
    out = Text(no_wrap=True, overflow="ellipsis")
    out.append(text, style=palette.HEADING)
    if note:
        out.append(f"   {note}", style=palette.MUTED_LIGHT)
    return Row(f"h:{text}", out, heading=True)


def action(id_: str, text: str, help_: str = "") -> Row:
    return Row(id_, Text(f"  {text}", style=palette.ACCENT), help_)


def dot(ok: Optional[bool]) -> Text:
    return Text("● ", style=palette.OK if ok else palette.WARN) if ok is not None else Text("○ ", style=palette.MUTED)


def tick(on: bool) -> Text:
    return Text("[x] " if on else "[ ] ", style=palette.OK if on else palette.MUTED_LIGHT)


def value_text(value: Any) -> str:
    """A config or target value on one line."""
    if isinstance(value, list):
        return ", ".join(str(v.get("pattern", v)) if isinstance(v, dict) else str(v) for v in value) or "none"
    if isinstance(value, bool):
        return "yes" if value else "no"
    return str(value)


def target_text(target: Mapping[str, Any]) -> str:
    return "  ".join(value_text(v) for k, v in target.items() if k != "secrets" and v not in (None, ""))


class RowList(OptionList):
    """An OptionList whose space ticks, and which can be redrawn without losing the user's place."""

    BINDINGS = [Binding("space", "tick", "Tick or untick", show=False)]

    roomy = True

    class Ticked(Message):
        def __init__(self, row_id: str) -> None:
            self.row_id = row_id
            super().__init__()

    def action_tick(self) -> None:
        if (row_id := self.current) is not None:
            self.post_message(self.Ticked(row_id))

    @property
    def current(self) -> Optional[str]:
        return self.get_option_at_index(self.highlighted).id if self.highlighted is not None else None

    def show(self, rows: List[Row], keep: Optional[str] = None) -> None:
        """Draw `rows`, with the cursor on the row `keep`, or at the top without one. By default the cursor stays
        on its row, or near it when that row is gone."""
        index = self.highlighted if keep is None else None
        keep, top = keep or self.current, self.scroll_offset.y if keep is None else 0
        self.clear_options()
        # Lines that only say something can't take the cursor. A heading after the first has a blank line
        # above it, where the page has room.
        self.add_options([Option(Text("\n").append_text(r.text) if r.heading and i and self.roomy else r.text,
                                 id=f"{r.id}~{i}" if r.heading or r.id == "info" else r.id,
                                 disabled=r.heading or r.id == "info") for i, r in enumerate(rows)])
        usable = [i for i, r in enumerate(rows) if not r.heading and r.id != "info"]
        if not usable:
            return
        at = next((i for i in usable if rows[i].id == keep), None)
        if at is None:
            at = min(usable, key=lambda i: abs(i - index)) if index is not None else usable[0]
        self.highlighted = at
        self.scroll_to(y=top, animate=False)
        self.call_after_refresh(self.scroll_to_highlight)
