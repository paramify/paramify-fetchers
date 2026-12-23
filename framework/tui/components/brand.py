"""What makes the TUI look like Paramify: the blue-to-cyan blend, and the little motion there is.

Only decoration: every line says the same without it. TEXTUAL_ANIMATIONS=none turns the motion off.
"""

from __future__ import annotations

import math
from typing import Sequence

from rich.style import Style
from rich.text import Text
from textual.app import App
from textual.color import Color
from textual.widgets._tabs import Underline

from framework.tui import palette

FLASH = 0.9  # seconds a fetcher that just passed stays lit


def moves(app: App) -> bool:
    return app.animation_level != "none"


def blend(one: str, two: str, part: float) -> str:
    return Color.parse(one).blend(Color.parse(two), min(max(part, 0.0), 1.0)).hex


def ramp(stops: Sequence[str], at: float) -> str:
    """The color at `at` (0 to 1) of a blend through `stops`."""
    place = min(max(at, 0.0), 1.0) * (len(stops) - 1)
    i = min(int(place), len(stops) - 2)
    return blend(stops[i], stops[i + 1], place - i)


def bar(parts: float, bad: float = 0.0, width: int = 24) -> Text:
    """A bar filled to `parts` (0 to 1), of which `bad` failed. Blue to cyan at its tip while it fills, green once all passed."""
    filled, red = round(parts * width), math.ceil(bad * width)
    red = min(red, filled)
    out = Text()
    for x in range(filled - red):
        out.append("━", style=palette.OK if parts >= 1 else ramp((palette.LOGO, palette.SKY), x / max(filled - red - 1, 1)))
    out.append("━" * red, style=palette.FAIL)
    out.append("━" * (width - filled), style=palette.PANEL)
    return out


def shimmer(text: str, now: float) -> Text:
    """`text` with a band of light going through it, for what is running."""
    middle = (now * 18) % (len(text) + 12) - 6
    out = Text()
    for x, char in enumerate(text):
        out.append(char, style=blend(palette.FG, palette.SKY, math.exp(-((x - middle) ** 2) / 8)))
    return out


# -- the line under the active tab ---------------------------------------------- #


def _underline(self: Underline) -> Text:
    start, end = (round(x) for x in self._highlight_range)
    rest = Style.from_color(self.get_component_rich_style("underline--bar").bgcolor)
    out = Text("━" * self.size.width, style=rest, no_wrap=True, end="")
    for x in range(max(start, 0), min(end, self.size.width)):
        out.stylize(ramp((palette.LOGO, palette.SKY), (x - start) / max(end - start - 1, 1)), x, x + 1)
    return out


def paint_underlines() -> None:
    """Blend the line under the active tab. TabbedContent makes its own Underline and takes no other one."""
    Underline.render = _underline  # type: ignore[method-assign,assignment]
