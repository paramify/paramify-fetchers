"""What makes the TUI look like Paramify: the mark, the blue-to-cyan blend, and the little motion there is.

Only decoration: every line says the same without it. TEXTUAL_ANIMATIONS=none turns the motion off.
"""

from __future__ import annotations

import math
from functools import lru_cache
from typing import Optional, Sequence, Tuple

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


# -- the mark ------------------------------------------------------------------ #
# Paramify's isometric P is seven cubes. Seen from its corner it is the logo; it is modelled here so that it can turn.

_CUBES = ((0, 0, 2), (1, 0, 2), (2, 0, 2), (2, 0, 1), (2, 1, 1), (2, 2, 1), (2, 2, 0))
_PIVOT = (2.0, 1.0, 1.5)
_FRAMES = 64
MARK_W, MARK_H = 15, 8
_REST, _TURN = 4.0, 3.5  # seconds it stands still as the logo, and takes to turn once


def mark_frame(t: float) -> int:
    """Which step of the turn it shows at `t` seconds. 0 is the logo."""
    at = max(t % (_REST + _TURN) - _REST, 0) / _TURN
    return round(at * at * (3 - 2 * at) * _FRAMES) % _FRAMES


@lru_cache(maxsize=_FRAMES)
def mark(frame: int = 0) -> Text:
    """The mark, two pixels to a character."""
    angle = 2 * math.pi * frame / _FRAMES
    turn = math.cos(angle), math.sin(angle)
    scale = MARK_H * 2 / 6.2
    rows = [[_pixel((x + 0.5 - MARK_W / 2) / scale, (y + 0.5 - MARK_H) / scale, 0.25 / scale, turn)
             for x in range(MARK_W)] for y in range(MARK_H * 2)]
    out = Text(no_wrap=True)
    for y in range(0, MARK_H * 2, 2):
        if y:
            out.append("\n")
        for top, low in zip(rows[y], rows[y + 1]):
            if top is None and low is None:
                out.append(" ")
            elif top is None:
                out.append("▄", style=low)
            else:
                out.append("▀", style=Style(color=top, bgcolor=low))
    return out


def _pixel(u: float, v: float, half: float, turn: Tuple[float, float]) -> Optional[str]:
    hits = [_hit(u + du, v + dv, turn) for du in (-half, half) for dv in (-half, half)]
    colors = [Color.parse(h or palette.BG) for h in hits]
    if not any(hits):
        return None
    return Color(*(round(sum(c.rgb[i] for c in colors) / 4) for i in range(3))).hex


def _hit(u: float, v: float, turn: Tuple[float, float]) -> Optional[str]:
    """The color of the face seen at (u, v), looking from the corner (1, 1, 1)."""
    cos, sin = turn

    def back(a: float, b: float) -> Tuple[float, float]:
        return a * cos + b * sin, b * cos - a * sin

    eye = (*back(v + u / math.sqrt(3), v - u / math.sqrt(3)), 0.0)
    ray = (*back(1.0, 1.0), 1.0)
    nearest, face = -math.inf, None
    for cube in _CUBES:
        near, far, side = math.inf, -math.inf, 0
        for i in range(3):
            low = cube[i] - _PIVOT[i] - eye[i]
            if abs(ray[i]) < 1e-9:
                if not low <= 0 <= low + 1:
                    break
                continue
            ends = sorted((low / ray[i], (low + 1) / ray[i]))
            if ends[1] < near:
                near, side = ends[1], i
            far = max(far, ends[0])
        else:
            if far < near and near > nearest:
                nearest, face = near, side
    if face is None:
        return None
    if face == 2:
        return palette.SKY
    # Which way the face points once turned: left is lit, right is in the shade.
    sign = 1 if ray[face] > 0 else -1
    lit = sign * (sin if face == 0 else cos)
    return blend(palette.DEEP, palette.LOGO, (lit + 0.2) / 1.2)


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
