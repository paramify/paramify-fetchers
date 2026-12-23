"""The colors of the TUI, and the Textual theme made from them.

They are the Paramify design system's: LIGHT has its tokens, and DARK, the default, the dark values Paramify's web apps
use for the same tokens. PARAMIFY_TUI_THEME (or `paramify tui --theme`) picks one, once, when this module loads.

Plain text is neutral, secondary text is gray, headings are bold. One accent, the brand blue, marks what can be acted
on and where the cursor is. Green, amber and red are only for state, violet for what the community made. Nothing else
has a color, so what has one stands out.

The constants are for the Rich Text styles built in Python (table cells, detail panes), which don't resolve Textual's
CSS $variables; THEME gives the CSS the same values. Use the semantic roles in screen code.

Some terminals map text to the nearest of their own 16 colors. The grays are neutral, and the dark theme's secondary
one is as light as a terminal's own "bright black", so they stay gray there. A lighter gray can turn cyan.

Status cells in tables should go through pill()/status_pill() rather than hand-picked colors, so every screen renders
the same pass/warn/fail language.
"""

import os

from rich.style import Style
from rich.text import Text
from textual.theme import Theme

THEME_ENV = "PARAMIFY_TUI_THEME"

DARK = {
    "BG": "#1B1B1D", "SURFACE": "#222225", "PANEL": "#37373C",
    "BRIGHT": "#F5F5F7", "FG": "#DCDCE0", "GRAY": "#8F8F98", "LINE": "#4A4A51",
    "BLUE": "#5B97FF", "FILL": "#1A66F5", "LOGO": "#1467FF", "SHEEN": "#E7EFFF",
    "SKY": "#64D2FF", "DEEP": "#0A47B8", "HAZE": "#7D5CF0", "FLASH": "#20FC8F",
    "GREEN": "#4ADE80", "AMBER": "#F59E0B", "RED": "#F98080", "VIOLET": "#B794F0",
    "OK_PILL": ("#7FE8A6", "#173B26"), "WARN_PILL": ("#F9C365", "#46330F"), "FAIL_PILL": ("#FBA9A9", "#4C2323"),
    "BLUE_PILL": ("#A9C8FF", "#1B2A47"), "VIOLET_PILL": ("#D5C2F7", "#3A2558"),
}
LIGHT = {
    "BG": "#F6F6F6", "SURFACE": "#FFFFFF", "PANEL": "#E2E2E2",
    "BRIGHT": "#000000", "FG": "#262626", "GRAY": "#595959", "LINE": "#BFBFBF",
    "BLUE": "#0F55D9", "FILL": "#1467FF", "LOGO": "#1467FF", "SHEEN": "#0A47B8",
    "SKY": "#2FA8E0", "DEEP": "#0A47B8", "HAZE": "#632CA6", "FLASH": "#00A651",
    "GREEN": "#006734", "AMBER": "#8A5A00", "RED": "#8C2020", "VIOLET": "#632CA6",
    "OK_PILL": ("#006734", "#E6F7EE"), "WARN_PILL": ("#8A5A00", "#FEF3DC"), "FAIL_PILL": ("#8C2020", "#FDECEC"),
    "BLUE_PILL": ("#0A47B8", "#E7EFFF"), "VIOLET_PILL": ("#632CA6", "#F0E8FA"),
}


def theme(name: str, c: dict) -> Theme:
    return Theme(
        name=f"paramify-{name}", dark=name == "dark", primary=c["BLUE"], secondary=c["BLUE"], accent=c["BLUE"],
        foreground=c["FG"], background=c["BG"], surface=c["SURFACE"], panel=c["PANEL"],
        success=c["GREEN"], warning=c["AMBER"], error=c["RED"],
        variables={"text": c["FG"], "text-muted": c["GRAY"], "text-disabled": c["GRAY"], "foreground-muted": c["GRAY"],
                   "fill": c["FILL"], "line": c["LINE"], "bright": c["BRIGHT"]},
    )


NAME = "light" if os.environ.get(THEME_ENV, "").strip().lower() == "light" else "dark"
_C = LIGHT if NAME == "light" else DARK
THEME = theme(NAME, _C)
SYNTAX = "default" if NAME == "light" else "monokai"  # the Pygments style for code

BG, PANEL, FG = _C["BG"], _C["PANEL"], _C["FG"]
BLUE, VIOLET = _C["BLUE"], _C["VIOLET"]

# The brand's own colors: for the logo, the mark, and what moves (components/brand.py). Never for reading.
LOGO, SHEEN, SKY = _C["LOGO"], _C["SHEEN"], _C["SKY"]
DEEP, HAZE, FLASH = _C["DEEP"], _C["HAZE"], _C["FLASH"]

# semantic roles
ACCENT = BLUE      # what can be acted on, and the cursor
INFO = ACCENT      # what is new: a record a sync will create
HEADING = f"bold {_C['BRIGHT']}"
MUTED = MUTED_LIGHT = _C["GRAY"]  # secondary text
OK = _C["GREEN"]
WARN = _C["AMBER"]
FAIL = _C["RED"]

# Pill pairs: readable text on a muted swatch of the same hue.
OK_TEXT, OK_MUTED = _C["OK_PILL"]
WARN_TEXT, WARN_MUTED = _C["WARN_PILL"]
FAIL_TEXT, FAIL_MUTED = _C["FAIL_PILL"]

_TONES = {
    "ok": (OK_TEXT, OK_MUTED),
    "warn": (WARN_TEXT, WARN_MUTED),
    "fail": (FAIL_TEXT, FAIL_MUTED),
}

# Every status word the screens emit, mapped to a tone. None means "recede":
# plain muted text instead of a pill, so pending rows don't compete with results.
STATUS_TONE = {
    "queued": None,
    "running": "warn",
    "ok": "ok",
    "failed": "fail",
    "partial": "warn",
    "timeout": "fail",
    "skipped": "warn",
    "error": "fail",
}


# Who made a fetcher or validator. Community gets a violet label wherever it
# appears; Paramify, the default, is labelled only where the two are listed
# side by side (the Validators tab).
PARAMIFY_PILL = Style(color=_C["BLUE_PILL"][0], bgcolor=_C["BLUE_PILL"][1], bold=True)
COMMUNITY_PILL = Style(color=_C["VIOLET_PILL"][0], bgcolor=_C["VIOLET_PILL"][1], bold=True)
COMMUNITY_NOTE = "Made by the community, not Paramify. Read its code before you give it secrets."


def community_tag(source) -> Text:
    """' COMMUNITY ' for a community-made fetcher, empty text otherwise."""
    text = Text()
    if source == "community":
        text.append(" COMMUNITY ", style=COMMUNITY_PILL)
    return text


# How proven a fetcher is. Beta gets an amber label wherever the fetcher is
# named, the same places as the community label; stable, the default, has none.
BETA_PILL = Style(color=WARN_TEXT, bgcolor=WARN_MUTED, bold=True)
BETA_NOTE = "Beta: not yet run against a live system, or its output may still change. Check the evidence before you rely on it."


def beta_tag(status) -> Text:
    """' BETA ' for a beta fetcher, empty text otherwise."""
    text = Text()
    if status == "beta":
        text.append(" BETA ", style=BETA_PILL)
    return text


def fetcher_tags(f) -> Text:
    """The labels that follow a fetcher's name: COMMUNITY and BETA, each led by two
    spaces, or empty text. ``f`` is a fetcher descriptor (a dict) or None."""
    text = Text()
    for tag in (community_tag((f or {}).get("source")), beta_tag((f or {}).get("status"))):
        if tag.plain:
            text.append("  ")
            text.append_text(tag)
    return text


def pill(label: str, tone: str) -> Text:
    """A status pill for table cells. Unknown tones fall back to muted text so
    a new status word can never crash a repaint."""
    spec = _TONES.get(tone)
    if spec is None:
        return Text(label, style=MUTED)
    fg, bg = spec
    return Text(f" {label} ", style=Style(color=fg, bgcolor=bg, bold=True))


def status_pill(status: str) -> Text:
    """The shared renderer for run/entry status cells across all screens."""
    tone = STATUS_TONE.get(status)
    if tone is None:
        return Text(status.upper(), style=MUTED)
    return pill(status.upper(), tone)


# A validator's verdict, from Paramify or from validator_eval.
_VERDICT_LABEL = {"COMPILE_ERROR": "BAD REGEX", "NOT_SET": "NOT RUN"}
_VERDICT_TONE = {"PASS": "ok", "FAIL": "fail", "ERROR": "fail", "COMPILE_ERROR": "fail"}


def verdict_pill(result: str) -> Text:
    """PASS / FAIL / ERROR as pills; NOT_SET and anything new as muted text."""
    label = _VERDICT_LABEL.get(result, result)
    tone = _VERDICT_TONE.get(result)
    return pill(label, tone) if tone else Text(label, style=MUTED)
