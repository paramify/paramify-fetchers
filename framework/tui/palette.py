"""The colors of the TUI, and the Textual theme made from them.

Plain text is white, secondary text is a neutral gray, headings are bold. One accent marks what can be acted on
and where the cursor is. Green, yellow and red are only for state. Nothing else has a color, so what has one stands out.

The hex constants are for the Rich Text styles built in Python (table cells, detail panes), which don't resolve
Textual's CSS $variables; THEME gives the CSS the same values. Use the semantic roles in screen code.

Some terminals map text to the nearest of their own 16 colors. The grays are neutral, and the secondary one is as light
as a terminal's own "bright black", so they stay gray there. A tinted or lighter gray can turn cyan.

Status cells in tables should go through pill()/status_pill() rather than hand-picked colors, so every screen renders
the same pass/warn/fail language.
"""

from rich.style import Style
from rich.text import Text
from textual.theme import Theme

# raw palette
BG = "#16181D"
SURFACE = "#1E2128"
PANEL = "#2F343E"
FG = "#D8DADF"
GRAY = "#92969E"
DIM_GRAY = "#7B7F88"
BLUE = "#7AA2F7"
GREEN = "#8FCB8B"
YELLOW = "#E2B45F"
RED = "#F0808A"
ORANGE = "#F0A070"

# semantic roles
ACCENT = BLUE      # what can be acted on, and the cursor
INFO = ACCENT      # what is new: a record a sync will create
HEADING = f"bold {FG}"
MUTED = DIM_GRAY   # what can be skipped: the words beside a key, a placeholder
MUTED_LIGHT = GRAY  # secondary text that must still be readable, on a highlighted row too
OK = GREEN
WARN = YELLOW
FAIL = RED

THEME = Theme(
    name="paramify", dark=True, primary=ACCENT, secondary=ACCENT, accent=ACCENT, foreground=FG, background=BG,
    surface=SURFACE, panel=PANEL, success=OK, warning=WARN, error=FAIL,
    variables={"text": FG, "text-muted": MUTED_LIGHT, "text-disabled": MUTED, "foreground-muted": MUTED_LIGHT},
)

# Pill pairs: readable text on a muted swatch of the same hue.
OK_TEXT, OK_MUTED = "#B9E0B6", "#2E4230"
WARN_TEXT, WARN_MUTED = "#EFD09A", "#4A3E27"
FAIL_TEXT, FAIL_MUTED = "#F7B0B7", "#4F2D33"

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


# Who made a fetcher or validator. Community gets an orange label wherever it
# appears; Paramify, the default, is labelled only where the two are listed
# side by side (the Validators tab).
PARAMIFY_PILL = Style(color="#DCE6FD", bgcolor="#34416A", bold=True)
COMMUNITY_PILL = Style(color="#FFE0CC", bgcolor="#6A4330", bold=True)
COMMUNITY_NOTE = "Made by the community, not Paramify. Read its code before you give it secrets."


def community_tag(source) -> Text:
    """' COMMUNITY ' for a community-made fetcher, empty text otherwise."""
    text = Text()
    if source == "community":
        text.append(" COMMUNITY ", style=COMMUNITY_PILL)
    return text


# How proven a fetcher is. Beta gets a yellow label wherever the fetcher is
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
