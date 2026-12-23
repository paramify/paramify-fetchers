"""The TUI's colors: readable on every background, and gray where they should be."""

from __future__ import annotations

import pytest

pytest.importorskip("textual", reason="TUI tests need the 'tui' extra")

from textual.color import Color  # noqa: E402

from framework.tui import palette  # noqa: E402
from framework.tui.words import a_or_an  # noqa: E402


def _contrast(one: str, two: str) -> float:
    def light(value: str) -> float:
        parts = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in Color.parse(value).normalized]
        return sum(w * c for w, c in zip((0.2126, 0.7152, 0.0722), parts))

    high, low = sorted((light(one), light(two)), reverse=True)
    return (high + 0.05) / (low + 0.05)


@pytest.mark.parametrize("back", ["BG", "SURFACE"])
def test_text_is_readable(back):
    ground = getattr(palette, back)
    for name in ("FG", "MUTED_LIGHT", "ACCENT", "OK", "WARN", "FAIL"):
        assert _contrast(getattr(palette, name), ground) >= 4.5, name
    assert _contrast(palette.MUTED, ground) >= 3.5
    for fg, bg in palette._TONES.values():
        assert _contrast(fg, bg) >= 4.5


def test_the_grays_have_no_tint():
    """A tinted one turns cyan in a terminal that maps text to its own 16 colors."""
    for name in ("FG", "MUTED", "MUTED_LIGHT"):
        r, g, b = Color.parse(getattr(palette, name)).rgb
        assert max(r, g, b) - min(r, g, b) <= 14, name


def test_the_article_of_a_target():
    assert [a_or_an(n) for n in ("organization", "API URL", "project ID", "URL")] == ["an", "an", "a", "a"]
