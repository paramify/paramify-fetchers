"""The TUI's colors: readable on every background, and gray where they should be."""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

pytest.importorskip("textual", reason="TUI tests need the 'tui' extra")

from textual.color import Color  # noqa: E402
from typer.testing import CliRunner  # noqa: E402

from framework.cli import app  # noqa: E402
from framework.tui import palette  # noqa: E402
from framework.tui.words import a_or_an  # noqa: E402


def _contrast(one: str, two: str) -> float:
    def light(value: str) -> float:
        parts = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in Color.parse(value).normalized]
        return sum(w * c for w, c in zip((0.2126, 0.7152, 0.0722), parts))

    high, low = sorted((light(one), light(two)), reverse=True)
    return (high + 0.05) / (low + 0.05)


@pytest.mark.parametrize("colors", [palette.DARK, palette.LIGHT], ids=["dark", "light"])
def test_text_is_readable(colors):
    for ground in ("BG", "SURFACE"):
        for name in ("BRIGHT", "FG", "GRAY", "BLUE", "GREEN", "AMBER", "RED", "VIOLET"):
            assert _contrast(colors[name], colors[ground]) >= 4.5, (name, ground)
    assert _contrast("#FFFFFF", colors["FILL"]) >= 4.5
    for name in (n for n in colors if n.endswith("_PILL")):
        assert _contrast(*colors[name]) >= 4.5, name


@pytest.mark.parametrize("colors", [palette.DARK, palette.LIGHT], ids=["dark", "light"])
def test_the_grays_have_no_tint(colors):
    """A tinted one turns cyan in a terminal that maps text to its own 16 colors."""
    for name in ("BRIGHT", "FG", "GRAY"):
        r, g, b = Color.parse(colors[name]).rgb
        assert max(r, g, b) - min(r, g, b) <= 14, name


@pytest.mark.parametrize("value, name", [(None, "dark"), ("light", "light"), (" Light ", "light"), ("blue", "dark")])
def test_dark_unless_light_is_asked_for(value, name):
    env = {k: v for k, v in os.environ.items() if k != palette.THEME_ENV} | ({palette.THEME_ENV: value} if value else {})
    out = subprocess.run([sys.executable, "-c", "from framework.tui import palette; print(palette.THEME.name)"],
                         env=env, capture_output=True, text=True, check=True)
    assert out.stdout.strip() == f"paramify-{name}"


def test_the_theme_flag_takes_dark_or_light():
    result = CliRunner().invoke(app, ["tui", "--theme", "blue"])
    assert result.exit_code == 2 and "dark or light" in result.output


def test_the_article_of_a_target():
    assert [a_or_an(n) for n in ("organization", "API URL", "project ID", "URL")] == ["an", "an", "a", "a"]
