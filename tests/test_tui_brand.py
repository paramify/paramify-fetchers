"""TUI: the bars and the motion."""

from __future__ import annotations

import time

import pytest

pytest.importorskip("textual", reason="TUI tests need the 'tui' extra")

from framework.tui import palette  # noqa: E402
from framework.tui.components import brand  # noqa: E402
from framework.tui.screens.run_state import RunState  # noqa: E402


def _colors(text):
    return {str(s.style) for s in text.spans}


def _run(*events):
    state = RunState()
    state.apply({"event": "run_start", "run_dir": "/x", "fetchers": ["a", "b"]})
    for kind, name, code in events:
        state.apply({"event": kind, "fetcher": name, "exit_code": code, "error": "no"})
    return state


@pytest.mark.parametrize("parts, bad, filled", [(0, 0, 0), (0.5, 0, 12), (1, 0, 24), (1, 0.01, 24)])
def test_a_bar_is_as_long_as_what_is_done(parts, bad, filled):
    bar = brand.bar(parts, bad)
    assert len(bar.plain) == 24
    assert sum(s.end - s.start for s in bar.spans if str(s.style) != palette.PANEL) == filled
    assert (palette.FAIL in _colors(bar)) == bool(bad)  # one failure in a hundred still shows
    assert (palette.OK in _colors(bar)) == (parts == 1)


def test_what_runs_and_what_just_passed_move_and_nothing_else():
    state = _run(("fetcher_start", "a", 0), ("fetcher_result", "a", 0), ("fetcher_start", "b", 0))
    now = time.monotonic()
    lines = state.moving(now)
    assert set(lines) == {"result:a", "result:b"}
    plain = {r.id: r.text.plain for r in state.rows([])}
    assert all(line.plain == plain[id_] for id_, line in lines.items())  # only the colors differ
    state.moving(now + brand.FLASH + 1)  # drawn plain once more, then left alone
    assert set(state.moving(now + brand.FLASH + 1)) == {"result:b"}


def test_a_failure_does_not_light_up():
    assert _run(("fetcher_start", "a", 0), ("fetcher_result", "a", 1)).moving(time.monotonic()) == {}
