"""The Run page's rows tell the truth about each entry of the manifest."""

from __future__ import annotations

import asyncio

import pytest

pytest.importorskip("textual")

from textual.app import App  # noqa: E402
from textual.widgets import Static  # noqa: E402

from framework.tui.components.table import DataTable  # noqa: E402
from framework.tui.screens.run import RunPage  # noqa: E402


class RunApp(App):
    def compose(self):
        yield RunPage()


def show(events: list[dict]) -> tuple[dict[str, str], object]:
    """{row: status} after the page has handled `events`, and the summary line."""
    seen: dict = {}

    async def drive():
        async with RunApp().run_test(size=(140, 40)) as pilot:
            page = pilot.app.query_one(RunPage)
            for ev in events:
                page._handle_event(ev)
            table = page.query_one("#run-status", DataTable)
            for i in range(table.row_count):
                name, _, status, _ = table.get_row_at(i)
                seen[str(name)] = status.plain.strip()
            seen["summary"] = page.query_one("#run-summary", Static).render()

    asyncio.run(drive())
    return seen, seen.pop("summary")


def entry_events(key: str, exit_code: int, use: str = "x") -> list[dict]:
    return [
        {"event": "fetcher_start", "fetcher": use, "entry_key": key, "targets": 1},
        {"event": "fetcher_result", "fetcher": use, "entry_key": key, "exit_code": exit_code},
    ]


@pytest.mark.parametrize("codes", [(1, 0), (0, 1)])
def test_two_entries_of_one_fetcher_have_a_row_each(codes):
    start = {"event": "run_start", "fetchers": ["x", "x"], "entry_keys": ["x", "x#1"]}
    rows, _ = show([start, *entry_events("x", codes[0]), *entry_events("x#1", codes[1])])
    words = {0: "OK", 1: "FAILED"}
    assert rows == {"x": words[codes[0]], "x#1": words[codes[1]]}


def test_a_run_that_dies_leaves_no_row_running():
    rows, _ = show([
        {"event": "run_start", "fetchers": ["a", "b", "c"], "entry_keys": ["a", "b", "c"]},
        *entry_events("a", 0, use="a"),
        {"event": "fetcher_start", "fetcher": "b", "entry_key": "b", "targets": 1},
        {"event": "_run_failed", "error": "disk full"},
    ])
    assert rows == {"a": "OK", "b": "STOPPED", "c": "STOPPED"}


@pytest.mark.parametrize(("ok", "failed"), [(199, 1), (1, 199)])
def test_the_bar_never_hides_the_smaller_side(ok, failed):
    results = [{"event": "fetcher_result", "fetcher": "x", "entry_key": "x", "exit_code": int(i < failed)}
               for i in range(ok + failed)]
    _, summary = show([
        {"event": "run_start", "fetchers": ["x"], "entry_keys": ["x"]},
        {"event": "fetcher_start", "fetcher": "x", "entry_key": "x", "targets": ok + failed, "fanout": True}, *results,
    ])
    bar = [str(span.style) for span in summary.spans if span.end <= 20]
    assert len(bar) == 2, "one colour for passed, one for failed"
