"""TUI: text from a manifest, a workspace, a fetcher or an error shows as written.

Textual reads a plain str as console markup nearly everywhere it draws one, so a
"[" in a name would vanish, raise MarkupError or attach an action to the text.
Each test puts such a name where that text comes from and reads it back.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
import yaml

pytest.importorskip("textual", reason="TUI tests need the 'tui' extra")

from rich.text import Text  # noqa: E402
from textual.app import App  # noqa: E402
from textual.widgets import Button, Label, Select, Static, Tree  # noqa: E402

from framework.tui import modals, render  # noqa: E402
from framework.tui.app import FetcherApp  # noqa: E402
from framework.tui.components.chrome import AppHeader  # noqa: E402
from framework.tui.components.forms import FieldRow  # noqa: E402
from framework.tui.components.table import DataTable  # noqa: E402

UNMATCHED = "[/nope]"  # raises MarkupError when parsed
ACTION = "[@click=app.bell]x[/]"  # a click runs an app action when parsed
NAMES = [UNMATCHED, ACTION]


def _screen(app) -> str:
    """What the terminal shows, one line per row."""
    return "\n".join(strip.text for strip in app.screen._compositor.render_strips())


def _plain(widget) -> str:
    return widget.visual.plain


async def _settle(pilot) -> None:
    for _ in range(3):
        await pilot.pause()


def _in_app(body, *widgets, size=(120, 40)):
    class Host(App):
        bells = 0

        def compose(self):
            yield from widgets

        def action_bell(self) -> None:
            self.bells += 1

    async def main():
        app = Host()
        async with app.run_test(size=size) as pilot:
            await _settle(pilot)
            return await body(app, pilot)

    return asyncio.run(main())


def _manifest(tmp_path, name="m.yaml", **run) -> Path:
    path = tmp_path / name
    run = {"output_dir": str(tmp_path / "evidence"), "fetchers": [{"use": "demo_hello"}], **run}
    path.write_text(yaml.safe_dump({"run": run}))
    return path


# -- the shared table ------------------------------------------------------- #

@pytest.mark.parametrize("name", NAMES)
def test_table_cells_and_headings_show_as_written(name):
    async def body(app, pilot):
        table = app.query_one(DataTable)
        first, _ = table.add_columns(f"h{name}", "second")
        row = table.add_row(f"a{name}", Text("styled"))
        await _settle(pilot)
        added = _screen(app)
        table.update_cell(row, first, f"b{name}", update_width=True)
        await _settle(pilot)
        updated = _screen(app)
        table.update_cell_at((0, 1), f"c{name}", update_width=True)
        await _settle(pilot)
        return added, updated, _screen(app)

    added, updated, last = _in_app(body, DataTable())
    assert f"h{name}" in added and f"a{name}" in added and "styled" in added
    assert f"b{name}" in updated
    assert f"c{name}" in last


def test_a_cell_of_several_lines_takes_the_width_of_its_first():
    async def body(app, pilot):
        table = app.query_one(DataTable)
        table.add_columns("a", "b")
        table.add_row("one\na longer line", "z")
        await _settle(pilot)
        return _screen(app).splitlines()[1].split()

    assert _in_app(body, DataTable(), size=(12, 5)) == ["one", "z"]


def test_clicking_a_table_cell_runs_no_action():
    async def body(app, pilot):
        table = app.query_one(DataTable)
        table.add_column("name")
        table.add_row(ACTION)
        await _settle(pilot)
        for x in range(1, 6):
            await pilot.click(DataTable, offset=(x, 1))
        await _settle(pilot)
        return app.bells

    assert _in_app(body, DataTable()) == 0


# -- dialogs ---------------------------------------------------------------- #

def _dialogs(name):
    spec = {"key": "k", "label": f"label{name}", "kind": "text", "help": f"help{name}", "required": True}
    note = {"key": "p", "label": f"list{name}", "kind": "patterns", "note": f"note{name}"}
    env = {"key": "s", "label": f"secret{name}", "kind": "secret"}
    select = {"key": "c", "kind": "select", "options": [(f"option{name}", "v")], "value": "v"}
    return {
        "form": (modals.FormModal(f"title{name}", {"config": [spec, note], "secrets": [env, select]}, f"sub{name}"),
                 ["title", "sub", "label", "help", "list", "note", "secret", "option"]),
        "picker": (modals.PickerModal(f"title{name}", [("a", f"choice{name}")], f"sub{name}"),
                   ["title", "sub", "choice"]),
        "targets": (modals.TargetsModal(f"title{name}", [f"field{name}"], lambda: [[f"value{name}"]],
                                        None, None, None, f"sub{name}"),
                    ["title", "sub", "field", "value"]),
        "report": (modals.ReportModal(f"text{name}", f"title{name}", f"sub{name}", f"ask{name}", "Send"),
                   ["title", "sub", "text", "ask"]),
        "preview": (modals.PreviewModal(f"text{name}", f"title{name}"), ["title", "text"]),
    }


@pytest.mark.parametrize("name", NAMES)
@pytest.mark.parametrize("dialog", ["form", "picker", "targets", "report", "preview"])
def test_dialog_text_shows_as_written(dialog, name):
    async def body(app, pilot):
        modal, parts = _dialogs(name)[dialog]
        app.push_screen(modal)
        await _settle(pilot)
        return _screen(app), parts

    shown, parts = _in_app(body, size=(120, 60))
    assert [p for p in parts if f"{p}{name}" not in shown] == []


def test_choosing_an_option_runs_no_action():
    async def body(app, pilot):
        chosen = []
        app.push_screen(modals.PickerModal("Pick", [("a", ACTION)]), chosen.append)
        await _settle(pilot)
        await pilot.click("#picker-list", offset=(2, 1))  # the "x" when parsed
        await _settle(pilot)
        return chosen, app.bells

    assert _in_app(body) == (["a"], 0)


def test_a_required_field_keeps_its_mark():
    async def body(app, pilot):
        return _plain(app.query_one(".field-label", Label))

    row = FieldRow({"key": "k", "required": True, "help": "what it is"})
    assert _in_app(body, row) == "k *  what it is"


def test_typing_in_an_open_dropdown_picks_the_matching_option():
    async def body(app, pilot):
        select = app.query_one(Select)
        select.focus()
        await pilot.press("enter")
        await _settle(pilot)
        shown = _screen(app)
        await pilot.press("m", "enter")
        await _settle(pilot)
        return shown, select.value

    row = FieldRow({"key": "k", "kind": "select", "options": [("daily", "D"), (ACTION, "A"), ("monthly", "M")]})
    shown, value = _in_app(body, row)
    assert ACTION in shown
    assert value == "M"


# -- the app ---------------------------------------------------------------- #

def _with_toasts(body, manifest):
    """run_tui with the notifications drawn, which run_test leaves out by default."""
    async def main():
        app = FetcherApp(manifest_path=str(manifest))
        async with app.run_test(size=(120, 40), notifications=True) as pilot:
            await _settle(pilot)
            return await body(app, pilot)

    return asyncio.run(main())


@pytest.mark.parametrize("name", NAMES)
def test_notifications_show_as_written(tmp_path, name):
    async def body(app, pilot):
        app.notify(f"app{name}")
        app.screen.notify(f"screen{name}", timeout=9)
        app.screen.query_one("#manifest-owner").notify(f"widget{name}")
        await _settle(pilot)
        return _screen(app)

    shown = _with_toasts(body, _manifest(tmp_path))
    assert [who for who in ("app", "screen", "widget") if f"{who}{name}" not in shown] == []


def test_the_quit_hint_still_reads_as_text(tmp_path):
    async def body(app, pilot):
        await pilot.press("tab")  # out of the filter, where ctrl+c copies
        await pilot.press("ctrl+c")
        await _settle(pilot)
        return _screen(app)

    shown = _with_toasts(body, _manifest(tmp_path))
    assert "to quit the app" in shown and "[b]" not in shown


@pytest.mark.parametrize("name", NAMES)
def test_an_opened_manifest_shows_its_values_as_written(tmp_path, run_tui, name):
    path = _manifest(
        tmp_path, fetchers=[{"use": f"use{name}"}], schedule={"every": f"every{name}"},
        paramify={"owner": f"owner{name}", "stack": "s", "stack_name": f"stack{name}"})

    async def body(app, pilot):
        await _settle(pilot)
        labels = [app.screen.query_one(f"#manifest-{b}", Button).label.plain for b in ("owner", "stack", "schedule")]
        return labels, _screen(app)

    labels, shown = run_tui(body, path)
    assert labels[0] == f"owner{name}"
    assert f"stack{name}" in labels[1]
    assert labels[2] == f"every{name}"
    assert f"use{name}" in shown


def test_the_header_shows_the_manifest_file_name_as_written(tmp_path, run_tui):
    async def body(app, pilot):
        await _settle(pilot)
        return _plain(app.screen.query_one(AppHeader).query_one("#app-header-crumb", Static))

    assert "[@click=app.bell]x.yaml" in run_tui(body, _manifest(tmp_path, name="[@click=app.bell]x.yaml"))


@pytest.mark.parametrize("name", NAMES)
def test_a_failure_reason_shows_as_written_in_the_run_table(tmp_path, run_tui, name):
    from framework.tui.screens.run import RunPage

    async def body(app, pilot):
        await pilot.press("2")
        await _settle(pilot)
        page = app.screen.query_one(RunPage)
        page._set_empty(False)
        page._state[f"use{name}"] = {"status": "queued"}
        page._paint_row(f"use{name}")
        page._state[f"use{name}"] = {"status": "error", "reason": f"reason{name}"}
        page._paint_row(f"use{name}")
        await _settle(pilot)
        return _screen(app)

    shown = run_tui(body, _manifest(tmp_path))
    assert f"use{name}" in shown and f"reason{name}" in shown


@pytest.mark.parametrize("name", NAMES)
def test_a_recorded_run_shows_as_written_on_the_evidence_page(tmp_path, run_tui, name, monkeypatch):
    from framework.tui.screens import evidence

    run = {"dir": str(tmp_path), "run_id": f"run{name}", "completed_at": f"at{name}", "ok": 1, "fail": 0,
           "files": [{"name": f"file{name}", "path": str(tmp_path / "f"), "fetcher": f"use{name}",
                      "target": {"id": name}, "exit_code": 0}]}
    monkeypatch.setattr(evidence.api, "list_runs", lambda out: [run])

    async def body(app, pilot):
        await pilot.press("3")
        await _settle(pilot)
        title = app.screen.query_one("#evidence-right")._border_title
        table = app.screen.query_one("#evidence-files", DataTable)
        return title.plain, [cell.plain for cell in table.get_row_at(0)], _screen(app)

    title, cells, shown = run_tui(body, _manifest(tmp_path))
    assert title == f"run{name}  ✓ 1  ✗ 0"
    assert cells == [f"file{name}", f"use{name}", f"id={name}", "0"]
    assert f"run{name}" in shown


@pytest.mark.parametrize("name", NAMES)
def test_the_validators_panel_title_shows_as_written(tmp_path, run_tui, name, monkeypatch):
    from framework.tui.screens.validators import ValidatorsPage

    async def body(app, pilot):
        await pilot.press("4")
        await _settle(pilot)
        page = app.screen.query_one(ValidatorsPage)
        item = {"name": f"use{name}", "ref": f"ref{name}", "source": "community", "available": [], "entry": {}}
        monkeypatch.setattr(page, "_current", lambda: item)
        page._draw_validators()
        return page.query_one("#vs-right")._border_title.plain

    assert run_tui(body, _manifest(tmp_path)) == f"use{name}  ·  ref{name}  ·  community fetcher"


@pytest.mark.parametrize("name", NAMES)
def test_a_catalog_category_and_contract_show_as_written(name):
    from framework.tui.screens.catalog import CatalogPanel

    fetcher = {"name": "demo", "category": f"cat{name}", "config": [
        {"name": f"field{name}", "type": "string", "default": f"default{name}", "description": f"about{name}"}]}

    async def body(app, pilot):
        app.catalog_data = {"categories": [{"name": f"cat{name}", "fetchers": [fetcher]}]}
        panel = app.query_one(CatalogPanel)
        panel.rebuild()
        nodes = [n.label.plain for kind in panel.query_one(Tree).root.children for n in kind.children]
        app.console.width = 200
        with app.console.capture() as out:
            app.console.print(render.fetcher_detail(fetcher))
        return nodes, out.get()

    nodes, detail = _in_app(body, CatalogPanel())
    assert nodes == [f"cat{name}  (1)"]
    assert all(f"{part}{name}" in detail for part in ("field", "default", "about"))
