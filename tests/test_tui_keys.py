"""TUI key-routing regression tests, driven through Textual's pilot.

The footer hint bar is a promise: every key it advertises must reach its action
from the focus the app actually lands on. That promise is easy to break silently,
because a page's BINDINGS only fire while focus is *inside* that page — so a
dropped focus, a stolen key, or an unhandled Enter turns a documented shortcut
into a no-op with no error anywhere. These lock in the invariants:

  * each tab focuses a widget inside its own page (so page keys are live)
  * pressing the number of the tab you're already on keeps that focus
  * ctrl+p belongs to the Paramify page, not Textual's command palette
  * enter does something wherever the footer says it does
  * enter in a confirm dialog means the safe answer
  * a focused text field eats the global keys (documented, not fixed — esc is
    the way out, which is why the footer lists it)
  * left/right walk a button row, and up/down walk the list a filter filters —
    without stealing either from the widgets that already bind them

Written sync (asyncio.run per test) so the suite needs no async pytest plugin.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

pytest.importorskip("textual", reason="TUI tests need the 'tui' extra")

from textual.widgets import Button, Input, TabbedContent  # noqa: E402

from framework import api  # noqa: E402
from framework.tui.modals import ConfirmModal, FormModal  # noqa: E402
from framework.tui.screens.evidence import EvidencePage  # noqa: E402
from framework.tui.screens.paramify import ParamifyPage  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[1]


def _write_manifest(tmp_path: Path, fetchers: int = 1) -> Path:
    """A real, schema-valid manifest with `fetchers` discovered entries and its
    evidence under tmp_path (nothing here touches the repo's own evidence/)."""
    catalog = api.catalog(REPO_ROOT)
    names = [f["name"] for c in catalog["categories"] for f in c["fetchers"]][:fetchers]
    assert names, "no fetchers discovered — cannot build a test manifest"
    manifest = api.init_manifest()
    api.set_output_dir(manifest, str(tmp_path / "evidence"))
    for name in names:
        api.add_entry(manifest, name)
    path = tmp_path / "keys-test.yaml"
    api.dump_manifest(manifest, path, REPO_ROOT)
    return path


def _fake_run(tmp_path: Path, *, files: int = 1) -> None:
    """Plant one completed run under the manifest's output dir, as api.list_runs
    expects to find it (metadata + the output files its invocations name)."""
    run_dir = tmp_path / "evidence" / "run-2026-07-30T00-00-00Z"
    run_dir.mkdir(parents=True)
    outputs = [f"evidence_{i}.json" for i in range(files)]
    for name in outputs:
        (run_dir / name).write_text(json.dumps({"payload": {"ok": True}}))
    (run_dir / "_run_metadata.json").write_text(
        json.dumps({
            "started_at": "2026-07-30T00:00:00Z",
            "completed_at": "2026-07-30T00:00:10Z",
            "invocations": [
                {"fetcher_name": "test_fetcher", "exit_code": 0, "outputs": outputs}
            ],
        })
    )



def _focus_id(app) -> str | None:
    return None if app.focused is None else app.focused.id


# --------------------------------------------------------------------------- #
# focus: every tab must land inside its own page, or its BINDINGS are dead
# --------------------------------------------------------------------------- #

def test_each_tab_focuses_a_widget_in_its_own_page(tmp_path, run_tui, stub_paramify_status):
    stub_paramify_status()
    manifest = _write_manifest(tmp_path)

    async def body(app, pilot):
        landed = {}
        for key, tab in zip("1234", app.screen.TAB_IDS):
            await pilot.press(key)
            await pilot.pause()
            assert app.screen.query_one(TabbedContent).active == tab
            assert app.focused is not None, f"tab {tab} left focus cleared"
            landed[tab] = _focus_id(app)
            # the focused widget must live inside the active pane, so the page's
            # own bindings (a/e/x, ctrl+r, ...) resolve
            pane = app.screen.query_one(TabbedContent).active_pane
            assert app.focused in pane.walk_children(), f"{tab} focused outside its pane"
        return landed

    landed = run_tui(body, manifest)
    assert landed == {
        "tab-setup": "setup-tools",
        "tab-run": "run-rows",
        "tab-results": "evidence-runs",
        "tab-paramify": "pf-grid",
    }


def test_the_brackets_go_through_a_tabs_views(tmp_path, run_tui, stub_paramify_status):
    stub_paramify_status()

    async def body(app, pilot):
        landed = {}
        for key in ("3", "4"):
            await pilot.press(key)
            await pilot.pause()
            landed[key] = []
            for _ in range(3):
                await pilot.press("right_square_bracket")
                await pilot.pause()
                landed[key].append(_focus_id(app))
        return landed

    landed = run_tui(body, _write_manifest(tmp_path))
    assert landed["3"] == ["vs-fetchers", "evidence-runs", "vs-fetchers"]
    assert landed["4"][1:] == ["issues-summary", "pf-grid"] and landed["4"][0] in ("pf-cap-grid", "pf-cap-error")


def test_enter_on_paramify_lists_the_actions_by_name(tmp_path, monkeypatch, run_tui, stub_paramify_status):
    """Nobody has to know the letters."""
    stub_paramify_status()
    calls = []
    monkeypatch.setattr(ParamifyPage, "action_upload_run", lambda self: calls.append(1))

    async def body(app, pilot):
        await pilot.press("4")
        await app.workers.wait_for_complete()
        await pilot.pause()
        await pilot.press("enter")
        await pilot.pause()
        await pilot.press(*"upload")
        await pilot.press("enter")
        await app.workers.wait_for_complete()
        await pilot.pause()

    run_tui(body, _write_manifest(tmp_path))
    assert calls == [1]


def test_repeat_tab_press_keeps_pane_focus(tmp_path, run_tui):
    """Pressing the number of the tab you're on used to clear focus, killing
    every page binding until you pressed escape or another tab."""
    manifest = _write_manifest(tmp_path)

    async def body(app, pilot):
        await pilot.press("1")
        await pilot.pause()
        await pilot.press("1")
        await pilot.pause()
        assert _focus_id(app) == "setup-tools"
        # and a page-level binding still resolves
        await pilot.press("tab")
        await pilot.pause()
        return _focus_id(app)

    assert run_tui(body, manifest) == "setup-rows"


# --------------------------------------------------------------------------- #
# bindings: keys the footer advertises must reach their action
# --------------------------------------------------------------------------- #

def test_ctrl_p_opens_no_palette_and_page_keys_reach_the_page(tmp_path, monkeypatch, run_tui, stub_paramify_status):
    """Textual claims ctrl+p for its command palette as a priority binding, which
    outranks the focused widget — ENABLE_COMMAND_PALETTE=False keeps it off."""
    stub_paramify_status()
    manifest = _write_manifest(tmp_path)
    calls = []
    monkeypatch.setattr(ParamifyPage, "action_sync_scripts", lambda self: calls.append(1))

    async def body(app, pilot):
        await pilot.press("4")
        await app.workers.wait_for_complete()
        await pilot.pause()
        await pilot.press("ctrl+p")
        await pilot.pause()
        await pilot.press("s")
        await pilot.pause()
        # no palette overlay was pushed over the workspace
        return len(calls), [type(s).__name__ for s in app.screen_stack]

    count, stack = run_tui(body, manifest)
    assert count == 1, "s should reach the page's scripts sync"
    assert stack == ["Screen", "WorkspaceScreen"]


def test_a_focused_field_swallows_the_global_keys(tmp_path, run_tui):
    """A digit or a letter typed in a filter is text, not a tab switch or quit; esc is the way out."""
    async def body(app, pilot):
        await pilot.press("slash", "3", "q")
        await pilot.pause()
        typed = app.screen.query_one("#picker-filter", Input).value
        await pilot.press("escape")
        await pilot.pause()
        return typed, app.screen.query_one(TabbedContent).active, app.is_running

    assert run_tui(body, _write_manifest(tmp_path)) == ("3q", "tab-setup", True)


def test_enter_on_a_run_drills_into_its_files(tmp_path, run_tui):
    manifest = _write_manifest(tmp_path)
    _fake_run(tmp_path, files=2)

    async def body(app, pilot):
        await pilot.press("3")
        await pilot.pause()
        assert _focus_id(app) == "evidence-runs"
        assert len(app.screen.query_one(EvidencePage)._rows) == 3  # a heading and two files
        await pilot.press("enter")
        await pilot.pause()
        return _focus_id(app)

    assert run_tui(body, manifest) == "evidence-files"


# --------------------------------------------------------------------------- #
# the Input trap: documented behaviour, asserted so it can't drift silently
# --------------------------------------------------------------------------- #

# --------------------------------------------------------------------------- #
# safety: enter must not mean "yes, delete it"
# --------------------------------------------------------------------------- #

def test_confirm_modal_enter_means_no(tmp_path, run_tui):
    manifest = _write_manifest(tmp_path)

    async def body(app, pilot):
        results = []
        app.push_screen(ConfirmModal("Remove 'x' from the manifest?"), results.append)
        await pilot.pause()
        focused = _focus_id(app)
        await pilot.press("enter")
        await pilot.pause()
        return focused, results

    focused, results = run_tui(body, manifest)
    assert focused == "no"
    assert results == [False]


def test_confirm_modal_y_still_confirms(tmp_path, run_tui):
    manifest = _write_manifest(tmp_path)

    async def body(app, pilot):
        results = []
        app.push_screen(ConfirmModal("Remove 'x' from the manifest?"), results.append)
        await pilot.pause()
        await pilot.press("y")
        await pilot.pause()
        return results

    assert run_tui(body, manifest) == [True]


# --------------------------------------------------------------------------- #
# arrow keys: a button row is a left-right choice, a filter box is above a list
# --------------------------------------------------------------------------- #

def test_confirm_modal_arrows_walk_the_button_row(tmp_path, run_tui):
    """Yes/No reads as a left-right choice, so it must answer to left and right.
    Textual gives Button no horizontal navigation — tab was the only way across."""
    manifest = _write_manifest(tmp_path)

    async def body(app, pilot):
        results = []
        app.push_screen(ConfirmModal("Remove 'x' from the manifest?"), results.append)
        await pilot.pause()
        seen = [_focus_id(app)]          # AUTO_FOCUS lands on the safe answer
        for key in ("left", "left", "right"):
            await pilot.press(key)
            await pilot.pause()
            seen.append(_focus_id(app))
        await pilot.press("enter")
        await pilot.pause()
        return seen, results

    seen, results = run_tui(body, manifest)
    assert seen == ["no", "yes", "no", "yes"], "arrows did not walk (and wrap) the row"
    assert results == [True], "enter did not press the button the arrows landed on"


def test_form_modal_arrows_walk_buttons_but_a_field_keeps_its_cursor(tmp_path, run_tui):
    """The guard that makes the row bindings safe: they live on the modal, so an
    Input still claims left/right for its own cursor and never moves focus."""
    manifest = _write_manifest(tmp_path)
    spec = {"key": "region", "kind": "text", "value": "us-east-1"}

    async def body(app, pilot):
        app.push_screen(FormModal("Edit entry", {"config": [spec]}))
        await pilot.pause()
        field = app.screen.query_one("#field-input", Input)
        in_field = _focus_id(app)
        # Input selects its value on focus; end collapses that to a known cursor.
        await pilot.press("end")
        await pilot.pause()
        at_end = field.cursor_position
        await pilot.press("left")
        await pilot.pause()
        moved_cursor = field.cursor_position
        still_in_field = _focus_id(app)
        # now put focus on the row and check the arrows do work there
        app.screen.query_one("#save", Button).focus()
        await pilot.pause()
        await pilot.press("right")
        await pilot.pause()
        return in_field, at_end, moved_cursor, still_in_field, _focus_id(app)

    in_field, at_end, moved, still, on_row = run_tui(body, manifest)
    assert in_field == "field-input" and still == "field-input", "left stole focus from a field"
    assert moved == at_end - 1, "left did not move the text cursor"
    assert on_row == "cancel", "right did not cross the button row"


def test_disabled_buttons_are_skipped(tmp_path, run_tui):
    """Arrows must not strand focus on a button that cannot take it."""
    manifest = _write_manifest(tmp_path)

    async def body(app, pilot):
        app.push_screen(ConfirmModal("Remove 'x' from the manifest?"))
        await pilot.pause()
        app.screen.query_one("#yes", Button).disabled = True
        app.screen.query_one("#no", Button).focus()
        await pilot.pause()
        await pilot.press("left")
        await pilot.pause()
        return _focus_id(app)

    assert run_tui(body, manifest) == "no"


# --------------------------------------------------------------------------- #
# The console resolves a manifest the same way the CLI does
# --------------------------------------------------------------------------- #

def test_launch_resolves_a_bare_manifest_name(monkeypatch, tmp_path):
    """--manifest demo must find manifests/demo.yaml, as -f demo does.

    The app took the string verbatim, and read_manifest returns an EMPTY
    manifest for a path that is not there — so the console opened blank with no
    warning and the first edit wrote a brand-new ./demo.
    """
    from framework.tui import __main__ as tui_main

    (tmp_path / "fetchers").mkdir()
    (tmp_path / "framework").mkdir()
    (tmp_path / "manifests").mkdir()
    real = tmp_path / "manifests" / "demo.yaml"
    real.write_text("run:\n  output_dir: ./evidence\n  fetchers: []\n")

    seen = {}
    monkeypatch.setattr(tui_main, "FetcherApp",
                        lambda **kw: type("A", (), {"run": lambda self: seen.update(kw)})())
    monkeypatch.chdir(tmp_path)

    tui_main.launch("demo")
    assert seen["manifest_path"] == str(real.resolve())


def test_launch_refuses_a_manifest_that_does_not_exist(monkeypatch, tmp_path):
    from framework.tui import __main__ as tui_main

    (tmp_path / "fetchers").mkdir()
    (tmp_path / "framework").mkdir()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(tui_main, "FetcherApp",
                        lambda **kw: type("A", (), {"run": lambda self: None})())

    with pytest.raises(SystemExit, match="no such manifest"):
        tui_main.launch("ghost")


