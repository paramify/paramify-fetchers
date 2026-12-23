"""The entry editor's pattern lists: the text form, the inherited platform list, and what a save writes."""

from __future__ import annotations

import asyncio
import functools
from pathlib import Path

import pytest

from framework import api, patterns

REPO_ROOT = Path(__file__).resolve().parents[1]
SIZE = (180, 50)
USE = "azure_key_vault_configuration"
BOUNDARY = [{"pattern": "location:regioneast", "reason": "Region outside the boundary"},
            "location:regionwest", "rg:rg-out-of-scope"]
BOUNDARY_LINES = "location:regioneast  # Region outside the boundary\nlocation:regionwest\nrg:rg-out-of-scope"


def test_editor_lines_round_trip_patterns_and_reasons():
    assert patterns.to_lines(BOUNDARY) == BOUNDARY_LINES
    items, problems = patterns.from_lines(BOUNDARY_LINES + "\n\n  rg:lab-*   #  Lab  \n")
    assert problems == []
    assert [it.as_manifest() for it in items] == [*BOUNDARY, {"pattern": "rg:lab-*", "reason": "Lab"}]
    assert patterns.from_lines("rg:a\n#  no pattern\n") == ([patterns.Item("rg:a")],
                                                            ["line 2 has a reason but no pattern"])


def test_an_emptied_list_stays_empty_only_while_the_category_lists_patterns():
    m = api.init_manifest()
    api.add_entry(m, USE)
    api.set_pattern_list(m, USE, "resource_exclusions", [patterns.Item("rg:a", "why")], "azure")
    assert m["run"]["fetchers"][0]["config"] == {"resource_exclusions": [{"pattern": "rg:a", "reason": "why"}]}
    api.set_pattern_list(m, USE, "resource_exclusions", [], "azure")
    assert m["run"]["fetchers"][0]["config"] == {}
    api.set_platform_config(m, "azure", "resource_exclusions", ["rg:b"])
    api.set_pattern_list(m, USE, "resource_exclusions", [], "azure")
    assert m["run"]["fetchers"][0]["config"] == {"resource_exclusions": []}


# --------------------------------------------------------------------------- #
# The TUI form
# --------------------------------------------------------------------------- #

def _manifest(tmp_path: Path, own=None, use=USE, field="resource_exclusions", platform=BOUNDARY) -> Path:
    m = api.init_manifest()
    api.set_output_dir(m, str(tmp_path / "evidence"))
    api.add_entry(m, use)
    api.set_platform_config(m, "azure", "resource_exclusions", platform)
    if own is not None:
        api.set_fetcher_config(m, use, field, own)
    path = tmp_path / "patterns-test.yaml"
    api.dump_manifest(m, path, REPO_ROOT)
    return path


def _open(on_setup, tmp_path: Path, own=None, text=None, save=True, use=USE, field="resource_exclusions", platform=BOUNDARY,
          read_only=None):
    """Open the list on the fetcher's page, optionally replace the list's text, save; return what it showed and the saved manifest."""
    pytest.importorskip("textual", reason="TUI tests need the 'tui' extra")
    from textual.widgets import Label, TextArea

    from framework.tui.app import FetcherApp
    from framework.tui.components.forms import FieldRow
    from framework.tui.modals import FormModal

    path = _manifest(tmp_path, own, use, field, platform)

    async def main():
        app = FetcherApp(manifest_path=str(path), root_override=str(REPO_ROOT))
        async with app.run_test(size=SIZE) as pilot:
            await pilot.pause()
            await on_setup(app, pilot, use, f"setting:{field}")
            assert isinstance(app.screen, FormModal)
            [row] = [r for r in app.screen.query(FieldRow) if r.spec["key"] == field]
            area = row.query_one(TextArea)
            shown = area.text, [str(lb.render()) for lb in app.screen.query(Label)]
            if read_only is not None:
                read_only.append(area.read_only)
            if callable(text):
                area.text = text(area.text)
            elif text is not None:
                area.text = text
            if save:
                await pilot.press("ctrl+s")
                await pilot.pause()
            return shown, isinstance(app.screen, FormModal)

    shown, still_open = asyncio.run(main())
    m = api.read_manifest(path)
    return shown, still_open, m["run"]["fetchers"][0].get("config") or {}, m["run"]["platforms"]["azure"]["config"]


@pytest.fixture
def _edit(on_setup):
    return functools.partial(_open, on_setup)


def test_an_entry_opens_on_the_platform_list_it_inherits_and_saving_it_unchanged_writes_nothing(tmp_path, _edit):
    (text, labels), still_open, entry, platform = _edit(tmp_path)
    assert text == BOUNDARY_LINES
    assert any("From Azure (3 patterns) until you change it here" in lb for lb in labels)
    assert any("rg:, location:, id: or tag: patterns" in lb for lb in labels)
    assert not still_open and entry == {} and platform["resource_exclusions"] == BOUNDARY


def test_an_edit_gives_the_entry_its_own_list_and_leaves_the_platform_list_alone(tmp_path, _edit):
    _, _, entry, platform = _edit(tmp_path, text=BOUNDARY_LINES + "\nrg:lab-*  # Lab")
    assert entry["resource_exclusions"] == [*BOUNDARY, {"pattern": "rg:lab-*", "reason": "Lab"}]
    assert platform["resource_exclusions"] == BOUNDARY


def test_clearing_an_inherited_list_writes_an_empty_one_so_the_platform_list_stops_applying(tmp_path, _edit):
    _, _, entry, _ = _edit(tmp_path, text="")
    assert entry == {"resource_exclusions": []}
    (text, labels), _, _, _ = _edit(tmp_path, own=[], save=False)
    assert text == "" and any("Empty here, so Azure's 3 patterns don't apply" in lb for lb in labels)


def test_an_entry_with_its_own_list_opens_on_it_and_says_what_it_replaces(tmp_path, _edit):
    (text, labels), _, entry, _ = _edit(tmp_path, own=[{"pattern": "rg:a", "reason": "why"}], save=False)
    assert text == "rg:a  # why"
    assert any("Only here. Replaces Azure's 3 patterns" in lb for lb in labels)


def test_a_pattern_the_field_refuses_keeps_the_form_open_and_writes_nothing(tmp_path, _edit):
    _, still_open, entry, _ = _edit(tmp_path, text="route:qa-*")
    assert still_open and entry == {}


def test_a_reason_on_several_lines_reads_as_one_line_so_it_never_becomes_a_pattern(tmp_path, _edit):
    assert patterns.to_lines([{"pattern": "staging", "reason": "Outside\n  boundary\n"}]) == "staging  # Outside boundary"
    own = [{"pattern": "staging", "reason": "Outside\nboundary"}]
    (text, _), _, entry, _ = _edit(tmp_path, own=own, text=lambda t: t + "\nqa",
                                   use="azure_dns_configuration", field="scope_exclusions")
    assert text == "staging  # Outside boundary"
    assert entry["scope_exclusions"] == [{"pattern": "staging", "reason": "Outside boundary"}, "qa"]


def test_a_referenced_list_shows_read_only_with_its_variable_and_a_save_keeps_it(tmp_path, _edit):
    read_only: list = []
    (text, labels), still_open, entry, _ = _edit(tmp_path, own="${env:SOME_LIST}", text=lambda t: t + "\nrg:x",
                                                 read_only=read_only)
    assert text == "${env:SOME_LIST}" and read_only == [True]
    assert any("Read from ${env:SOME_LIST}. To change it, edit SOME_LIST in .env" in lb for lb in labels)
    assert not still_open and entry == {"resource_exclusions": "${env:SOME_LIST}"}


def test_an_inherited_referenced_list_shows_read_only_and_a_save_writes_nothing(tmp_path, _edit):
    read_only: list = []
    (text, labels), still_open, entry, platform = _edit(tmp_path, platform="${env:AZ_EXCL}", text="rg:x",
                                                        read_only=read_only)
    assert text == "${env:AZ_EXCL}" and read_only == [True]
    assert any("From Azure, which reads it from ${env:AZ_EXCL}. To change it, edit AZ_EXCL" in lb for lb in labels)
    assert not still_open and entry == {} and platform["resource_exclusions"] == "${env:AZ_EXCL}"


def test_an_emptied_list_stays_empty_while_the_category_list_is_a_reference():
    m = api.init_manifest()
    api.add_entry(m, USE)
    api.set_platform_config(m, "azure", "resource_exclusions", "${env:AZ_EXCL}")
    api.set_pattern_list(m, USE, "resource_exclusions", [], "azure")
    assert m["run"]["fetchers"][0]["config"] == {"resource_exclusions": []}


# --------------------------------------------------------------------------- #
# .env: the TUI's validate reads a target variable kept only there, as the run does
# --------------------------------------------------------------------------- #

def _dotenv_root(tmp_path: Path, monkeypatch) -> tuple:
    """A repo root whose .env alone holds the variable a target reads, and a manifest with that target."""
    monkeypatch.delenv("PYTHON_DOTENV_DISABLED")
    monkeypatch.setattr(api, "_FILLED_FROM_DOTENV", {})
    monkeypatch.setenv("TUI_SUB", "x")  # set first, so the undo also removes what refresh_env sets
    monkeypatch.delenv("TUI_SUB")
    root = tmp_path / "repo"
    root.mkdir()
    for name in ("fetchers", "framework"):
        (root / name).symlink_to(REPO_ROOT / name)
    (root / ".env").write_text("TUI_SUB=00000000-0000-0000-0000-000000000001\n")
    m = api.init_manifest()
    api.set_output_dir(m, str(tmp_path / "evidence"))
    api.add_entry(m, USE)
    api.add_target(m, USE, {"subscription_id": "${env:TUI_SUB}"})
    path = root / "refs.yaml"
    api.dump_manifest(m, path, root)
    # Without .env read first, validate refuses the target.
    assert api.validate(api.read_manifest(path), root) == [
        f"{USE} target[0]: subscription_id reads ${{env:TUI_SUB}}, which is unset or empty"]
    return root, path


def test_the_setup_page_reads_a_target_variable_kept_in_dotenv(tmp_path, monkeypatch):
    pytest.importorskip("textual", reason="TUI tests need the 'tui' extra")
    from framework.tui.app import FetcherApp
    from framework.tui.screens.setup.page import SetupPage

    root, path = _dotenv_root(tmp_path, monkeypatch)

    async def main():
        app = FetcherApp(manifest_path=str(path), root_override=str(root))
        async with app.run_test(size=SIZE) as pilot:
            await pilot.pause()
            await pilot.press("1")
            await pilot.pause()
            page = app.screen.query_one(SetupPage)
            return page._problems + [n for v in page.views for n in v.needs]

    assert asyncio.run(main()) == []


def test_the_run_page_reads_a_target_variable_kept_in_dotenv_before_its_check(tmp_path, monkeypatch):
    pytest.importorskip("textual", reason="TUI tests need the 'tui' extra")
    from framework.tui.app import FetcherApp
    from framework.tui.modals import ConfirmModal
    from framework.tui.screens.run import RunPage

    root, path = _dotenv_root(tmp_path, monkeypatch)
    started: list = []
    monkeypatch.setattr(RunPage, "_start_run", lambda self: started.append(True))

    async def main():
        app = FetcherApp(manifest_path=str(path), root_override=str(root))
        async with app.run_test(size=SIZE) as pilot:
            await pilot.pause()
            await pilot.press("2")
            await pilot.pause()
            page = app.screen.query_one(RunPage)
            # The panel's own check read .env already; the run page must not lean on it.
            monkeypatch.delenv("TUI_SUB", raising=False)
            api._FILLED_FROM_DOTENV.pop("TUI_SUB", None)
            page.action_run_manifest()
            await pilot.pause()
            return isinstance(app.screen, ConfirmModal)

    asked = asyncio.run(main())
    assert (started, asked) == ([True], False)
