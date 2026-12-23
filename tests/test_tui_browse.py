"""TUI: Browse, which lists every fetcher with all the details of one."""

from __future__ import annotations

from pathlib import Path

import pytest

pytest.importorskip("textual", reason="TUI tests need the 'tui' extra")

from textual.widgets import Button, Input, Static  # noqa: E402

from framework import api  # noqa: E402
from framework.tui.modals import ConfirmModal, FormModal  # noqa: E402
from framework.tui.screens.setup.about import about_text  # noqa: E402
from framework.tui.screens.setup.add_tool import AddToolModal  # noqa: E402
from framework.tui.screens.setup.browse import BrowseModal, matching  # noqa: E402
from framework.tui.screens.setup.page import BROWSE, SetupPage  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def _no_dotenv(monkeypatch):
    monkeypatch.setattr(api, "sync_env", lambda *a, **k: None)
    monkeypatch.setattr(api, "value_sources", lambda root, names: {})


@pytest.fixture(scope="module")
def categories():
    return api.catalog(ROOT)["categories"]


@pytest.fixture
def path(tmp_path):
    api.dump_manifest(api.init_manifest(), tmp_path / "new.yaml", ROOT)
    return tmp_path / "new.yaml"


def _uses(path):
    return [e["use"] for e in api.read_manifest(path)["run"]["fetchers"]]


async def _settle(app, pilot):
    await pilot.pause()
    await app.workers.wait_for_complete()
    await pilot.pause()


async def _press(app, pilot, *keys):
    await pilot.press(*keys)
    await _settle(app, pilot)


def _about(app) -> str:
    return str(app.screen.query_one("#browse-about", Static).content)


def test_browse_lists_every_fetcher_and_describes_the_one_under_the_cursor(path, run_tui, categories):
    async def body(app, pilot):
        await _settle(app, pilot)
        await _press(app, pilot, "down", "enter")
        browse = app.screen
        assert isinstance(browse, BrowseModal)
        ids = [o.id for o in browse._list.options if not o.disabled]
        first = _about(app)
        await _press(app, pilot, "down")
        assert browse._current() == ids[1] and _about(app) != first and ids[1] in _about(app)
        return ids

    listed = run_tui(body, path)
    assert sorted(listed) == sorted(f["name"] for c in categories for f in c["fetchers"] if f["kind"] != "discovery")


def test_space_in_browse_ticks_at_once_and_leaves_no_empty_tool(path, run_tui):
    async def body(app, pilot):
        page = app.screen.query_one(SetupPage)
        await _press(app, pilot, "b")
        await _press(app, pilot, *"okta auth", "down", "space")
        assert _uses(path) == ["okta_authenticators"] and "1 ticked" in str(app.screen.query_one("#browse-count").content)
        assert str(app.screen.query_one("#browse-go", Button).label) == "Set up"
        await _press(app, pilot, "space")
        assert _uses(path) == []
        await _press(app, pilot, "escape")
        return page._new, page._place, isinstance(app.screen, BrowseModal)

    new, place, still = run_tui(body, path)
    assert new == [] and place == "add" and not still


def test_i_opens_the_details_of_a_fetcher_and_enter_there_adds_it(path, run_tui):
    async def body(app, pilot):
        page = app.screen.query_one(SetupPage)
        page.open_tool("okta")
        page._list.highlighted = page._list.get_option_index("pick:okta_authenticators")
        await _press(app, pilot, "i")
        assert app.screen._current() == "okta_authenticators" and _uses(path) == []
        assert "Sign in" in _about(app) and "What you get" in _about(app)
        await _press(app, pilot, "enter")
        assert page._list.current == "fetcher:okta_authenticators" and _uses(path) == ["okta_authenticators"]
        # From its page, and by its letter; closing comes back to the same page.
        await _press(app, pilot, "enter")
        page._list.highlighted = page._list.get_option_index("about")
        await _press(app, pilot, "enter")
        assert app.screen._current() == "okta_authenticators"
        await _press(app, pilot, "escape")
        await _press(app, pilot, "i")
        assert app.screen._current() == "okta_authenticators"
        await _press(app, pilot, "escape")
        return page._fetcher

    assert run_tui(body, path) == "okta_authenticators"


@pytest.mark.parametrize("how", ["enter", "space", "click"])
def test_enter_space_or_a_click_on_an_unticked_fetcher_ticks_it(path, run_tui, how):
    async def body(app, pilot):
        page = app.screen.query_one(SetupPage)
        page.open_tool("demo")
        page._list.highlighted = page._list.get_option_index("pick:demo_hello")
        await _settle(app, pilot)
        if how == "click":
            lines = [page._list.render_line(y).text for y in range(page._list.size.height)]
            await pilot.click("#setup-rows", offset=(8, next(y for y, t in enumerate(lines) if "[ ] Hello" in t)))
            await _settle(app, pilot)
        else:
            await _press(app, pilot, how)
        return isinstance(app.screen, BrowseModal), page._list.current

    assert run_tui(body, path) == (False, "fetcher:demo_hello") and _uses(path) == ["demo_hello"]


def test_unticking_a_customized_fetcher_in_browse_asks_first(path, run_tui, categories):
    m = api.read_manifest(path)
    api.add_fetchers(m, ["demo_hello"], ROOT, categories)
    m["run"]["fetchers"][0]["config"] = {"greeting": "mine"}
    m["run"]["fetchers"][0]["paramify"] = {"frequency": "DAILY"}
    api.dump_manifest(m, path, ROOT)

    async def body(app, pilot):
        await _press(app, pilot, "b")
        await _press(app, pilot, *"demo_hello", "down", "space")
        assert isinstance(app.screen, ConfirmModal) and _uses(path) == ["demo_hello"]
        app.screen.dismiss(True)
        await _settle(app, pilot)
        assert isinstance(app.screen, BrowseModal)
        row = app.screen._list.get_option("demo_hello").prompt
        return str(row), str(app.screen.query_one("#browse-go", Button).label)

    row, button = run_tui(body, path)
    assert row.startswith("[ ]") and button == "Add" and _uses(path) == []


def test_a_space_typed_in_the_filter_is_a_space(path, run_tui):
    async def body(app, pilot):
        await _press(app, pilot, "b")
        await _press(app, pilot, *"github pull request")
        assert app.screen._current() and "pull_request" in app.screen._current()
        await _press(app, pilot, "down", "right", "pagedown")
        assert app.screen.query_one("#browse-right").has_focus
        await _press(app, pilot, "left")
        assert app.screen._list.has_focus
        return app.screen.query_one("#browse-filter", Input).value

    assert run_tui(body, path) == "github pull request" and _uses(path) == []


def test_nothing_matching_cannot_be_ticked_or_added(path, run_tui):
    async def body(app, pilot):
        await _press(app, pilot, "slash")
        await _press(app, pilot, *"zzzz", "down", "space", "enter")
        assert isinstance(app.screen, BrowseModal) and _about(app) == ""
        assert app.screen.query_one("#browse-go", Button).disabled
        app.screen.query_one("#browse-filter", Input).value = ""
        await _settle(app, pilot)
        return _about(app)

    assert run_tui(body, path) and _uses(path) == []


def test_the_three_ways_to_choose_each_open(path, run_tui):
    async def body(app, pilot):
        page, opened = app.screen.query_one(SetupPage), []
        for row in ("add", "find", BROWSE):
            page._list.focus()
            page._list.highlighted = page._list.get_option_index(row)
            await _press(app, pilot, "enter")
            opened.append([type(s) for s in app.screen_stack[2:]])
            while len(app.screen_stack) > 2:
                await _press(app, pilot, "escape")
        return opened

    assert run_tui(body, path) == [[AddToolModal], [AddToolModal, FormModal], [BrowseModal]]


def test_a_name_comes_before_a_mention(categories):
    found = matching(categories, "mfa")
    names = [["mfa" in f["name"] for f in fetchers] for _, fetchers in found]
    assert any(names[0]) and all(row == sorted(row, reverse=True) for row in names)
    assert not matching(categories, "no such thing")


def test_every_fetcher_can_be_described(categories):
    fetchers = api.discover(ROOT)["fetchers"]
    for c in categories:
        for f in c["fetchers"]:
            text = about_text(f, c["name"], api.fetcher_details(ROOT, f["name"], fetchers)).plain
            assert f["name"] in text and "What you get" in text, f["name"]
