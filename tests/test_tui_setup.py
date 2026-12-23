"""TUI: the Set up tab, driven by its keys the way a new user meets it."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
import yaml

pytest.importorskip("textual", reason="TUI tests need the 'tui' extra")

from textual import events  # noqa: E402
from textual.widgets import Input, Static, TabbedContent  # noqa: E402

from framework import api, envgen  # noqa: E402
from framework.tui.components.forms import FieldRow, PasteInput  # noqa: E402
from framework.tui.modals import ConfirmModal, FormModal  # noqa: E402
from framework.tui.screens.setup.page import SetupPage  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
SECRET = "ghp_neverShowThis123"


@pytest.fixture(autouse=True)
def _dotenv(monkeypatch):
    """Values saved to the test's own .env count, as they do for a user."""
    monkeypatch.delenv("PYTHON_DOTENV_DISABLED", raising=False)
    monkeypatch.setattr(api, "_FILLED_FROM_DOTENV", {})
    before = dict(os.environ)
    for name in ("GITHUB_TOKEN", "OKTA_API_TOKEN", "OKTA_ORG_URL"):
        monkeypatch.delenv(name, raising=False)
    yield
    for name in set(os.environ) - set(before):
        del os.environ[name]


@pytest.fixture
def path(tmp_path):
    m = api.init_manifest()
    api.set_output_dir(m, str(tmp_path / "evidence"))
    api.dump_manifest(m, tmp_path / "new.yaml", ROOT)
    return tmp_path / "new.yaml"


def _with(path, *names, targets=None, tool="github"):
    m = api.read_manifest(path)
    api.add_fetchers(m, names, ROOT)
    if targets:
        api.set_shared_targets(m, tool, targets, ROOT)
    api.dump_manifest(m, path, ROOT)
    return path


GH = [f["name"] for c in api.catalog(ROOT)["categories"] if c["name"] == "github" for f in c["fetchers"]][:3]
ACME = {"org": "acme", "secrets": {"token": "${env:GITHUB_TOKEN}"}}


def _entries(path):
    return yaml.safe_load(path.read_text())["run"].get("fetchers") or []


def _screen(app) -> str:
    """Every character on the screen."""
    return "\n".join("".join(seg.text for seg in strip) for strip in app.screen._compositor.render_strips())


def _text(app, selector) -> str:
    return str(app.screen.query_one(selector, Static).content)


async def _type(pilot, text):
    await pilot.press(*("underscore" if c == "_" else "minus" if c == "-" else "full_stop" if c == "." else
                        "colon" if c == ":" else "slash" if c == "/" else c for c in text))


async def _settle(app, pilot):
    await pilot.pause()
    await pilot.pause()


async def _goto(app, pilot, row_id):
    page = app.screen.query_one(SetupPage)
    page._list.focus()
    page._list.highlighted = page._list.get_option_index(row_id)
    await _settle(app, pilot)


def test_a_new_user_gets_to_ready_with_the_arrows_enter_and_space(path, run_tui):
    """Empty manifest to ready to run: add a tool, tick a fetcher, name the organization and paste the token."""
    async def body(app, pilot):
        page = app.screen.query_one(SetupPage)
        await _settle(app, pilot)
        assert "Start by adding a tool" in _text(app, "#setup-overall")
        await pilot.press("enter")
        await _settle(app, pilot)
        await _type(pilot, "github")
        await pilot.press("enter")
        await _settle(app, pilot)
        assert page._place == "github" and "Tick what to collect" in _text(app, "#setup-status")
        await pilot.press("space")
        await _settle(app, pilot)
        assert "Needs organization" in _text(app, "#setup-status")
        await _goto(app, pilot, "target:add")
        await pilot.press("enter")
        await _settle(app, pilot)
        await _type(pilot, "acme")
        await pilot.press("enter")
        await _type(pilot, "tok123")
        await pilot.press("enter")
        await _settle(app, pilot)
        assert not isinstance(app.screen, FormModal)
        return _text(app, "#setup-status"), _screen(app)

    status, screen = run_tui(body, path)
    assert status == "Ready to run"
    assert "tok123" not in screen
    assert _entries(path)[0]["targets"] == [ACME]
    assert envgen.assigned(api.env_file(ROOT).read_text())["GITHUB_TOKEN"] == "tok123"
    assert "tok123" not in path.read_text()


def test_a_credential_is_never_on_screen_and_replacing_one_asks_first(path, run_tui):
    _with(path, "okta_authenticators", tool="okta")

    async def paste(app, pilot, value):
        await _goto(app, pilot, "cred:OKTA_API_TOKEN")
        await pilot.press("enter")
        await _settle(app, pilot)
        app.screen.query_one(PasteInput).post_message(events.Paste(value))
        await _settle(app, pilot)
        seen = _screen(app)
        await pilot.press("enter")
        await _settle(app, pilot)
        return seen + _screen(app)

    async def body(app, pilot):
        app.screen.query_one(SetupPage).open_tool("okta")
        await _settle(app, pilot)
        seen = await paste(app, pilot, SECRET + "\n")
        first = envgen.assigned(api.env_file(ROOT).read_text())["OKTA_API_TOKEN"]
        seen += await paste(app, pilot, "other-one")
        asked = isinstance(app.screen, ConfirmModal)
        kept = envgen.assigned(api.env_file(ROOT).read_text())["OKTA_API_TOKEN"]
        await pilot.press("y")
        await _settle(app, pilot)
        return seen + _screen(app), first, asked, kept

    seen, first, asked, kept = run_tui(body, path)
    assert (first, asked, kept) == (SECRET, True, SECRET)
    assert envgen.assigned(api.env_file(ROOT).read_text())["OKTA_API_TOKEN"] == "other-one"
    assert SECRET not in seen and "other-one" not in seen and "Saved to .env as OKTA_API_TOKEN" in seen


def test_a_pasted_key_keeps_all_its_lines(path, run_tui):
    key = "-----BEGIN KEY-----\nabc\ndef\n-----END KEY-----"
    _with(path, "okta_authenticators", tool="okta")

    async def body(app, pilot):
        app.screen.query_one(SetupPage).open_tool("okta")
        await _goto(app, pilot, "cred:OKTA_API_TOKEN")
        await pilot.press("enter")
        await _settle(app, pilot)
        app.screen.query_one(PasteInput).post_message(events.Paste(key + "\n"))
        await _settle(app, pilot)
        await pilot.press("enter")
        await _settle(app, pilot)

    run_tui(body, path)
    assert envgen.assigned(api.env_file(ROOT).read_text())["OKTA_API_TOKEN"] == key


def test_an_env_file_that_cannot_be_written_says_so_and_keeps_the_edit(path, run_tui, monkeypatch):
    def refuse(*_):
        raise PermissionError(13, "Permission denied")

    async def body(app, pilot):
        monkeypatch.setattr(api, "sync_env", refuse)
        monkeypatch.setattr(api, "save_secret", refuse)
        page = app.screen.query_one(SetupPage)
        page.open_tool("okta")
        await _settle(app, pilot)
        await pilot.press("space")
        await _settle(app, pilot)
        await _goto(app, pilot, "cred:OKTA_API_TOKEN")
        await pilot.press("enter")
        await _settle(app, pilot)
        await _type(pilot, "abc")
        await pilot.press("enter")
        await _settle(app, pilot)
        return [n.message for n in app._notifications], page._list.current

    notes, row = run_tui(body, path)
    assert len(_entries(path)) == 1
    assert "Not saved: Permission denied" in notes and row == "cred:OKTA_API_TOKEN"


def test_a_customized_fetcher_keeps_its_values_until_told_otherwise(path, run_tui):
    _with(path, *GH, targets=[ACME])

    async def body(app, pilot):
        page = app.screen.query_one(SetupPage)
        page.open_tool("github")
        await _goto(app, pilot, f"fetcher:{GH[0]}")
        await pilot.press("enter")
        await _settle(app, pilot)
        assert "from GitHub" in _screen(app)
        await _goto(app, pilot, "target:0")
        await pilot.press("enter")
        await _settle(app, pilot)
        app.screen.query(FieldRow).first().query_one(Input).value = "special"
        await pilot.press("ctrl+s")
        await _settle(app, pilot)
        own = [e["targets"][0]["org"] for e in _entries(path)]
        assert "only here" in _screen(app)
        await _goto(app, pilot, "follow")
        await pilot.press("enter")
        await _settle(app, pilot)
        back = [e["targets"][0]["org"] for e in _entries(path)]
        await pilot.press("escape")
        await _settle(app, pilot)
        return own, back, page._list.current

    own, back, row = run_tui(body, path)
    assert own == ["special", "acme", "acme"] and back == ["acme"] * 3
    assert row == f"fetcher:{GH[0]}", "esc returns to the line it came from"


def test_untick_asks_only_when_something_would_be_lost(path, run_tui):
    _with(path, *GH, targets=[ACME])
    m = api.read_manifest(path)
    m["run"]["fetchers"][1]["targets"] = [{**ACME, "org": "special"}]
    api.dump_manifest(m, path, ROOT)

    async def body(app, pilot):
        app.screen.query_one(SetupPage).open_tool("github")
        await _goto(app, pilot, f"fetcher:{GH[0]}")
        await pilot.press("space")
        await _settle(app, pilot)
        plain = isinstance(app.screen, ConfirmModal), len(_entries(path))
        await _goto(app, pilot, f"fetcher:{GH[1]}")
        await pilot.press("space")
        await _settle(app, pilot)
        custom = isinstance(app.screen, ConfirmModal), len(_entries(path))
        await pilot.press("n")
        return plain, custom

    assert run_tui(body, path) == ((False, 2), (True, 2))


def test_with_two_fetchers_changing_one_leaves_the_tools_values(path, run_tui):
    """Two entries that differ are a tie; the page keeps the values it showed for the tool."""
    _with(path, *GH[:2], targets=[ACME])

    async def body(app, pilot):
        page = app.screen.query_one(SetupPage)
        page.open_tool("github")
        await _goto(app, pilot, f"fetcher:{GH[0]}")
        await pilot.press("enter")
        await _goto(app, pilot, "target:0")
        await pilot.press("enter")
        await _settle(app, pilot)
        app.screen.query(FieldRow).first().query_one(Input).value = "zzz-special-longer"
        await pilot.press("ctrl+s")
        await _settle(app, pilot)
        return page._views["github"].targets

    assert run_tui(body, path) == [ACME]


def test_untick_everything_then_tick_one_keeps_the_organization(path, run_tui):
    _with(path, *GH, targets=[ACME])

    async def body(app, pilot):
        app.screen.query_one(SetupPage).open_tool("github")
        await _settle(app, pilot)
        await pilot.press("minus")
        await _settle(app, pilot)
        none = len(_entries(path))
        await _goto(app, pilot, f"pick:{GH[2]}")
        await pilot.press("space")
        await _settle(app, pilot)
        return none

    assert run_tui(body, path) == 0
    assert _entries(path) == [{"use": GH[2], "targets": [ACME]}]


def test_a_second_organization_gets_its_own_token(path, run_tui):
    _with(path, *GH[:2], targets=[ACME])
    api.save_secret(ROOT, "GITHUB_TOKEN", "first")

    async def body(app, pilot):
        app.screen.query_one(SetupPage).open_tool("github")
        await _goto(app, pilot, "target:add")
        await pilot.press("enter")
        await _settle(app, pilot)
        rows = list(app.screen.query(FieldRow))
        rows[0].query_one(Input).value = "beta-gov"
        rows[1].query_one(Input).value = "second"
        await pilot.press("ctrl+s")
        await _settle(app, pilot)

    run_tui(body, path)
    held = envgen.assigned(api.env_file(ROOT).read_text())
    assert held["GITHUB_TOKEN"] == "first" and held["GITHUB_TOKEN_BETA_GOV"] == "second"
    assert [t["secrets"]["token"] for t in _entries(path)[1]["targets"]] == [
        "${env:GITHUB_TOKEN}", "${env:GITHUB_TOKEN_BETA_GOV}"]


def test_a_required_field_cannot_be_left_empty(path, run_tui):
    _with(path, GH[0])

    async def body(app, pilot):
        app.screen.query_one(SetupPage).open_tool("github")
        await _goto(app, pilot, "target:add")
        await pilot.press("enter")
        await _settle(app, pilot)
        await pilot.press("ctrl+s")
        await _settle(app, pilot)
        return isinstance(app.screen, FormModal), [n.message for n in app._notifications]

    still, notes = run_tui(body, path)
    assert still and "Organization: needs a value" in notes
    assert "targets" not in _entries(path)[0]


def test_ctrl_r_runs_from_set_up_and_question_mark_lists_what_works_here(path, run_tui):
    async def body(app, pilot):
        await _settle(app, pilot)
        await pilot.press("question_mark")
        await _settle(app, pilot)
        listed = [label for _, label in app.screen._options]
        await _type(pilot, "open another")
        await pilot.press("escape")
        await _settle(app, pilot)
        await pilot.press("ctrl+r")
        await _settle(app, pilot)
        return listed, app.screen.query_one(TabbedContent).active

    listed, tab = run_tui(body, path)
    assert any("Add a tool" in x for x in listed) and any("Run" in x for x in listed)
    assert tab == "tab-run"


def test_search_finds_a_fetcher_and_lands_on_it(path, run_tui):
    async def body(app, pilot):
        await pilot.press("slash")
        await _settle(app, pilot)
        await _type(pilot, "okta_auth")
        await pilot.press("enter")
        await _settle(app, pilot)
        page = app.screen.query_one(SetupPage)
        return page._place, page._list.current

    assert run_tui(body, path) == ("okta", "pick:okta_authenticators")


def test_every_tool_and_every_fetcher_page_opens(path, run_tui):
    """The whole catalog, drawn once each: no field, secret or kind the rows can't show."""
    m = api.read_manifest(path)
    cats = api.catalog(ROOT)["categories"]
    api.add_fetchers(m, [f["name"] for c in cats for f in c["fetchers"]], ROOT, cats)
    api.dump_manifest(m, path, ROOT)

    async def body(app, pilot):
        page = app.screen.query_one(SetupPage)
        opened = 0
        for view in page.views:
            page.open_tool(view.category)
            for e in view.entries:
                page._fetcher, page._advanced = e.key, True
                page._draw_page()
                opened += 1
        return opened

    assert run_tui(body, path) == sum(len(c["fetchers"]) for c in cats)


def test_the_tabs_and_their_beta_tags(path, run_tui):
    async def body(app, pilot):
        tabs = app.screen.query_one(TabbedContent)
        views = [t.label for t in app.screen.query(".views-strip Tab")]
        return [str(t.label) for t in tabs.query("ContentTab")], [v.plain for v in views], \
            [(v.plain[s.start:s.end], str(s.style)) for v in views for s in v.spans]

    labels, views, spans = run_tui(body, path)
    assert labels == ["Set up", "Run", "Results", "Paramify"]
    assert views == ["Evidence", "Validators beta", "By fetcher", "By capability", "Scan reports beta"]
    assert spans == [("beta", "$warning")] * 2


def test_a_manifest_opens_on_the_tool_that_needs_something_and_forgets_the_last_one(path, tmp_path, run_tui):
    """Values entered for one manifest must never turn up in another."""
    second = _with(tmp_path / "second.yaml", "demo_hello", GH[1])

    async def body(app, pilot):
        page = app.screen.query_one(SetupPage)
        before = page._place, page._views["github"].targets
        app.load_manifest(second)
        app.screen.reload()
        await _settle(app, pilot)
        return before, (page._place, page._views["github"].targets), sorted(page._views)

    before, after, tools = run_tui(body, _with(path, *GH, targets=[ACME]))
    assert before == ("github", [ACME])
    assert after == ("github", []) and tools == ["demo", "github"]


def test_adding_a_comparator_adds_what_it_reads(path, run_tui, on_setup):
    async def body(app, pilot):
        await on_setup(app, pilot, "demo", "pick:demo_policy_check", press="space")
        return [n.message for n in app._notifications]

    assert any("demo_hello" in n for n in run_tui(body, path))
    assert {e["use"] for e in _entries(path)} == {"demo_policy_check", "demo_hello"}
