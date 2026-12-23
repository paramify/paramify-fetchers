"""TUI: adding tools, and finding the client's own from a Paramify API key."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

pytest.importorskip("textual", reason="TUI tests need the 'tui' extra")

from textual.widgets import Button, Input, OptionList, Static  # noqa: E402

from framework import api, envgen  # noqa: E402
from framework.paramify_auth import BASE_URL_ENV, UPLOAD_TOKEN_ENV, api_address  # noqa: E402
from framework.tui.modals import FormModal  # noqa: E402
from framework.tui.screens.setup.add_tool import FIND, AddToolModal  # noqa: E402
from framework.tui.screens.setup.page import SetupPage  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
FOUND = {"workspace": "x", "found": {"okta": ["Okta SSO"], "aws": ["Amazon S3", "Amazon RDS"]}, "unmatched": ["Slack"]}


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.delenv("PYTHON_DOTENV_DISABLED", raising=False)
    monkeypatch.setattr(api, "_FILLED_FROM_DOTENV", {})
    before = dict(os.environ)
    for name in [k for k in os.environ if k.startswith("PARAMIFY_") and k != "PARAMIFY_NO_UPDATE_CHECK"]:
        monkeypatch.delenv(name)
    yield
    for name in set(os.environ) - set(before):
        del os.environ[name]


@pytest.fixture
def path(tmp_path):
    api.dump_manifest(api.init_manifest(), tmp_path / "new.yaml", ROOT)
    return tmp_path / "new.yaml"


def _saved():
    return envgen.assigned(api.env_file(ROOT).read_text())


async def _open(app, pilot):
    await pilot.pause()
    app.screen.query_one(SetupPage).action_add_tool()
    await _done(app, pilot)
    return app.screen


async def _done(app, pilot):
    await pilot.pause()
    await app.workers.wait_for_complete()
    await pilot.pause()


def _rows(modal):
    ol = modal.query_one("#tools-list", OptionList)
    return {o.id: str(o.prompt) for o in ol.options}


def _said(modal, name="status"):
    return str(modal.query_one(f"#tools-{name}", Static).content)


def test_the_first_key_finds_the_tools_and_is_saved_for_uploads(path, run_tui, monkeypatch):
    calls = []
    monkeypatch.setattr(api, "find_tools", lambda root, **kw: calls.append(_saved()[UPLOAD_TOKEN_ENV]) or FOUND)

    async def body(app, pilot):
        modal = await _open(app, pilot)
        assert next(iter(_rows(modal))) == FIND and not calls
        await pilot.press("enter")
        await pilot.pause()
        assert isinstance(app.screen, FormModal)
        await pilot.press(*"key1", "enter")
        await _done(app, pilot)
        assert app.screen is modal
        rows = _rows(modal)
        assert list(rows)[:2] == ["aws", "okta"] and FIND not in rows
        assert rows["aws"].startswith("[x]") and "Amazon S3, Amazon RDS" in rows["aws"]
        assert "Found 2 tools" in _said(modal) and _said(modal, "unmatched") == "No fetchers yet for 1: Slack"
        await pilot.press("enter")
        await pilot.pause()
        page = app.screen.query_one(SetupPage)
        return page._new, page._place

    new, place = run_tui(body, path)
    assert new == ["aws", "okta"] and place == "aws" and calls == ["key1"]
    assert _saved()[UPLOAD_TOKEN_ENV] == "key1"


def test_a_key_already_there_looks_at_once_and_a_failure_leaves_the_list_usable(path, run_tui, monkeypatch):
    monkeypatch.setenv(UPLOAD_TOKEN_ENV, "old")

    def refuse(root, **kw):
        raise RuntimeError("Paramify rejected the token (HTTP 401)")

    monkeypatch.setattr(api, "find_tools", refuse)

    async def body(app, pilot):
        modal = await _open(app, pilot)
        assert "Couldn't read your tools: Paramify rejected the token" in _said(modal) and FIND in _rows(modal)
        await pilot.press(*"okta", "enter")
        await pilot.pause()
        return app.screen.query_one(SetupPage)._new

    assert run_tui(body, path) == ["okta"]


def test_typing_for_one_more_tool_adds_it_to_the_found_ones(path, run_tui, monkeypatch):
    monkeypatch.setenv(UPLOAD_TOKEN_ENV, "k")
    monkeypatch.setattr(api, "find_tools", lambda root, **kw: FOUND)

    async def body(app, pilot):
        modal = await _open(app, pilot)
        await pilot.press("space")  # untick AWS
        await pilot.press(*"splunk", "enter")
        await pilot.pause()
        assert app.screen is modal and modal.query_one("#tools-filter", Input).value == ""
        assert str(modal.query_one("#tools-add", Button).label) == "Add 2"
        await pilot.press("enter")
        await pilot.pause()
        return app.screen.query_one(SetupPage)._new

    assert run_tui(body, path) == ["okta", "splunk"]


def test_closing_the_list_during_the_lookup_is_safe(path, run_tui, monkeypatch):
    import threading

    monkeypatch.setenv(UPLOAD_TOKEN_ENV, "k")
    gate = threading.Event()
    monkeypatch.setattr(api, "find_tools", lambda root, **kw: gate.wait(5) and FOUND)

    async def body(app, pilot):
        await pilot.pause()
        app.screen.query_one(SetupPage).action_add_tool()
        await pilot.pause()
        assert isinstance(app.screen, AddToolModal) and "Looking" in _said(app.screen)
        await pilot.press("escape")
        gate.set()
        await pilot.pause(0.1)
        return app.screen.query_one(SetupPage)._new

    assert run_tui(body, path) == []


def test_another_paramify_address_is_saved_with_the_key(path, run_tui, monkeypatch):
    monkeypatch.setattr(api, "find_tools", lambda root, **kw: FOUND)

    async def body(app, pilot):
        await _open(app, pilot)
        await pilot.press("enter")
        await pilot.pause()
        form = app.screen
        fields = list(form.query(Input))
        fields[0].value, fields[1].value = "k", "https://gov.example.test/"
        form.action_save()
        await _done(app, pilot)

    run_tui(body, path)
    assert _saved()[BASE_URL_ENV] == "https://gov.example.test/api/v0"


@pytest.mark.parametrize("typed, want", [
    ("https://stage.paramify.com", "https://stage.paramify.com/api/v0"), (" https://a.test/api/v0/ ", "https://a.test/api/v0"),
    ("", "")])
def test_api_address(typed, want):
    assert api_address(typed) == want
