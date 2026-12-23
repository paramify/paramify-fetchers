"""TUI: the Run tab, from what is missing to a result's card and the upload."""

from __future__ import annotations

from pathlib import Path

import pytest

pytest.importorskip("textual", reason="TUI tests need the 'tui' extra")

from textual.widgets import OptionList, Static, TabbedContent  # noqa: E402

from framework import api, ask_claude  # noqa: E402
from framework.paramify_auth import UPLOAD_TOKEN_ENV  # noqa: E402
from framework.tui.modals import FormModal, PreviewModal, ReportModal  # noqa: E402
from framework.tui.screens.paramify import ParamifyPage  # noqa: E402
from framework.tui.screens.run import RunPage  # noqa: E402
from framework.tui.screens.run_result import ResultCard  # noqa: E402
from framework.tui.screens.setup.page import SetupPage  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def path(tmp_path, monkeypatch):
    """A manifest with a tool that is ready (demo) and one that needs a token (Okta)."""
    for name in ("OKTA_API_TOKEN", "OKTA_ORG_URL", UPLOAD_TOKEN_ENV):
        monkeypatch.delenv(name, raising=False)
    m = api.init_manifest()
    api.set_output_dir(m, str(tmp_path / "evidence"))
    api.add_fetchers(m, ["demo_hello", "okta_authenticators"], ROOT)
    api.dump_manifest(m, tmp_path / "m.yaml", ROOT)
    return tmp_path / "m.yaml"


@pytest.fixture
def runs(monkeypatch):
    """api.run, faked: each entry fails while its key is in `fail`. Records what each run was asked for."""
    class Runs:
        asked: list = []
        manifests: list = []
        fail = {"okta_authenticators": "GET /api returned 401 Unauthorized"}

    def run(manifest, root, on_event=None, manifest_path=None, only=None):
        only = only and [k.removesuffix("#0") for k in only]  # an entry's exact key
        Runs.asked.append(only)
        Runs.manifests.append(manifest_path)
        keys = only or [e["use"] for e in manifest["run"]["fetchers"]]
        on_event({"event": "run_start", "run_id": "r", "run_dir": f"/x/run-{len(Runs.asked)}", "fetchers": keys,
                  "entries": keys})
        for k in keys:
            on_event({"event": "fetcher_start", "fetcher": k, "entry": k, "targets": 1})
            on_event({"event": "log_line", "fetcher": k, "entry": k, "line": f"{k} says hi"})
            bad = Runs.fail.get(k)
            on_event({"event": "fetcher_result", "fetcher": k, "entry": k, "exit_code": 1 if bad else 0,
                      "duration_sec": 1, "outputs": [] if bad else ["a.json"], **({"error": bad} if bad else {})})
        on_event({"event": "run_complete", "ok": True})

    Runs.asked, Runs.manifests = [], []
    monkeypatch.setattr(api, "run", run)
    return Runs


async def _settle(app, pilot):
    await pilot.pause()
    await app.workers.wait_for_complete()
    await pilot.pause()
    await pilot.pause()


def _banner(app):
    return str(app.screen.query_one("#run-banner", Static).content)


def _ready(monkeypatch):
    monkeypatch.setenv("OKTA_API_TOKEN", "t")
    monkeypatch.setenv("OKTA_ORG_URL", "https://acme.okta.com")


def test_ctrl_r_with_something_missing_offers_what_is_ready(path, run_tui, runs):
    async def body(app, pilot):
        await pilot.press("ctrl+r")
        await _settle(app, pilot)
        page = app.screen.query_one(RunPage)
        assert runs.asked == [] and _banner(app).startswith("Didn't start: Okta needs API token")
        assert page._list.has_focus and page._list.current == "ready"
        await pilot.press("enter")
        await _settle(app, pilot)
        assert _banner(app) == "✓ Run complete: 1 collected" and "tool:okta" in page._rows
        page._list.highlighted = page._list.get_option_index("tool:okta")
        await pilot.press("enter")
        await _settle(app, pilot)
        return app.screen.query_one(TabbedContent).active, app.screen.query_one(SetupPage)._place

    assert run_tui(body, path) == ("tab-setup", "okta")
    assert runs.asked == [["demo_hello"]]


def test_a_failure_opens_its_card_and_can_be_run_again(path, run_tui, runs, monkeypatch):
    _ready(monkeypatch)

    async def body(app, pilot):
        await pilot.press("ctrl+r")
        await _settle(app, pilot)
        page = app.screen.query_one(RunPage)
        assert _banner(app) == "✗ Run finished: 1 collected, 1 failed"
        assert page._list.current == "result:okta_authenticators"
        await pilot.press("enter")
        await _settle(app, pilot)
        card = app.screen
        assert isinstance(card, ResultCard)
        story = str(card.query_one("#result-story", Static).content)
        assert "Okta didn't accept the credentials" in story and "401 Unauthorized" in story
        actions = card.query_one("#result-actions", OptionList)
        assert [o.id for o in actions.options] == ["setup", "again", "ask", "log"]  # the token first: it was refused
        await pilot.press("up", "enter")  # up wraps to the last: the log
        await _settle(app, pilot)
        assert isinstance(app.screen, PreviewModal) and app.screen._text == "okta_authenticators says hi"
        await pilot.press("escape")
        runs.fail = {}
        actions.highlighted = 1
        await pilot.press("enter")
        await _settle(app, pilot)
        return _banner(app), list(page._rows)[:2]

    banner, first = run_tui(body, path)
    assert banner == "✓ Run complete: 2 collected" and first == ["upload:0", "upload:1"]
    assert runs.asked == [None, ["okta_authenticators"]]


def test_change_its_settings_opens_that_fetcher(path, run_tui, runs, monkeypatch):
    _ready(monkeypatch)

    async def body(app, pilot):
        await pilot.press("ctrl+r")
        await _settle(app, pilot)
        await pilot.press("enter")
        await _settle(app, pilot)
        await pilot.press("enter")
        await _settle(app, pilot)
        page = app.screen.query_one(SetupPage)
        return app.screen.query_one(TabbedContent).active, page._place, page._list.has_focus

    assert run_tui(body, path) == ("tab-setup", "okta", True)


def test_upload_asks_for_a_missing_token_then_goes_on(path, run_tui, runs, monkeypatch):
    _ready(monkeypatch)
    runs.fail = {}
    sent = []
    monkeypatch.setattr(ParamifyPage, "upload", lambda self, run_dir=None: sent.append(run_dir))

    async def body(app, pilot):
        await pilot.press("ctrl+r")
        await _settle(app, pilot)
        await pilot.press("enter")
        await _settle(app, pilot)
        assert isinstance(app.screen, FormModal) and sent == []
        await pilot.press(*"tok", "enter")
        await _settle(app, pilot)
        active = app.screen.query_one(TabbedContent).active
        app.screen.query_one(ParamifyPage).post_message(ParamifyPage.Uploaded("/x/run-1"))
        await _settle(app, pilot)
        await pilot.press("2")
        await _settle(app, pilot)
        return active, app.screen.query_one(RunPage)._rows["upload:0"].text.plain

    active, line = run_tui(body, path)
    assert active == "tab-paramify" and sent == ["/x/run-1"] and "Uploaded 2 results" in line


def test_ask_claude_shows_what_it_sends_and_streams_the_answer(path, run_tui, runs, monkeypatch):
    _ready(monkeypatch)
    monkeypatch.setattr(ask_claude, "find_claude", lambda: "/fake/claude")
    seen = []

    def ask(prompt, on_event, **kw):
        seen.append(prompt)
        assert "OKTA_API_TOKEN" in kw["drop"]
        on_event(ask_claude.Event("text", "Why: the token"))
        return ask_claude.Outcome(answer="Why: the token expired.\nFix: make a new one.")

    monkeypatch.setattr(ask_claude, "ask", ask)

    async def body(app, pilot):
        await pilot.press("ctrl+r")
        await _settle(app, pilot)
        await pilot.press("enter")
        await _settle(app, pilot)
        card = app.screen
        card.query_one("#result-actions", OptionList).highlighted = 2
        await pilot.press("enter")
        await _settle(app, pilot)
        assert isinstance(app.screen, ReportModal) and seen == []
        await pilot.press("y")
        await _settle(app, pilot)
        assert app.screen is card and card.answer.startswith("Why: the token expired")
        await pilot.press("escape")
        await _settle(app, pilot)
        return isinstance(app.screen, ResultCard)

    assert run_tui(body, path) is False
    assert "okta_authenticators says hi" in seen[0] and "401 Unauthorized" in seen[0]


def test_an_empty_manifest_points_at_set_up(tmp_path, run_tui, runs):
    api.dump_manifest(api.init_manifest(), tmp_path / "e.yaml", ROOT)

    async def body(app, pilot):
        await pilot.press("ctrl+r")
        await _settle(app, pilot)
        assert _banner(app) == "Nothing to run yet"
        await pilot.press("enter")
        await _settle(app, pilot)
        return app.screen.query_one(TabbedContent).active

    assert run_tui(body, tmp_path / "e.yaml") == "tab-setup" and runs.asked == []


def test_the_whole_log_is_one_key_away_and_holds_the_runs_own_note(path, run_tui, runs):
    async def body(app, pilot):
        await pilot.press("2")
        await _settle(app, pilot)
        page = app.screen.query_one(RunPage)
        page._handle_event({"event": "run_start", "run_dir": "/x", "fetchers": ["f"], "code_note": "code stamp unknown"})
        page._handle_event({"event": "log_line", "fetcher": "f", "line": "working"})
        await pilot.press("l")
        await _settle(app, pilot)
        return app.screen._text

    assert run_tui(body, path) == "code stamp unknown\nf: working"


def test_a_second_enter_does_not_start_a_second_run(path, run_tui, runs, monkeypatch):
    _ready(monkeypatch)

    async def body(app, pilot):
        page = app.screen.query_one(RunPage)
        await pilot.press("ctrl+r")
        await _settle(app, pilot)
        page._start_run(["okta_authenticators"], again=True)
        page._start_run(["okta_authenticators"], again=True)
        await _settle(app, pilot)

    run_tui(body, path)
    assert len(runs.asked) == 2  # the first run, and one more


def test_results_of_another_manifest_are_not_offered(path, tmp_path, run_tui, runs, monkeypatch):
    """The manifest was switched during the run: its lines would act on the one that is open now."""
    _ready(monkeypatch)

    async def body(app, pilot):
        page = app.screen.query_one(RunPage)
        page._start_run()
        page._ran = str(tmp_path / "other.yaml")
        await _settle(app, pilot)
        return page.state.results, list(page._rows)

    results, rows = run_tui(body, path)
    assert results == {} and not any(r.startswith(("result", "failed", "upload")) for r in rows)
