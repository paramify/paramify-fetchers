"""The practice run: the coach over the real screens, and that nothing of the user's is in reach."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

pytest.importorskip("textual", reason="TUI tests need the 'tui' extra")

import dotenv.main  # noqa: E402

from framework import api  # noqa: E402
from framework.tui import __main__ as tui_main  # noqa: E402
from framework.tui import practice  # noqa: E402
from framework.tui.practice import pretend, workspace  # noqa: E402
from framework.tui.practice.__main__ import PracticeApp  # noqa: E402
from framework.tui.practice.coach import Coach  # noqa: E402
from framework.tui.screens.run import RunPage  # noqa: E402
from tests.test_cli import _tui_api_calls  # noqa: E402
from tests.test_tui_launch import _launch  # noqa: E402

REPO = Path(__file__).resolve().parents[1]

# What the practice run uses as it is: it reads and writes only the temporary workspace.
STAYS_REAL = set("""
    add_fetchers assessment_display_name catalog clear_fetcher_config clear_platform_config discover discovery_of
    dump_manifest effective_config entry_frequency fetcher_details find_repo_root generate_env grammar_text init_manifest
    latest_run latest_validator_results list_manifests list_runs new_manifest_path new_manifest_target
    newest_pipeline_files paramify_status preset_sheet preview_issue_report read_evidence read_manifest refresh_env
    remove_entry rename_variable render_preset_sheet resolve_manifest_path result_for run save_secret set_assessment
    set_close_cycle set_fetcher_config set_output_dir set_owner set_pattern_list set_platform_config set_schedule
    set_secret set_shared_targets set_stack sync_env tool_views upload_preflight upload_readiness use_shared_targets
    validate validator_results value_sources ManifestNotFound
""".split())


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    root = tmp_path_factory.mktemp("practice").resolve()
    return root, workspace.build(root, REPO, pace=0)


@pytest.fixture
def practising(built, monkeypatch, no_network):
    """The practice process's own setup, undone after the test."""
    root, manifest = built
    (root / ".env").write_text(workspace._ENV)
    (root / "fetchers" / "refused-token").unlink(missing_ok=True)
    api.dump_manifest(api.init_manifest(), manifest, root)
    for name in list(os.environ):
        if name not in practice.clean_env():
            monkeypatch.delenv(name)
    monkeypatch.setattr(api, "_FILLED_FROM_DOTENV", {})
    monkeypatch.setattr(dotenv.main, "find_dotenv", lambda *a, **k: str(root / ".env"))
    monkeypatch.chdir(root)
    for name, answer in pretend.answers(root, pace=0).items():
        monkeypatch.setattr(api, name, answer)
    yield PracticeApp(manifest_path=str(manifest), root_override=str(root))
    for name in ("OKTA_API_TOKEN", "OKTA_ORG_URL", "PARAMIFY_UPLOAD_API_TOKEN", "PARAMIFY_API_BASE_URL"):
        os.environ.pop(name, None)  # put there by reading the practice .env


async def _until(pilot, what) -> None:
    for _ in range(200):
        await pilot.pause(0.05)
        if what():
            return
    raise AssertionError(f"never happened; the coach says {pilot.app.screen_stack[-1].query(Coach)}")


def test_every_api_call_of_the_tui_is_decided():
    """A new api function may reach a real account from the practice run. Say here which side it is on."""
    answered = set(pretend.answers(REPO))
    used = _tui_api_calls()
    assert used - STAYS_REAL - answered == set()
    assert not STAYS_REAL & answered


@pytest.mark.asyncio
async def test_g_does_the_whole_loop(practising):
    app = practising
    async with app.run_test(size=(130, 38)) as pilot:
        await pilot.pause()
        coach, state = app.screen.query_one(Coach), lambda: app.screen_stack[1].query_one(RunPage).state
        for n, title in enumerate(["Add a tool", "Pick what to collect", "Save a credential", "Run", "Fix a failure",
                                   "Send the scripts", "Add the validators", "Upload to Paramify"], 1):
            await _until(pilot, lambda t=f"{n} of 8 · {title}": coach.border_title == t and not state().running)
            if title == "Fix a failure":
                assert len(state().bad) == 2 and "refused the token" in coach.step.text()
            await pilot.press("g")
            if n > 5:  # what is sent to Paramify is confirmed first
                await _until(pilot, lambda: len(app.screen_stack) == 3)
                await pilot.press("y")
        await _until(pilot, lambda: coach.finished and "on purpose" in coach._ending())
        row = api.paramify_status(app.root_path, app.manifest_path)["fetchers"][0]
        assert row["ready"] and [v["paired"] for v in row["validators"]] == [True, True]
        checks = api.latest_validator_results(api.list_artifacts(row["evidence_set"]["id"]))
        assert (checks["practice_okta_collected"]["result"], checks["practice_okta_mfa"]["result"]) == ("PASS", "FAIL")
        await pilot.press("g")
        await pilot.pause()
    assert app.return_code == practice.SET_UP_MINE


@pytest.mark.asyncio
async def test_the_step_follows_the_screens_back(practising):
    app = practising
    async with app.run_test(size=(130, 38)) as pilot:
        await pilot.pause()
        coach = app.screen.query_one(Coach)
        await pilot.press("g")
        await _until(pilot, lambda: coach.step.title == "Pick what to collect")
        await pilot.press("space")
        await _until(pilot, lambda: coach.step.title == "Save a credential")
        await pilot.press("space")  # unticked again
        await _until(pilot, lambda: coach.step.title == "Pick what to collect")


@pytest.mark.asyncio
async def test_the_same_token_is_refused_again(practising):
    app = practising
    async with app.run_test(size=(130, 38)) as pilot:
        await pilot.pause()
        coach, run = app.screen.query_one(Coach), app.screen.query_one(RunPage)
        for title in ("Pick what to collect", "Save a credential", "Run", "Fix a failure"):
            await pilot.press("g")
            await _until(pilot, lambda t=title: coach.step.title == t and not run.state.running)
        run.run_failed_again()
        await _until(pilot, lambda: len(run.state.folders) == 2 and not run.state.running)
        assert len(run.state.bad) == 2 and coach.step.title == "Fix a failure"
        await pilot.press("enter", "enter")  # the failed line, then Change its settings
        await _until(pilot, lambda: getattr(app.focused, "current", None) == "cred:OKTA_API_TOKEN")


@pytest.mark.parametrize("name", pretend.REFUSED)
def test_what_needs_a_real_account_says_so(practising, name):
    with pytest.raises(RuntimeError, match="isn't part of the practice run"):
        getattr(api, name)()


def test_the_process_gets_no_credential():
    env = practice.clean_env({"PATH": "/bin", "LC_ALL": "C", "OKTA_API_TOKEN": "x", "PARAMIFY_UPLOAD_API_TOKEN": "x",
                              "AWS_PROFILE": "x", "PARAMIFY_TUI_THEME": "light", "PYTHONPATH": "/theirs"})
    assert set(env) == {"PATH", "LC_ALL", "PARAMIFY_TUI_THEME", "PYTHONPATH", "PARAMIFY_ASK_CLAUDE"}
    assert env["PYTHONPATH"] == str(REPO)


def test_no_real_fetcher_script_is_in_the_workspace(built):
    root, _ = built
    fetchers = api.discover(root)["fetchers"]
    assert set(fetchers) == set(api.discover(REPO)["fetchers"])
    for f in fetchers.values():
        assert "practice" in f.entry_path.read_text() or "stub.py" in f.entry_path.read_text(), f.name
        assert {p.name for p in f.path.iterdir()} <= {"fetcher.yaml", "practice.py", f.runtime_entry}, f.name


@pytest.mark.parametrize("asked, first", [(True, "practice"), (False, "app")])
def test_launch_goes_there_and_back(monkeypatch, asked, first):
    went, answers = [], iter(["practice", None])

    class App:
        def __init__(self, new=False, **_):
            went.append(("app", new))

        def run(self):
            return next(answers)

    monkeypatch.setattr(tui_main, "FetcherApp", App)
    monkeypatch.setattr(practice, "start", lambda source: went.append(("practice", source)) or True)
    monkeypatch.setattr(tui_main, "remember_loaded", lambda: None)
    tui_main.launch(at=str(REPO), practice=asked)
    assert went[0][0] == first
    assert went[-2:] == [("practice", REPO), ("app", True)]


def test_the_real_process_starts_and_leaves(tmp_path):
    code, seen, screen = _launch([sys.executable, "-m", "framework.tui.practice", str(REPO)], "1 of 8", tmp_path,
                                 practice.clean_env(), (130, 38))
    assert seen and code == 0, screen[-2000:]
