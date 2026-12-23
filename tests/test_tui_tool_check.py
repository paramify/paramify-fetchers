"""TUI: "Check what you use" on a tool's page, and what it ticks."""

from __future__ import annotations

import threading
from pathlib import Path

import pytest

pytest.importorskip("textual", reason="TUI tests need the 'tui' extra")

from textual.widgets import Static  # noqa: E402

from framework import api  # noqa: E402
from framework.in_use import ALWAYS, IN_USE, NOTHING, UNKNOWN, Verdict  # noqa: E402
from framework.tui.modals import FormModal  # noqa: E402
from framework.tui.screens.setup.page import SetupPage  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
FOUND = {"aws_s3_encryption_status": Verdict(IN_USE, 3, ["us-east-1"]), "aws_iam_roles": Verdict(ALWAYS),
         "aws_eks_high_availability": Verdict(NOTHING), "aws_rds_encryption_status": Verdict(UNKNOWN, reason="AccessDenied")}
SUGGESTED = ["aws_s3_encryption_status", "aws_iam_roles", "aws_rds_encryption_status"]


@pytest.fixture
def path(tmp_path):
    api.dump_manifest(api.init_manifest(str(tmp_path / "evidence")), tmp_path / "m.yaml", ROOT)
    return tmp_path / "m.yaml"


@pytest.fixture
def check(monkeypatch):
    """api.check_tool, faked. It waits for `go`, and raises `error` when set."""
    class Check:
        go, targets, error = threading.Event(), None, ""

    def check_tool(m, category, root, targets, categories=None, on_event=None):
        Check.targets = targets
        assert Check.go.wait(5)
        if Check.error:
            raise ValueError(Check.error)
        return {"fetchers": FOUND, "suggested": SUGGESTED, "account": "arn"}

    Check.go = threading.Event()
    monkeypatch.setattr(api, "check_tool", check_tool)
    return Check


async def _settle(app, pilot):
    await pilot.pause()
    await app.workers.wait_for_complete()
    await pilot.pause()
    await pilot.pause()


async def _open(app, pilot):
    await pilot.pause()
    page = app.screen.query_one(SetupPage)
    page.open_tool("aws")
    await pilot.pause()
    page._list.highlighted = page._list.get_option_index("check")
    return page


def _uses(path):
    return [e["use"] for e in api.read_manifest(path)["run"].get("fetchers") or []]


def test_a_new_tool_gets_what_applies_ticked(path, run_tui, check):
    async def body(app, pilot):
        page = await _open(app, pilot)
        await pilot.press("enter")
        await pilot.pause()
        assert isinstance(app.screen, FormModal)
        await pilot.press(*"us-east-1", "enter", "enter")
        await pilot.pause()
        status = str(page.query_one("#setup-status", Static).content)
        assert "Checking what you use in AWS" in status and "check" not in page._rows
        check.go.set()
        await _settle(app, pilot)
        ids = list(page._rows)
        assert "couldn't check" in page._rows["fetcher:aws_rds_encryption_status"].text.plain
        assert "3 in use" in page._rows["fetcher:aws_s3_encryption_status"].text.plain
        assert "Found in us-east-1" in page._rows["fetcher:aws_s3_encryption_status"].help
        nothing = "pick:aws_eks_high_availability"
        assert "nothing here" in page._rows[nothing].text.plain
        assert ids.index(nothing) > max(i for i, r in enumerate(ids) if r.startswith("pick:") and r != nothing)

    run_tui(body, path)
    assert check.targets == [{"region": "us-east-1"}] and sorted(_uses(path)) == sorted(SUGGESTED)
    assert all(e["targets"] == [{"region": "us-east-1"}] for e in api.read_manifest(path)["run"]["fetchers"]
               if e["use"] != "aws_iam_roles")


def test_what_was_already_chosen_is_only_added_to_when_asked(path, run_tui, check):
    m = api.read_manifest(path)
    api.add_fetchers(m, ["aws_eks_high_availability"], ROOT)
    api.set_shared_targets(m, "aws", [{"region": "us-west-2"}], ROOT)
    api.dump_manifest(m, path, ROOT)
    check.go.set()

    async def body(app, pilot):
        page = await _open(app, pilot)
        await pilot.press("enter")
        await _settle(app, pilot)
        assert _uses(path) == ["aws_eks_high_availability"] and check.targets == [{"region": "us-west-2"}]
        assert "Tick 3 more that have something to read" in page._rows["suggested"].text.plain
        page._list.highlighted = page._list.get_option_index("suggested")
        await pilot.press("enter")
        await _settle(app, pilot)
        assert "suggested" not in page._rows

    run_tui(body, path)
    assert len(_uses(path)) == 4 and "aws_eks_high_availability" in _uses(path)


def test_an_expired_login_says_how_to_sign_in_and_ticks_nothing(path, run_tui, check):
    check.error = "cannot establish the AWS identity: Your session has expired."
    check.go.set()

    async def body(app, pilot):
        page = await _open(app, pilot)
        await pilot.press("enter")
        await pilot.pause()
        await pilot.press("enter", "enter")  # both blank: the login you have now
        await _settle(app, pilot)
        assert "check" in page._rows
        return [n.message for n in app._notifications]

    [said] = run_tui(body, path)
    assert "`aws login`" in said and check.targets == [] and _uses(path) == []


def test_another_page_or_manifest_meanwhile_is_left_alone(path, tmp_path, run_tui, check):
    other = tmp_path / "other.yaml"
    api.dump_manifest(api.init_manifest(), other, ROOT)

    async def body(app, pilot):
        page = await _open(app, pilot)
        await pilot.press("enter")
        await pilot.pause()
        await pilot.press("enter", "enter")
        await pilot.pause()
        assert "aws" in page._checking
        page.open_tool("okta")
        await pilot.pause()
        assert "Checking" not in str(page.query_one("#setup-status", Static).content)
        app.manifest_path, app.manifest = other, api.read_manifest(other)
        page.rebuild()
        check.go.set()
        await _settle(app, pilot)

    run_tui(body, path)
    assert _uses(path) == [] and _uses(other) == []
