"""TUI: what Set up says about variables, from .env and from the shell. Names, never the values."""

from __future__ import annotations

import io
import os
from pathlib import Path

import pytest

pytest.importorskip("textual", reason="TUI tests need the 'tui' extra")

from rich.console import Console  # noqa: E402
from textual.widgets import Static  # noqa: E402

from framework import api  # noqa: E402
from framework.contract import effective_secrets, platform_for  # noqa: E402
from framework.tui.screens.setup.page import SetupPage  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[1]
SECRET = "do-not-show-this-value"


def _text(renderable) -> str:
    console = Console(file=io.StringIO(), width=200, record=True, color_system=None)
    console.print(renderable)
    return console.export_text()


@pytest.fixture
def okta(tmp_path, monkeypatch):
    """A manifest of two Okta fetchers wired as the TUI wires them; .env holds the
    org URL and a blank token; the shell holds none of them."""
    for name in list(os.environ):
        if name.startswith(("OKTA_", "PARAMIFY_", "AWS_")):
            monkeypatch.delenv(name)
    env = tmp_path / ".env"
    env.write_text(f"OKTA_ORG_URL={SECRET}\nOKTA_API_TOKEN=\n")
    monkeypatch.setattr(api, "env_file", lambda root: env)
    found = api.discover(REPO_ROOT)
    m = api.init_manifest()
    api.set_output_dir(m, str(tmp_path / "evidence"))
    for name in ("okta_least_privilege", "okta_authenticators"):
        api.add_entry(m, name, found["fetchers"])
        f = found["fetchers"][name]
        for s in effective_secrets(f, platform_for(f, found["platforms"])):
            if not s.per_target:
                api.set_secret(m, name, s.name, s.env)
    path = tmp_path / "okta.yaml"
    api.dump_manifest(m, path, REPO_ROOT)
    return path, env


async def _settle(pilot):
    await pilot.pause()
    await pilot.pause()


def test_set_up_names_what_is_missing(okta, run_tui):
    path, _ = okta

    async def body(app, pilot):
        await _settle(pilot)
        page = app.screen.query_one(SetupPage)
        return _text(app.screen.query_one("#setup-status", Static).content).strip(), \
            {k: r.text.plain for k, r in page._rows.items()}

    status, rows = run_tui(body, path)
    assert status == "Needs API token"
    assert SECRET not in str(rows)
    assert "Needed" in rows["cred:OKTA_API_TOKEN"] and "Saved to .env" in rows["cred:OKTA_ORG_URL"]
