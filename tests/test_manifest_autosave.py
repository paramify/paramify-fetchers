"""Manifest edits write through to disk, without an explicit save.

The page used to hold every change in memory until 's'. Nothing on screen said
the file and the view had diverged, so quitting — or simply not knowing the key —
discarded the work. These lock in that each mutation persists, and that a save
which cannot happen keeps the edit rather than losing it along with the write.

The manifest under test is built with the api into tmp_path; nothing here reads
or writes the repo's own manifests.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from framework import api

pytest.importorskip("textual", reason="TUI tests need the 'tui' extra")

from textual.widgets import Input  # noqa: E402

from framework.tui.modals import FormModal  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[1]
NAME = "aws_cloudtrail_configuration"


@pytest.fixture
def path(tmp_path):
    m = api.init_manifest()
    api.set_output_dir(m, str(tmp_path / "evidence"))
    api.add_entry(m, NAME)
    for region in ("us-east-1", "us-west-2"):
        api.add_target(m, NAME, {"region": region})
    api.dump_manifest(m, tmp_path / "autosave.yaml", REPO_ROOT)
    return tmp_path / "autosave.yaml"


def _regions(m: dict) -> list:
    return [t["region"] for e in m["run"]["fetchers"] for t in e.get("targets") or []]


def test_an_edit_is_on_disk_without_pressing_save(path, run_tui, on_setup):
    async def body(app, pilot):
        await on_setup(app, pilot, "aws", "target:0", press="x")
        await pilot.press("y")
        await pilot.pause()

    run_tui(body, path)
    assert _regions(yaml.safe_load(path.read_text())) == ["us-west-2"]


def test_a_failed_save_keeps_the_edit_in_memory_and_says_so(path, monkeypatch, run_tui, on_setup):
    def boom(*a, **kw):
        raise ValueError("schema says no")

    async def body(app, pilot):
        monkeypatch.setattr(api, "dump_manifest", boom)
        await on_setup(app, pilot, "aws", "target:0", press="x")
        await pilot.press("y")
        await pilot.pause()
        return _regions(app.manifest), [str(n.message) for n in app._notifications]

    held, notes = run_tui(body, path)
    assert held == ["us-west-2"]                                                   # the removal survived
    assert _regions(yaml.safe_load(path.read_text())) == ["us-east-1", "us-west-2"]  # the file did not change
    assert any("not saved" in n.lower() for n in notes)


@pytest.mark.parametrize("use, field, held, typed, want", [
    # An untouched ${env:} reference in a text field is written back as it was.
    ("azure_storage_encryption_status", "owner_tag_keys", "${env:OWNER_KEYS}", None, "${env:OWNER_KEYS}"),
    ("azure_front_door_origins", "metrics_lookback_days", 7, "9", 9),
    # A setting the whole tool declares, which this fetcher's own list doesn't have.
    ("okta_phishing_resistant_mfa", "max_pages", 50, "75", 75),
])
def test_saving_one_setting_leaves_the_others_alone(tmp_path, run_tui, on_setup, use, field, held, typed, want):
    patterns = [{"pattern": "route:qa-*", "reason": "QA routes"}, "qa.example.com"]
    others = {"scope_exclusions": patterns} if use == "azure_front_door_origins" else {}
    m = api.init_manifest()
    api.set_output_dir(m, str(tmp_path / "evidence"))
    api.add_entry(m, use)
    for name, value in {**others, field: held}.items():
        api.set_fetcher_config(m, use, name, value)
    path = tmp_path / "entry.yaml"
    api.dump_manifest(m, path, REPO_ROOT)

    async def body(app, pilot):
        await on_setup(app, pilot, use, f"setting:{field}")
        assert isinstance(app.screen, FormModal)
        if typed:
            app.screen.query(Input).first().value = typed
        await pilot.press("ctrl+s")
        await pilot.pause()

    run_tui(body, path)
    [entry] = yaml.safe_load(path.read_text())["run"]["fetchers"]
    assert entry["config"] == {**others, field: want}
