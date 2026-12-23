"""Changing one target: api.set_target, and the Set up tab's lines that edit and remove them.

A fanout fetcher runs once per target, so its targets are the run plan. Adding
and removing them existed; changing one did not, which made a typo'd account id
cost a full retype. These cover the mutator's replace semantics (including the
one thing a replace must not destroy — per-target secrets it never showed) and
the lines on a fetcher's page.

Everything runs in tmp_path; the manifest under test is built with the api, not
read from the working tree.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from framework import api

pytest.importorskip("textual", reason="TUI tests need the 'tui' extra")

from textual.widgets import Input  # noqa: E402

from framework.tui.components.forms import FieldRow  # noqa: E402
from framework.tui.modals import ConfirmModal, FormModal  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[1]


# --------------------------------------------------------------------------- #
# api.set_target — replace, don't merge; never silently drop a secret
# --------------------------------------------------------------------------- #

def _manifest_with_targets():
    m = api.init_manifest()
    api.add_entry(m, "f")
    api.add_target(m, "f", {"account_id": "1111", "region": "us-east-1"})
    api.add_target(m, "f", {"account_id": "2222", "region": "us-west-2"},
                   secret_env={"api_token": "TOKEN_B"})
    return m


def test_set_target_replaces_the_target_at_the_index():
    m = _manifest_with_targets()
    api.set_target(m, "f", 0, {"account_id": "9999", "region": "eu-west-1"})
    targets = m["run"]["fetchers"][0]["targets"]
    assert targets[0] == {"account_id": "9999", "region": "eu-west-1"}
    assert targets[1]["account_id"] == "2222"      # its neighbour is untouched


def test_a_cleared_field_is_actually_cleared():
    """Replace, not merge: a field the user emptied in the form has to go, or the
    editor could never unset an optional field."""
    m = _manifest_with_targets()
    api.set_target(m, "f", 0, {"account_id": "1111"})
    assert m["run"]["fetchers"][0]["targets"][0] == {"account_id": "1111"}


def test_secrets_survive_an_edit_that_did_not_touch_them():
    """The editor can show a target's values without showing its credentials, so
    a replace with no secret_env must preserve what was there — otherwise editing
    a region would silently unwire the target's token."""
    m = _manifest_with_targets()
    api.set_target(m, "f", 1, {"account_id": "2222", "region": "eu-central-1"})
    assert m["run"]["fetchers"][0]["targets"][1]["secrets"] == {"api_token": "${env:TOKEN_B}"}


def test_secrets_are_replaced_when_given():
    m = _manifest_with_targets()
    api.set_target(m, "f", 1, {"account_id": "2222"}, secret_env={"api_token": "TOKEN_C"})
    assert m["run"]["fetchers"][0]["targets"][1]["secrets"] == {"api_token": "${env:TOKEN_C}"}


def test_out_of_range_index_raises():
    m = _manifest_with_targets()
    with pytest.raises(IndexError):
        api.set_target(m, "f", 7, {"account_id": "x"})


def test_unknown_fetcher_raises_rather_than_creating_an_entry():
    """add_target creates the entry it appends to; set_target must not — an index
    into a fetcher that isn't in the manifest is a mistake, not a new entry."""
    m = api.init_manifest()
    with pytest.raises(IndexError):
        api.set_target(m, "nope", 0, {"account_id": "x"})


def test_api_target_and_remove_helpers_take_an_entry_key():
    m = api.init_manifest()
    m["run"]["fetchers"] = [{"use": "f", "targets": [{"id": "a"}]}, {"use": "f", "targets": [{"id": "b"}]}]
    api.set_target(m, "f", 0, {"id": "b2"}, entry_key="f#1")
    api.add_target(m, "f", {"id": "c"}, entry_key="f#1")
    api.remove_target(m, "f", 0, entry_key="f#1")
    assert m["run"]["fetchers"] == [{"use": "f", "targets": [{"id": "a"}]}, {"use": "f", "targets": [{"id": "c"}]}]
    api.remove_entry(m, "f", entry_key="f#1")
    assert m["run"]["fetchers"] == [{"use": "f", "targets": [{"id": "a"}]}]
    api.remove_entry(m, "f")  # no key: every entry of the fetcher, as before
    assert m["run"]["fetchers"] == []


# --------------------------------------------------------------------------- #
# On a fetcher's page: only the open entry changes
# --------------------------------------------------------------------------- #

NAME, FIELD = "aws_cloudtrail_configuration", "region"


@pytest.fixture
def twice(tmp_path):
    """One fetcher listed twice, with targets of its own in each entry."""
    m = api.init_manifest()
    api.set_output_dir(m, str(tmp_path / "evidence"))
    m["run"]["fetchers"] = [{"use": NAME, "targets": [{FIELD: "us-east-1"}, {FIELD: "us-west-2"}]},
                            {"use": NAME, "targets": [{FIELD: "eu-west-1"}]}]
    api.dump_manifest(m, tmp_path / "targets.yaml", REPO_ROOT)
    return tmp_path / "targets.yaml"


def _targets(path) -> list:
    return [[t[FIELD] for t in e.get("targets") or []] for e in api.read_manifest(path)["run"]["fetchers"]]


def test_enter_on_a_target_opens_it_with_its_values_and_changes_only_that_entry(twice, run_tui, on_setup):
    async def body(app, pilot):
        await on_setup(app, pilot, f"{NAME}#1", "target:0")
        assert isinstance(app.screen, FormModal)
        field = next(r for r in app.screen.query(FieldRow) if r.spec["key"] == FIELD).query_one(Input)
        was, field.value = field.value, "eu-central-1"
        await pilot.press("ctrl+s")
        await pilot.pause()
        return was

    assert run_tui(body, twice) == "eu-west-1"
    assert _targets(twice) == [["us-east-1", "us-west-2"], ["eu-central-1"]]


def test_x_on_a_target_names_it_and_asks_first(twice, run_tui, on_setup):
    async def body(app, pilot):
        await on_setup(app, pilot, NAME, "target:1", press="x")
        assert isinstance(app.screen, ConfirmModal)
        asked = app.screen._message
        await pilot.press("n")
        await pilot.pause()
        kept = _targets(twice)
        await pilot.press("x", "y")
        await pilot.pause()
        return asked, kept

    asked, kept = run_tui(body, twice)
    assert "us-west-2" in asked and kept == [["us-east-1", "us-west-2"], ["eu-west-1"]]
    assert _targets(twice) == [["us-east-1"], ["eu-west-1"]]


def test_removing_the_second_of_two_entries_leaves_the_first(twice, run_tui, on_setup):
    async def body(app, pilot):
        await on_setup(app, pilot, f"{NAME}#1", "remove")
        assert isinstance(app.screen, ConfirmModal)
        await pilot.press("y")
        await pilot.pause()

    run_tui(body, twice)
    assert _targets(twice) == [["us-east-1", "us-west-2"]]
