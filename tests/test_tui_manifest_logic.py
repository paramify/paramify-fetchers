"""What the manifest editor's rows and forms say, tested without starting the app."""

from __future__ import annotations

import pytest

pytest.importorskip("textual")

from framework.tui import manifest_forms, manifest_rows  # noqa: E402

FETCHER = {
    "name": "x",
    "config": [{"name": "days", "type": "integer", "default": 30}],
    "secrets": [{"name": "token", "env": "X_TOKEN"}, {"name": "pw", "env": "X_PW", "per_target": True}],
    "supports_targets": True,
    "target_schema": [{"name": "host", "required": True}, {"name": "port", "required": True, "default": 443}],
}


def by_key(specs: list[dict]) -> dict[str, dict]:
    return {s["key"]: s for s in specs}


# -- rows ------------------------------------------------------------------- #


def test_an_error_lands_on_its_own_entry_only():
    entries = [{"use": "x"}, {"use": "x"}, {"use": "gone"}]
    errors = ["x#1: bad config", "entry[2] uses unknown fetcher: gone", "run.output_dir is missing"]
    assert manifest_rows.bucket_errors(errors, entries) == {
        "x#1": ["x#1: bad config"],
        "gone": ["entry[2] uses unknown fetcher: gone"],
    }


def test_an_error_index_outside_the_manifest_is_ignored():
    assert manifest_rows.bucket_errors(["entry[9] uses unknown fetcher: y", "entry[z] odd"], [{"use": "x"}]) == {}


def test_counts_leave_out_per_target_secrets_and_default_config():
    assert manifest_rows.secret_counts(FETCHER, {"secrets": {"token": "${env:A}"}}) == (1, 1)
    assert manifest_rows.config_counts([{"source": "entry"}, {"source": "default"}, {"source": None}]) == (1, 3)


@pytest.mark.parametrize(
    ("errors", "missing", "text"),
    [([], [], "✓ ready"), (["a"], [], "⚠ 1"), ([], ["A", "B"], "✗ needs A +1"), (["a"], ["A"], "✗ needs A")],
)
def test_status_never_says_ready_when_something_stops_the_entry(errors, missing, text):
    cell = manifest_rows.status_cell(errors, missing).plain
    assert text in cell and ("ready" in cell) == (not errors and not missing)


def test_an_unknown_fetcher_has_a_row():
    cells = manifest_rows.entry_cells({"use": "gone"}, None, None, ["e"], [])
    assert cells[0].plain.startswith("gone") and cells[1:5] == ["—"] * 4 and cells[6] == "—"


def test_the_line_under_the_table_puts_problems_before_variables():
    assert "1 problem" in manifest_rows.issues_line(["broken"], ["A"]).plain
    assert manifest_rows.issues_line([], ["A"], ["T"]).plain.startswith("1 variable needs a value before a run:  A")
    assert manifest_rows.issues_line([]).plain == "✓ ready to run"
    assert "+1 more" in manifest_rows.issues_line(["a", "b", "c", "d"]).plain


# -- forms ------------------------------------------------------------------ #


def test_the_entry_form_shows_the_entry_and_offers_the_default_variable():
    form = manifest_forms.entry_form(FETCHER, {"use": "x", "config": {"days": 7}}, {})
    assert by_key(form.groups["config"])["days"]["value"] == 7
    assert [(s["key"], s["value"]) for s in form.groups["secrets"]] == [("token", "X_TOKEN")]


def test_a_wired_secret_shows_its_own_variable():
    form = manifest_forms.entry_form(FETCHER, {"secrets": {"token": "${env:MINE}"}}, {})
    assert form.groups["secrets"][0]["value"] == "MINE"


def test_a_pipeline_entry_is_not_offered_direct_delivery():
    fields = by_key(manifest_forms.entry_form({**FETCHER, "pipeline": True}, {}, {}).groups["paramify"])
    assert "delivery" not in fields
    assert ("direct", "direct") not in fields["no_request"]["options"]


def test_a_new_target_has_no_guessed_secret_and_an_existing_one_does():
    assert manifest_forms.target_form(FETCHER)["secrets"][0]["value"] == ""
    assert manifest_forms.target_form(FETCHER, {"host": "h"})["secrets"][0]["value"] == "X_PW"


def test_a_required_target_field_with_a_default_is_not_missing():
    assert manifest_forms.missing_target_fields(FETCHER, {}) == ["host"]
    assert manifest_forms.missing_target_fields(FETCHER, {"host": "h"}) == []


def test_saving_the_paramify_block_changes_only_what_the_user_changed():
    # NOT_SET is a value the form can't show, so it opened blank and must stay.
    entry = {"paramify": {"frequency": "NOT_SET", "delivery": "auto", "approval": "MANUAL"}}
    manifest_forms.apply_paramify(entry, {"owner": "sam"}, {"frequency": None, "approval": "MANUAL", "owner": None})
    assert entry["paramify"] == {"frequency": "NOT_SET", "delivery": "auto", "owner": "sam"}


def test_a_new_stack_drops_the_old_stack_name():
    entry = {"paramify": {"stack": "s1", "stack_name": "One"}}
    manifest_forms.apply_paramify(entry, {"stack": "s2"}, {"stack": "s1"})
    assert entry["paramify"] == {"stack": "s2"}


def test_clearing_every_field_removes_the_block():
    entry = {"paramify": {"stack": "s1", "stack_name": "One"}}
    manifest_forms.apply_paramify(entry, {}, {"stack": "s1"})
    assert "paramify" not in entry
