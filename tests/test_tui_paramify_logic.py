"""What the Paramify page says about a workspace, tested without starting the app."""

from __future__ import annotations

import pytest

pytest.importorskip("textual")

from framework.tui import paramify_plans as plans  # noqa: E402
from framework.tui import paramify_rows as rows  # noqa: E402


def fetcher(label: str = "f", *, paired=True, pairs=(), exists=True, artifacts=1, ready=True) -> dict:
    return {
        "label": label, "ready": ready, "script": "in_sync",
        "validators": [{"key": "v1", "name": "One", "id": "1", "paired": paired}],
        "pairs": [{"capability_id": c, "function": "MONITOR", "validator_key": "v1", "pair_id": p} for c, p in pairs],
        "evidence_set": {"id": "s", "reference_id": "EVD-1", "exists": exists, "artifact_count": artifacts},
    }


def status(*fetchers: dict, token=True, errors=None, capabilities=()) -> dict:
    return {
        "workspace": {"token": token, "base_url": "https://app.example.com"}, "errors": errors or {},
        "fetchers": list(fetchers), "pipelines_count": 0, "skipped": [], "capabilities": list(capabilities),
    }


def plain(cell) -> str:
    return getattr(cell, "plain", cell)


# -- a failed read is unknown, never a value that looks read ------------------ #


def test_a_set_that_was_not_read_shows_question_marks():
    cells = [plain(c) for c in rows.grid_cells(fetcher(paired=None, exists=None, artifacts=None, ready=False), True)]
    assert cells[1] == "?" and cells[3] == "?/1" and cells[4] == "?" and cells[5] == "?"


def test_totals_do_not_count_what_was_not_read():
    text = rows.totals_text([fetcher()], 1, {"evidence_sets": "boom"}).plain
    assert "evidence sets ?/1" in text and "capability links ?" in text and "scripts 1/1" in text


def test_no_links_and_links_not_read_are_different():
    assert rows.why_no_links(fetcher(), True, {}).plain == rows.NO_LINKS
    unread = rows.why_no_links(fetcher(exists=None), True, {"evidence_sets": "boom"})
    assert "Couldn't read the evidence sets: boom" in unread.plain
    assert rows.why_no_links(fetcher(pairs=[("c1", "p1")]), True, {}) is None


def test_the_summary_names_the_part_that_failed():
    assert rows.status_problem(status(errors={"evidence_sets": "boom"})).startswith("Couldn't read evidence sets: boom.")
    assert rows.status_problem(status(errors={"capabilities": "boom"})) is None  # its own view says so
    assert rows.status_problem(status(token=False)) == rows.NO_TOKEN


def test_a_failed_read_says_how_old_the_shown_status_is():
    assert "from 10:00" in rows.read_problem("timeout", False, "10:00")
    assert "from" not in rows.read_problem("timeout", False, None)
    assert "Fix it" in rows.read_problem("bad manifest", True, None)


# -- capabilities ------------------------------------------------------------- #


def test_a_pair_outside_the_manifest_is_counted_apart():
    cap = {"id": "c1", "reference_id": "SC-1", "name": "Logs", "functions": [{"pairs": [{"pair_id": "p1"}, {"pair_id": "p2"}]}]}
    st = status(fetcher("mine", pairs=[("c1", "p1")]), capabilities=[cap])
    pairs, others = rows.pairs_by_capability(st), rows.other_pairs(st)
    assert pairs == {"c1": [("mine", "MONITOR", ["One"])]} and others == {"c1": 1}
    [(cap_id, cells)] = rows.capability_rows(st, pairs, others, "")
    assert (cap_id, plain(cells[2]), plain(cells[3])) == ("c1", "2", "mine  +1 from other evidence sets")


def test_the_capability_filter_reads_name_and_reference():
    st = status(capabilities=[{"id": "c1", "reference_id": "SC-1", "name": "Logs"}])
    assert [len(rows.capability_rows(st, {}, {}, t)) for t in ("sc-1", "log", "zzz")] == [1, 1, 0]


@pytest.mark.parametrize(("keep", "lands"), [("b", "c"), ("c", "c"), ("d", "c"), ("gone", "a"), (None, "a")])
def test_the_cursor_lands_on_the_next_row_that_still_shows(keep, lands):
    every = [{"label": n} for n in "abcd"]
    assert rows.landing(keep, every, [{"label": "a"}, {"label": "c"}]) == lands


# -- what a sync asks before it writes ---------------------------------------- #


def test_nothing_to_sync_asks_nothing():
    assert plans.scripts_plan({"drift": 1}, 0, "u").question is None
    assert "1 changed in Paramify, kept" in plans.scripts_plan({"drift": 1}, 0, "u").done.plain
    assert plans.validators_plan([{"key": "k", "outcome": "would_skip_exists"}], [], "u").question is None


def test_a_sync_with_only_updates_still_asks():
    assert "(0 new, 1 updated)" in plans.scripts_plan({"update": 1}, 0, "u").question
    assert "Update 1 validator" in plans.validators_plan([{"key": "k", "outcome": "would_update"}], [], "u").question


def test_a_capability_proven_only_by_the_manifest_has_no_outside_pairs():
    cap = {"id": "c1", "functions": [{"pairs": [{"pair_id": "p1"}]}]}
    assert rows.other_pairs(status(fetcher(pairs=[("c1", "p1")]), capabilities=[cap])) == {}


def test_a_failed_preview_is_never_reported_as_in_sync():
    assert "preview failed" in plans.scripts_plan({}, 2, "u").done.plain
    assert "preview failed" in plans.validators_plan([{"outcome": "error"}], [], "u").done.plain


def test_the_scripts_question_says_where_and_how_many():
    question = plans.scripts_plan({"create": 1, "update": 2, "drift": 1}, 1, "app.example.com").question
    assert "Sync 3 scripts to app.example.com (1 new, 2 updated)" in question
    assert "--force" in question and "preview failed for 1 script" in question


def test_the_validators_question_warns_that_an_update_replaces_edits():
    results = [{"key": "new", "outcome": "would_create"}, {"key": "old", "outcome": "would_update"},
               {"key": "p", "outcome": "would_skip_exists", "would_pair": ["a", "b"]}]
    question = plans.validators_plan(results, [], "app.example.com").question
    assert question.startswith("In app.example.com:") and "replaces any edits" in question
    assert "Create 1 validator" in question and "2 more evidence sets: p" in question


def test_a_missing_evidence_set_is_named_first():
    assert "press s first" in plans.validators_plan([], [fetcher(exists=False)], "u").done.plain
