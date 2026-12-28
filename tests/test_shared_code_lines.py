"""Each evidence set's `Shared code:` lines match the shared code its entry reaches.

Paramify gets only a fetcher's entry script, so an assessor learns from these
lines that the entry isn't the whole script. A fetcher that lists them must list
exactly the shared files tools/shared_code.py finds, in its order (the files the
entry calls into first, the ones it only imports last), under a heading written
exactly `Shared code:` on its own line. Issue reports are skipped: they have no evidence set to list
them in. A fetcher that reaches shared code without
listing it must be in the frozen baseline; a new one can't be. The baseline only
shrinks: a baselined fetcher that gains its lines must leave it, so deleting
those lines later fails here too.

Deleting or renaming a fetcher in the baseline changes the baseline too:
test_baseline_names_real_fetchers fails until you regenerate it and update
BASELINE_SHA256 (a renamed one comes back under its new name).

Regenerate the baseline (and check a reviewer's copy with diff):
    python tools/shared_code.py --unlisted > tests/shared_code_baseline.txt
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path
from typing import List, Set, Tuple

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tools"))

import shared_code  # noqa: E402

BASELINE = Path(__file__).parent / "shared_code_baseline.txt"
BASELINE_SHA256 = "7e11da650f733a389652109f3ffa1b5ed8a410d7a6d3f3c9707bbd49d4f02d83"
LINK = "https://github.com/paramify/paramify-fetchers/blob/main/fetchers/"


@pytest.fixture(scope="module")
def fetchers() -> List[Tuple[str, Path, str]]:
    return shared_code.fetchers()


def test_shared_code_lines_match_what_each_entry_reaches(fetchers) -> None:
    """Both tree-wide checks in one test, so the walk over every fetcher (about 4 s) runs
    once per CI run: CI shards by test, and a shared fixture would walk again in each shard."""
    assert hashlib.sha256(BASELINE.read_bytes()).hexdigest() == BASELINE_SHA256, "shared_code_baseline.txt is frozen"
    modules = shared_code.shared_modules()  # raises if two shared modules share a name
    reach = {name: shared_code.relative(shared_code.reached(entry, modules)) for name, entry, _ in fetchers}
    wrong = []
    for name, entry, instructions in fetchers:
        listed = shared_code.listed_in_order(instructions)
        if listed is None:
            continue
        if set(listed) != reach[name]:
            wrong.append(f"{name}: missing {sorted(reach[name] - set(listed))}, extra {sorted(set(listed) - reach[name])}")
        elif listed != shared_code.ordered(entry, modules):
            wrong.append(f"{name}: out of order; called files first, imported-only last: "
                         f"{shared_code.ordered(entry, modules)}")
    assert not wrong, "Shared code: lines don't match (python tools/shared_code.py <dir> prints them):\n" + "\n".join(wrong)
    new = sorted(set(shared_code.unlisted(fetchers, reach)) - set(BASELINE.read_text().split()))
    assert not new, f"add a Shared code: section (python tools/shared_code.py fetchers/<name>): {new}"


def test_a_shared_code_heading_is_written_exactly(fetchers) -> None:
    # Otherwise listed() reads no section, and a baselined fetcher's lines go unchecked.
    wrong = sorted(name for name, _entry, instructions in fetchers if shared_code.misheaded(instructions))
    assert not wrong, f"write the heading as `Shared code:` on its own line, links below it: {wrong}"


def test_baseline_only_shrinks(fetchers) -> None:
    listed_now = sorted(name for name, _entry, instructions in fetchers
                        if name in set(BASELINE.read_text().split()) and shared_code.listed(instructions) is not None)
    assert not listed_now, f"now listed: regenerate the baseline and update BASELINE_SHA256: {listed_now}"


def test_baseline_names_real_fetchers(fetchers) -> None:
    names = {name for name, _e, _i in fetchers}
    gone = sorted(set(BASELINE.read_text().split()) - names)
    assert not gone, f"deleted or renamed: regenerate the baseline and update BASELINE_SHA256: {gone}"


# --- the walk, on fetchers that use each mechanism ----------------------------------

def _reach(fetchers: List[Tuple[str, Path, str]], name: str) -> Set[str]:
    entry = next(e for n, e, _i in fetchers if n == name)
    return shared_code.relative(shared_code.reached(entry))


@pytest.mark.parametrize("fetcher, expected", [
    # Python imports, followed transitively (fetcher_run imports failure_rules and fetcher_status).
    ("datadog/agent_hosts", {"_lib/failure_rules.py", "_lib/fetcher_run.py", "_lib/fetcher_status.py",
                             "datadog/_shared/datadog_client.py", "datadog/_shared/datadog_paging.py"}),
    # bash `.` and `source`.
    ("checkov/kubernetes", {"checkov/_shared/clone.sh", "_lib/status.sh"}),
])
def test_reach_follows_imports_and_source(fetchers, fetcher: str, expected: set) -> None:
    assert _reach(fetchers, fetcher) == expected


def test_reach_follows_source_through_a_shared_bash_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    files = {"demo/one/fetcher.sh": 'source "$(dirname "$0")/../_shared/demo.sh"\n',
             "demo/_shared/demo.sh": 'source "$(dirname "${BASH_SOURCE[0]}")/../../_lib/status.sh"\n',
             "_lib/status.sh": ""}
    root = tmp_path.resolve()
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    monkeypatch.setattr(shared_code, "FETCHERS", root)
    reached = shared_code.relative(shared_code.reached(root / "demo/one/fetcher.sh"))
    assert reached == {"demo/_shared/demo.sh", "_lib/status.sh"}


def test_order_puts_the_files_the_entry_calls_first(fetchers) -> None:
    entry = next(e for n, e, _i in fetchers if n == "datadog/agent_hosts")
    # The entry calls into the first three; fetcher_run imports the last two.
    assert shared_code.ordered(entry) == ["datadog/_shared/datadog_client.py", "datadog/_shared/datadog_paging.py",
                                          "_lib/fetcher_run.py", "_lib/failure_rules.py", "_lib/fetcher_status.py"]


@pytest.mark.parametrize("source, called", [
    ("from mod_a import go\ngo()\n", {"mod_a"}),
    ("import mod_a\nmod_a.client.go()\n", {"mod_a"}),  # through an attribute chain
    ("from mod_a import go as run\nrun()\n", {"mod_a"}),
    ("from mod_a import Failed\ntry:\n    pass\nexcept Failed:\n    pass\n", set()),  # imported, never called
    ("from mod_a import go\nfrom mod_b import LIMIT\ngo(LIMIT)\n", {"mod_a"}),  # a constant isn't a call
])
def test_called_counts_only_calls_from_the_entry(tmp_path: Path, source: str, called: set) -> None:
    modules = {name: tmp_path / f"{name}.py" for name in ("mod_a", "mod_b")}
    entry = tmp_path / "fetcher.py"
    entry.write_text(source)
    assert {path.stem for path in shared_code._called(entry, modules)} == called


def test_the_generator_keeps_the_words_already_listed(capsys) -> None:
    assert shared_code.main(["shared_code.py", str(shared_code.FETCHERS / "datadog" / "agent_hosts")]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == "Shared code:"
    assert lines[1] == f"- {LINK}datadog/_shared/datadog_client.py — Datadog base URL and API keys"
    assert lines[-1].startswith(f"- {LINK}_lib/fetcher_status.py — ")


def test_reach_includes_a_sibling_fetcher_loaded_by_name(fetchers) -> None:
    assert "azure/resource_inventory/fetcher.py" in _reach(fetchers, "azure/asset_inventory")


@pytest.mark.parametrize("source, followed", [
    ("import sibling_fetchers\nsibling_fetchers.load('resource_inventory')\n", True),
    ("from sibling_fetchers import load\nload('resource_inventory')\n", True),
    ("from sibling_fetchers import load as sibling\nsibling('resource_inventory')\n", True),
    ("def load(name):\n    pass\nload('resource_inventory')\n", False),  # some other load()
    ("import sibling_fetchers\nsibling_fetchers.load(name)\n", False),  # not a literal
])
def test_sibling_load_forms(tmp_path: Path, source: str, followed: bool) -> None:
    entry = tmp_path / "fetcher.py"
    entry.write_text(source)
    target = shared_code.FETCHERS / "azure" / "resource_inventory" / "fetcher.py"
    assert (target in shared_code._python_reach(entry, {})) is followed


def test_shared_module_names_must_be_unique(tmp_path: Path) -> None:
    for folder in ("a/_shared", "b/_shared"):
        (tmp_path / folder).mkdir(parents=True)
        (tmp_path / folder / "client.py").write_text("")
    with pytest.raises(ValueError, match="two shared modules are named client"):
        shared_code.shared_modules(tmp_path)


def test_listed_reads_only_the_shared_code_section() -> None:
    text = (
        f"Script: {LINK}x/y/fetcher.py\n\n"
        "Shared code:\n"
        f"- {LINK}x/_shared/x_client.py — keys\n"
        f"- {LINK}_lib/fetcher_status.py — status\n\n"
        "Calls GET /things.\n"
    )
    assert shared_code.listed(text) == {"x/_shared/x_client.py", "_lib/fetcher_status.py"}
    assert shared_code.misheaded(text) is False
    assert shared_code.listed("Script: https://example.invalid\n\nCalls GET /things.") is None


@pytest.mark.parametrize("text, misheaded", [
    (f"Shared code: {LINK}_lib/fetcher_status.py\n", True),  # one line
    (f"Shared Code:\n- {LINK}_lib/fetcher_status.py\n", True),  # other case
    (f"Shared code :\n- {LINK}_lib/fetcher_status.py\n", True),  # other spacing
    (f"## Shared code\n- {LINK}_lib/fetcher_status.py\n", True),  # markdown heading, no colon
    (f"Shared code:\n- {LINK}_lib/fetcher_status.py\n", False),  # the exact form
    ("Shared code is listed below the script.\n", False),  # prose, not a heading
    ("Calls GET /things.\n", False),
])
def test_misheaded_finds_a_heading_listed_cannot_read(text: str, misheaded: bool) -> None:
    assert shared_code.misheaded(text) is misheaded


def test_a_folder_with_no_entry_script_gets_a_message_not_a_traceback(tmp_path: Path, capsys) -> None:
    assert shared_code.main(["shared_code.py", str(tmp_path / "okta" / "no_such_fetcher")]) == 2
    assert "no fetcher.py or fetcher.sh in" in capsys.readouterr().err


def test_issue_reports_are_skipped_and_evidence_fetchers_are_not(tmp_path: Path, monkeypatch) -> None:
    # An issue report has no evidence set, so it has nowhere to list shared code.
    for name, kind in (("report", "issue_report"), ("evidence", "evidence")):
        folder = tmp_path / "cat" / name
        folder.mkdir(parents=True)
        (folder / "fetcher.yaml").write_text(f"name: {name}\nkind: {kind}\n")
        (folder / "fetcher.py").write_text("")
    monkeypatch.setattr(shared_code, "FETCHERS", tmp_path)
    assert [name for name, _entry, _instructions in shared_code.fetchers()] == ["cat/evidence"]
    assert shared_code.unlisted(shared_code.fetchers(), {"cat/evidence": {"_lib/x.py"}}) == ["cat/evidence"]
