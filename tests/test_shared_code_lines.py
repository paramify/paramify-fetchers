"""Each evidence set's `Shared code:` lines match the shared code its entry reaches.

Paramify gets only a fetcher's entry script, so an assessor learns from these
lines that the entry isn't the whole script. A fetcher that lists them must list
exactly the shared files tools/shared_code.py finds, under a heading written
exactly `Shared code:` on its own line. A fetcher that reaches shared code without
listing it must be in the frozen baseline; a new one can't be. The baseline
shrinks as fetchers gain their lines.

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
from typing import Dict, List, Set, Tuple

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tools"))

import shared_code  # noqa: E402

BASELINE = Path(__file__).parent / "shared_code_baseline.txt"
BASELINE_SHA256 = "d972df7b722a4cd815cf120edf99caa54d52409ba9fd62b562f9a8f8a4282af9"
LINK = "https://github.com/paramify/paramify-fetchers/blob/main/fetchers/"


@pytest.fixture(scope="module")
def fetchers() -> List[Tuple[str, Path, str]]:
    return shared_code.fetchers()


@pytest.fixture(scope="module")
def reach(fetchers: List[Tuple[str, Path, str]]) -> Dict[str, Set[str]]:
    modules = shared_code.shared_modules()  # raises if two shared modules share a name
    return {name: shared_code.relative(shared_code.reached(entry, modules)) for name, entry, _ in fetchers}


def test_listed_shared_code_matches_what_the_entry_reaches(fetchers, reach) -> None:
    wrong = []
    for name, _entry, instructions in fetchers:
        listed = shared_code.listed(instructions)
        if listed is not None and listed != reach[name]:
            wrong.append(f"{name}: missing {sorted(reach[name] - listed)}, extra {sorted(listed - reach[name])}")
    assert not wrong, "Shared code: lines don't match (python tools/shared_code.py <dir> prints them):\n" + "\n".join(wrong)


def test_a_shared_code_heading_is_written_exactly(fetchers) -> None:
    # Otherwise listed() reads no section, and a baselined fetcher's lines go unchecked.
    wrong = sorted(name for name, _entry, instructions in fetchers if shared_code.misheaded(instructions))
    assert not wrong, f"write the heading as `Shared code:` on its own line, links below it: {wrong}"


def test_unlisted_shared_code_is_only_in_the_frozen_baseline(fetchers, reach) -> None:
    assert hashlib.sha256(BASELINE.read_bytes()).hexdigest() == BASELINE_SHA256, "shared_code_baseline.txt is frozen"
    baseline = set(BASELINE.read_text().split())
    new = sorted(set(shared_code.unlisted(fetchers, reach)) - baseline)
    assert not new, f"add a Shared code: section (python tools/shared_code.py fetchers/<name>): {new}"


def test_baseline_names_real_fetchers(fetchers) -> None:
    names = {name for name, _e, _i in fetchers}
    gone = sorted(set(BASELINE.read_text().split()) - names)
    assert not gone, f"deleted or renamed: regenerate the baseline and update BASELINE_SHA256: {gone}"


# --- the walk, on fetchers that use each mechanism ----------------------------------

@pytest.mark.parametrize("fetcher, expected", [
    # Python imports, followed transitively (fetcher_run imports failure_rules and fetcher_status).
    ("datadog/agent_hosts", {"_lib/failure_rules.py", "_lib/fetcher_run.py", "_lib/fetcher_status.py",
                             "datadog/_shared/datadog_client.py", "datadog/_shared/datadog_paging.py"}),
    # bash `source`, followed into aws.sh, which sources status.sh.
    ("aws/s3_public_access_block", {"aws/_shared/aws.sh", "_lib/status.sh"}),
])
def test_reach_follows_imports_and_source(reach, fetcher: str, expected: set) -> None:
    assert reach[fetcher] == expected


def test_reach_includes_a_sibling_fetcher_loaded_by_name(reach) -> None:
    assert "azure/resource_inventory/fetcher.py" in reach["azure/asset_inventory"]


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
