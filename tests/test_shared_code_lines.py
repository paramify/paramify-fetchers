"""Each evidence set's `Shared code:` lines match the shared code its entry reaches.

Paramify gets only a fetcher's entry script, so an assessor learns from these
lines that the entry isn't the whole script. A fetcher that lists them must list
exactly the shared files tools/shared_code.py finds. A fetcher that reaches
shared code without listing it must be in the frozen baseline; a new one can't
be, so the baseline only shrinks as fetchers gain their lines.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path
from typing import Dict, List, Tuple

import pytest
import yaml

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tools"))

import shared_code  # noqa: E402

BASELINE = Path(__file__).parent / "shared_code_baseline.txt"
BASELINE_SHA256 = "d972df7b722a4cd815cf120edf99caa54d52409ba9fd62b562f9a8f8a4282af9"


def _fetchers() -> List[Tuple[str, Path, str]]:
    """(category/name, entry path, instructions) for every fetcher."""
    out = []
    for spec_path in sorted(shared_code.FETCHERS.glob("*/*/fetcher.yaml")):
        if any(part.startswith("_") for part in spec_path.relative_to(shared_code.FETCHERS).parts[:-1]):
            continue
        spec = yaml.safe_load(spec_path.read_text())
        entry = spec_path.parent / ((spec.get("runtime") or {}).get("entry") or "fetcher.py")
        instructions = (spec.get("evidence_set") or {}).get("instructions") or ""
        out.append((str(spec_path.parent.relative_to(shared_code.FETCHERS)), entry, instructions))
    return out


FETCHERS = _fetchers()
MODULES = shared_code.shared_modules()


def _reach() -> Dict[str, set]:
    return {name: shared_code.relative(shared_code.reached(entry, MODULES)) for name, entry, _ in FETCHERS}


REACH = _reach()


def test_listed_shared_code_matches_what_the_entry_reaches() -> None:
    wrong = []
    for name, _entry, instructions in FETCHERS:
        listed = shared_code.listed(instructions)
        if listed is not None and listed != REACH[name]:
            wrong.append(f"{name}: missing {sorted(REACH[name] - listed)}, extra {sorted(listed - REACH[name])}")
    assert not wrong, "Shared code: lines don't match (python tools/shared_code.py <dir> prints them):\n" + "\n".join(wrong)


def test_unlisted_shared_code_is_only_in_the_frozen_baseline() -> None:
    assert hashlib.sha256(BASELINE.read_bytes()).hexdigest() == BASELINE_SHA256, "shared_code_baseline.txt is frozen"
    baseline = set(BASELINE.read_text().split())
    unlisted = {name for name, _e, instructions in FETCHERS if REACH[name] and shared_code.listed(instructions) is None}
    new = sorted(unlisted - baseline)
    assert not new, f"add a Shared code: section (python tools/shared_code.py fetchers/<name>): {new}"


def test_baseline_names_real_fetchers() -> None:
    names = {name for name, _e, _i in FETCHERS}
    assert not set(BASELINE.read_text().split()) - names


# --- the walk, on fetchers that use each mechanism ----------------------------------

@pytest.mark.parametrize("fetcher, expected", [
    # Python imports, followed transitively (fetcher_run imports failure_rules and fetcher_status).
    ("datadog/agent_hosts", {"_lib/failure_rules.py", "_lib/fetcher_run.py", "_lib/fetcher_status.py",
                             "datadog/_shared/datadog_client.py", "datadog/_shared/datadog_paging.py"}),
    # bash `source`, followed into aws.sh, which sources status.sh.
    ("aws/s3_public_access_block", {"aws/_shared/aws.sh", "_lib/status.sh"}),
])
def test_reach_follows_imports_and_source(fetcher: str, expected: set) -> None:
    assert REACH[fetcher] == expected


def test_reach_includes_a_sibling_fetcher_loaded_by_name() -> None:
    assert "azure/resource_inventory/fetcher.py" in REACH["azure/asset_inventory"]


def test_listed_reads_only_the_shared_code_section() -> None:
    text = (
        "Script: https://github.com/paramify/paramify-fetchers/blob/main/fetchers/x/y/fetcher.py\n\n"
        "Shared code:\n"
        "- https://github.com/paramify/paramify-fetchers/blob/main/fetchers/x/_shared/x_client.py — keys\n"
        "- https://github.com/paramify/paramify-fetchers/blob/main/fetchers/_lib/fetcher_status.py — status\n\n"
        "Calls GET /things.\n"
    )
    assert shared_code.listed(text) == {"x/_shared/x_client.py", "_lib/fetcher_status.py"}
    assert shared_code.listed("Script: https://example.invalid\n\nCalls GET /things.") is None
