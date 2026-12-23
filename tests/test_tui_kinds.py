"""The console keeps evidence and scan reports apart wherever it lists fetchers.

A platform can ship both kinds (wiz does), and the kind — not the platform —
decides where a fetcher's output goes. These tests stage a temp repo root with
one platform holding one of each, because the repo itself has no scan-report
fetcher on main to test against, and lock in that:

  * the catalog and the add picker group by kind first, platform second
  * every view of a fetcher says its kind and where its output goes
  * the manifest table says where each entry sends, and flags a scan report
    that has no assessment yet
  * the console calls the second kind "scan reports"

Written sync (asyncio.run per test) so the suite needs no async pytest plugin.
"""

from __future__ import annotations

from pathlib import Path

import pytest

pytest.importorskip("textual", reason="TUI tests need the 'tui' extra")


from framework import api  # noqa: E402
from framework.issue_reports import (  # noqa: E402
    ASSESSMENT_ID_FIELD,
    ASSESSMENT_NAME_FIELD,
    CLOSE_CYCLE_FIELD,
)

REPO_ROOT = Path(__file__).resolve().parents[1]

EVIDENCE = "acme_settings"
SCAN = "acme_findings"
OTHER = "zeta_policy"


def _stage_root(root: Path) -> Path:
    """A repo root whose `acme` platform ships one fetcher of each kind, plus a
    second platform with evidence only."""
    schemas = root / "framework" / "schemas"
    schemas.mkdir(parents=True)
    for src in (REPO_ROOT / "framework" / "schemas").glob("*.json"):
        (schemas / src.name).write_bytes(src.read_bytes())

    def fetcher(category: str, short: str, body: str) -> None:
        fdir = root / "fetchers" / category / short
        fdir.mkdir(parents=True)
        (fdir / "fetcher.yaml").write_text(body)
        (fdir / "fetcher.py").write_text("")

    common = "version: 0.1.0\nruntime:\n  type: python\n  entry: fetcher.py\nsecrets: []\n"
    fetcher("acme", "settings", (
        f"name: {EVIDENCE}\ndescription: acme tenant settings\ncategory: acme\n{common}"
        "output:\n  type: json\n  path: settings.json\n"
        "evidence_set:\n  reference_id: EVD-ACME-SETTINGS\n  name: Acme settings\n"
    ))
    fetcher("acme", "findings", (
        f"name: {SCAN}\ndescription: acme vulnerability export\ncategory: acme\n{common}"
        "kind: issue_report\n"
        "output:\n  type: csv\n  path: findings.csv\n"
        "issue_report:\n  assessment_type: VULNERABILITY\n  title: Acme findings\n"
    ))
    fetcher("zeta", "policy", (
        f"name: {OTHER}\ndescription: zeta policy\ncategory: zeta\n{common}"
        "output:\n  type: json\n  path: policy.json\n"
        "evidence_set:\n  reference_id: EVD-ZETA-POLICY\n  name: Zeta policy\n"
    ))
    return root


def _manifest(root: Path, entries: list, config: dict | None = None) -> Path:
    manifest = api.init_manifest()
    api.set_output_dir(manifest, str(root / "evidence"))
    for name in entries:
        api.add_entry(manifest, name)
    for field, value in (config or {}).items():
        api.set_fetcher_config(manifest, SCAN, field, value)
    path = root / "kinds-test.yaml"
    api.dump_manifest(manifest, path, root)
    return path



def test_descriptors_say_where_the_output_goes(tmp_path):
    root = _stage_root(tmp_path)
    by_name = {f["name"]: f for c in api.catalog(root)["categories"] for f in c["fetchers"]}
    assert by_name[EVIDENCE]["evidence_set"]["reference_id"] == "EVD-ACME-SETTINGS"
    assert "issue_report" not in by_name[EVIDENCE]
    assert by_name[SCAN]["issue_report"]["format"] == "csv"
    assert "evidence_set" not in by_name[SCAN]


# --------------------------------------------------------------------------- #
# the Set up tab
# --------------------------------------------------------------------------- #

async def _lines(app, pilot, on_setup, place) -> dict:
    page = await on_setup(app, pilot, place)
    return {i: r.text.plain for i, r in page._rows.items()}


def test_a_tools_page_tags_a_scan_report_and_says_it_has_no_assessment(tmp_path, run_tui, on_setup):
    root = _stage_root(tmp_path)

    async def body(app, pilot):
        return await _lines(app, pilot, on_setup, "acme"), await _lines(app, pilot, on_setup, SCAN), \
            await _lines(app, pilot, on_setup, EVIDENCE)

    tool, scan, evidence = run_tui(body, _manifest(root, [EVIDENCE, SCAN]), root)
    assert "scan report" in tool[f"fetcher:{SCAN}"] and "needs a Paramify assessment" in tool[f"fetcher:{SCAN}"]
    assert "scan report" not in tool[f"fetcher:{EVIDENCE}"]
    assert "no assessment chosen" in scan["assessment"]
    assert "EVD-ACME-SETTINGS" in evidence["info"]
    assert not any(k.startswith("setting:assessment") for k in scan), "the assessment's fields are one line"


def test_each_entry_of_a_fetcher_listed_twice_shows_and_changes_its_own_assessment(
        tmp_path, run_tui, on_setup, monkeypatch):
    root = _stage_root(tmp_path)
    manifest = api.init_manifest()
    api.set_output_dir(manifest, str(root / "evidence"))
    manifest["run"]["fetchers"] = [
        {"use": SCAN, "config": {ASSESSMENT_ID_FIELD: "a-1", ASSESSMENT_NAME_FIELD: "Acme Vulns",
                                 CLOSE_CYCLE_FIELD: "after_run"}},
        {"use": SCAN, "config": {ASSESSMENT_ID_FIELD: "a-2", ASSESSMENT_NAME_FIELD: "Beta Vulns"}}]
    path = root / "kinds-test.yaml"
    api.dump_manifest(manifest, path, root)
    monkeypatch.setattr(api, "list_assessments", lambda kind: [{"id": "a-3", "name": "Gamma"}])

    async def body(app, pilot):
        first = (await _lines(app, pilot, on_setup, SCAN))["assessment"]
        second = (await _lines(app, pilot, on_setup, f"{SCAN}#1"))["assessment"]
        await on_setup(app, pilot, f"{SCAN}#1", "assessment")
        for choice in ("a-3", "never"):
            await app.workers.wait_for_complete()
            await pilot.pause()
            app.screen.dismiss(choice)
            await pilot.pause()
        return first, second

    first, second = run_tui(body, path, root)
    assert "Acme Vulns · after_run" in first and "Beta Vulns · close unset" in second
    kept, changed = (e["config"] for e in api.read_manifest(path)["run"]["fetchers"])
    assert kept[ASSESSMENT_ID_FIELD] == "a-1" and kept[CLOSE_CYCLE_FIELD] == "after_run"
    assert changed[ASSESSMENT_ID_FIELD] == "a-3" and changed[CLOSE_CYCLE_FIELD] == "never"
