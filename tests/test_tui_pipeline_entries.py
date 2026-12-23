"""TUI: pipeline fetchers on the Set up tab (where it goes, upload settings, preset sheet)
and the upload log's "waiting for approval" line."""

from __future__ import annotations

from pathlib import Path

import pytest

pytest.importorskip("textual", reason="TUI tests need the 'tui' extra")

from framework import api  # noqa: E402
from framework.tui import palette  # noqa: E402
from framework.tui.modals import FormModal, PreviewModal  # noqa: E402
from framework.tui.render import destination_cell  # noqa: E402
from framework.tui.screens.paramify_events import pipeline_wait_lines  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[1]
PIPELINE = "sophos_endpoint_inventory"


def _text(widget) -> str:
    rendered = widget.render()
    return getattr(rendered, "plain", str(rendered)).strip()


def _manifest(tmp_path: Path, name: str) -> Path:
    manifest = api.init_manifest()
    api.set_output_dir(manifest, str(tmp_path / "evidence"))
    api.add_entry(manifest, name)
    path = tmp_path / "pipeline-entries.yaml"
    api.dump_manifest(manifest, path, REPO_ROOT)
    return path


def _plain_evidence_name() -> str:
    d = api.catalog(REPO_ROOT)
    return next(f["name"] for c in d["categories"] for f in c["fetchers"]
                if not f.get("pipeline") and (f.get("kind") or "evidence") == "evidence" and f.get("evidence_set"))


def test_destination_cell_marks_a_pipeline_set():
    d = {"kind": "inventory", "evidence_set": {"reference_id": "EVD-X"},
         "pipeline": {"type": "inventory", "id_scheme": "x"}}
    assert destination_cell(d, None).plain.endswith(" · pipeline")
    assert destination_cell({"evidence_set": {"reference_id": "EVD-X"}}, None).plain == "EVD-X"


def test_entry_form_hides_direct_settings_for_a_pipeline_entry(tmp_path, run_tui, on_setup):
    async def body(app, pilot):
        await on_setup(app, pilot, PIPELINE, "upload")
        assert isinstance(app.screen, FormModal)
        return {s["key"]: s for s in app.screen._groups["paramify"]}

    specs = run_tui(body, _manifest(tmp_path, PIPELINE))
    assert set(specs) == {"stack", "owner", "approval", "no_request", "frequency"}
    assert specs["approval"]["help"] == "MANUAL waits for someone to approve the batch."
    assert specs["no_request"]["options"] == [("evidence", "evidence"), ("refuse", "refuse")]
    assert specs["no_request"]["help"] == (
        "If the set has no artifact request: evidence (or blank) still sends a batch, refuse stops.")


def test_saving_the_form_keeps_a_pipeline_entrys_settings(tmp_path, run_tui, on_setup):
    import yaml

    path = _manifest(tmp_path, PIPELINE)
    manifest = yaml.safe_load(path.read_text())
    settings = {"no_request": "refuse", "approval": "SUBMISSION", "delivery": "auto"}
    manifest["run"]["fetchers"][0]["paramify"] = dict(settings)
    api.dump_manifest(manifest, path, REPO_ROOT)

    async def body(app, pilot):
        await on_setup(app, pilot, PIPELINE, "upload")
        assert isinstance(app.screen, FormModal)
        shown = {s["key"]: s["value"] for s in app.screen._groups["paramify"]}
        await pilot.press("ctrl+s")
        await pilot.pause()
        return shown

    shown = run_tui(body, path)
    assert shown["no_request"] == "refuse"
    # delivery is not on the form, so the save leaves it as it was.
    assert yaml.safe_load(path.read_text())["run"]["fetchers"][0]["paramify"] == settings


def test_entry_form_keeps_direct_settings_for_ordinary_evidence(tmp_path, run_tui, on_setup):
    name = _plain_evidence_name()

    async def body(app, pilot):
        await on_setup(app, pilot, name, "upload")
        return {s["key"] for s in app.screen._groups["paramify"]}

    keys = run_tui(body, _manifest(tmp_path, name))
    assert keys == {"stack", "owner", "approval", "no_request", "delivery", "frequency"}


def test_only_an_unapproved_pipeline_entry_gets_a_warning_line():
    entries = {
        "a": {"pipeline": {"type": "inventory", "approved": False}, "batch_reference": "B-1"},
        "b": {"pipeline": {"type": "inventory", "approved": None}},  # direct: not a warning
        "c": {"pipeline": {"type": "inventory", "approved": True}},
        "d": {},
    }
    [line] = pipeline_wait_lines(entries)
    assert "waiting for approval" in line.plain and "a" in line.plain and "B-1" in line.plain
    assert line.style == palette.WARN


def test_a_pipeline_entry_waiting_in_the_line_names_the_batch_ahead():
    entries = {"a": {"pipeline": {"type": "inventory", "approved": False}, "batch_reference": "BCH-2",
                     "waiting_behind": ["BCH-1"]}}
    [line] = pipeline_wait_lines(entries)
    assert line.plain == ("  [WAIT] a: BCH-2 is waiting behind BCH-1; the inventory pipeline runs once "
                          "BCH-1 is approved or deleted in Paramify")


def test_only_a_pipeline_fetchers_page_offers_its_preset(tmp_path, run_tui, on_setup):
    name = _plain_evidence_name()

    async def lines(app, pilot):
        return (await on_setup(app, pilot, name))._rows

    async def body(app, pilot):
        page = await on_setup(app, pilot, PIPELINE)
        goes = page._rows["info"].text.plain
        await on_setup(app, pilot, PIPELINE, "preset")
        assert isinstance(app.screen, PreviewModal)
        return goes, _text(app.screen.query_one("#modal-title")), _text(app.screen.query_one("#preview-text"))

    assert "preset" not in run_tui(lines, _manifest(tmp_path, name))
    goes, title, shown = run_tui(body, _manifest(tmp_path, PIPELINE))
    assert "· pipeline" in goes and title == f"preset: {PIPELINE}" and "payload.data" in shown
