"""Where the code stamp goes: every envelope, every issue-report record, the run metadata and both notes."""

from __future__ import annotations

import importlib.util
import json
import re
import shutil
from dataclasses import replace
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from framework import api, code_stamp
from framework.code_stamp import ENV_VAR, UNKNOWN, CodeStamp, fingerprint
from framework.contract import Fetcher, InvocationResult
from framework.envelope import build_metadata, wrap_outputs
from framework.issue_reports import build_record, read_index
from framework.sync.providers.delivery_routing import _token, note_tokens
from framework.sync.providers.desired import artifact_note

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA = Draft202012Validator(json.loads((REPO_ROOT / "framework/schemas/envelope_schema.json").read_text()))
STAMP = CodeStamp("c" * 40, 2, True)
STAMP_KEYS = ["code_commit", "code_local_commits", "code_dirty"]

_spec = importlib.util.spec_from_file_location(
    "issues_uploader_for_stamp", REPO_ROOT / "uploaders" / "paramify_issues" / "uploader.py")
issues_uploader = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(issues_uploader)  # type: ignore[union-attr]


def _fetcher(root: Path, name: str, kind: str, output: str, script: str) -> None:
    d = root / "fetchers" / "testcat" / name
    d.mkdir(parents=True)
    extra = ("issue_report:\n  assessment_type: VULNERABILITY\n  title: Scan\n" if kind == "issue_report"
             else f"evidence_set:\n  reference_id: EVD-{name.upper()}\n  name: {name}\n")
    if kind == "inventory":
        extra += "pipeline:\n  type: inventory\n  id_scheme: t-id\n"
    (d / "fetcher.yaml").write_text(
        f"name: {name}\nversion: 0.1.0\ndescription: d\ncategory: testcat\nkind: {kind}\n"
        "runtime:\n  type: python\n  entry: fetcher.py\n"
        f"output:\n  type: {output.rsplit('.', 1)[1]}\n  path: {output}\nsecrets: []\n" + extra)
    (d / "fetcher.py").write_text(
        "import os, pathlib\n"
        f"pathlib.Path(os.environ['EVIDENCE_DIR'], {output!r}).write_text({script!r})\n"
        + ("raise SystemExit(1)\n" if name == "broken" else ""))


@pytest.fixture
def root(tmp_path, monkeypatch) -> Path:
    """A root with no .git: an evidence fetcher, a failing one, an inventory and an issue report."""
    # A copy: the code that runs has to be the root's own, or the stamp says changed.
    shutil.copytree(REPO_ROOT / "framework", tmp_path / "framework",
                    ignore=shutil.ignore_patterns("__pycache__", "_code_stamp.json*"))
    monkeypatch.setattr(code_stamp, "_loaded", None)
    _fetcher(tmp_path, "good", "evidence", "good.json", '{"results": []}')
    _fetcher(tmp_path, "broken", "evidence", "broken.json", '{"results": []}')
    _fetcher(tmp_path, "assets", "inventory", "assets.json", '{"assets": []}')
    _fetcher(tmp_path, "scan", "issue_report", "scan.csv", "Plugin ID,Severity\n1,Info\n")
    monkeypatch.chdir(tmp_path)
    return tmp_path


def _run(root: Path):
    events: list = []
    manifest = {"run": {"output_dir": str(root / "out"), "fetchers": [
        {"use": name} for name in ("good", "broken", "assets", "scan")]}}
    summary = api.run(manifest, root, on_event=events.append)
    run_dir = Path(summary["run_dir"])
    envelopes = {p.name: json.loads(p.read_text()) for p in run_dir.glob("*.json") if not p.name.startswith("_")}
    return run_dir, envelopes, events


def test_every_envelope_and_sidecar_record_of_a_run_carries_the_stamp(root, monkeypatch):
    monkeypatch.setenv(ENV_VAR, replace(STAMP, fingerprint=fingerprint(root)).stored())
    run_dir, envelopes, events = _run(root)

    assert set(envelopes) == {"good.json", "broken.json", "assets.json"}
    for name, env in envelopes.items():
        assert not list(SCHEMA.iter_errors(env)), name
        meta = env["metadata"]
        assert {k: meta[k] for k in STAMP_KEYS} == STAMP.fields(), name
        # Appended last, so nothing written before moves; an inventory's verdict still comes after.
        tail = list(meta)[-4:] if name == "assets.json" else list(meta)[-3:]
        assert tail == (STAMP_KEYS + ["inventory"] if name == "assets.json" else STAMP_KEYS), name
    assert envelopes["broken.json"]["metadata"]["status"] == "failed"

    (record,) = read_index(run_dir)["reports"]
    assert {k: record[k] for k in STAMP_KEYS} == STAMP.fields()
    assert json.loads((run_dir / "_run_metadata.json").read_text())["code"] == STAMP.fields()
    assert all("fingerprint" not in p.read_text() for p in run_dir.rglob("*") if p.is_file())
    start = next(e for e in events if e["event"] == "run_start")
    assert start["code"] == STAMP.fields() and "code_note" not in start


@pytest.mark.parametrize("changed", [None, "fetchers/testcat/good/notes.md", "framework/envelope.py"])
def test_an_unknown_stamp_is_noted_and_its_reason_stays_out_of_the_evidence(root, monkeypatch, changed):
    monkeypatch.delenv(ENV_VAR, raising=False)
    if changed:
        if "envelope" in changed:
            (root / changed).write_text("# this clone's, not the one that runs")
        stored = replace(STAMP, fingerprint=fingerprint(root)).stored()
        (root / "framework" / "_code_stamp.json").write_text(stored)
        if "envelope" not in changed:
            (root / changed).write_text("new")
    run_dir, envelopes, events = _run(root)

    unknown = {"code_commit": UNKNOWN, "code_local_commits": UNKNOWN, "code_dirty": True if changed else UNKNOWN}
    said = ("no PARAMIFY" if not changed else "is not this clone's" if "envelope" in changed else "has changed since")
    for env in envelopes.values():
        assert not list(SCHEMA.iter_errors(env))
        assert {k: env["metadata"][k] for k in STAMP_KEYS} == unknown
    code = json.loads((run_dir / "_run_metadata.json").read_text())["code"]
    reason = code.pop("reason")
    assert code == unknown and said in reason
    assert all(reason not in p.read_text() for p in run_dir.rglob("*") if p.is_file() and p.name != "_run_metadata.json")
    assert [e.get("code_note") for e in events if e["event"] == "run_start"] == [f"code stamp unknown: {reason}"]


def _result(**ov) -> InvocationResult:
    d = dict(fetcher_name="f", fetcher_version="0.1.0", target={"region": "us-east-1"},
             started_at="2026-01-01T00:00:00Z", completed_at="2026-01-01T00:00:01Z",
             duration_sec=1.0, exit_code=0, stdout="", stderr="", outputs=["ev.json"])
    d.update(ov)
    return InvocationResult(**d)


def _bare_fetcher(path: Path, kind: str = "evidence") -> Fetcher:
    return Fetcher(name="f", version="0.1.0", description="d", category="cat", runtime_type="python",
                   runtime_entry="fetcher.py", runtime_timeout=None, output_type="json", output_path="ev.json",
                   output_aggregation=None, secrets=[], supports_targets=False, target_schema={}, path=path,
                   config_schema={}, evidence_set=None, kind=kind)


def test_a_caller_that_passes_no_stamp_still_writes_the_keys_as_unknown(tmp_path):
    meta = build_metadata(_result(), _bare_fetcher(tmp_path), "rid")
    assert {k: meta[k] for k in STAMP_KEYS} == {k: UNKNOWN for k in STAMP_KEYS}
    (tmp_path / "scan.csv").write_text("x")
    record = build_record("scan.csv", _result(), _bare_fetcher(tmp_path, "issue_report"), "rid", tmp_path)
    assert {k: record[k] for k in STAMP_KEYS} == {k: UNKNOWN for k in STAMP_KEYS}


def test_a_tag_is_written_only_when_the_stamp_has_one(tmp_path):
    (tmp_path / "ev.json").write_text("{}")
    wrap_outputs(_result(), _bare_fetcher(tmp_path), "rid", tmp_path, code=CodeStamp("c" * 40, 0, False, "v0.9.0"))
    meta = json.loads((tmp_path / "ev.json").read_text())["metadata"]
    assert meta["code_tag"] == "v0.9.0" and list(meta)[-1] == "code_tag"


# --------------------------------------------------------------------------- #
# The note: evidence and issue reports alike, and the routing still reads it
# --------------------------------------------------------------------------- #

def test_the_evidence_note_carries_the_code_token_and_routing_still_reads_it():
    meta = {"fetcher_name": "f", "fetcher_version": "0.1.0", "run_id": "R1", "status": "success",
            "target": {"region": "us-east-1"}, **STAMP.fields()}
    note = artifact_note(meta, entry_key="f@prod")
    assert note == ("fetcher=f; version=0.1.0; run_id=R1; status=success; code=" + "c" * 40 + "+2-dirty; "
                    'target={"region":"us-east-1"}; entry=f@prod')
    tokens = note_tokens(note)
    assert (_token(tokens, "run_id"), _token(tokens, "entry"), _token(tokens, "fetcher")) == ("R1", "f@prod", "f")


def test_a_run_from_before_the_stamp_keeps_its_old_note():
    meta = {"fetcher_name": "f", "fetcher_version": "0.1.0", "run_id": "R1", "status": "success"}
    assert artifact_note(meta) == "fetcher=f; version=0.1.0; run_id=R1; status=success"


def test_the_issue_report_note_carries_the_code_token():
    record = {"fetcher_name": "scan", "fetcher_version": "0.1.0", "run_id": "R1", "status": "success",
              "sha256": "ab", "file": "scan.csv", "code_commit": UNKNOWN, "code_local_commits": UNKNOWN,
              "code_dirty": UNKNOWN}
    note = issues_uploader.build_artifact_meta(record)["note"]
    assert note == "fetcher=scan; version=0.1.0; run_id=R1; status=success; code=unknown; sha256=ab"


def test_no_registry_validator_reads_the_stamp():
    """Run health stays with Evidence Collection Succeeded; a rule on the stamp would vary with the install."""
    from framework.validators import discover_validators

    stamp_key = re.compile(r"code_(commit|local_commits|dirty|tag)")
    readers = [v.key for v in discover_validators(REPO_ROOT).values()
               if stamp_key.search(json.dumps([v.regex, v.validation_rules], default=str))]
    assert readers == []
