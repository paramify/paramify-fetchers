"""Which run an upload picks when none is named.

Evidence manifests and pipeline (issue-report) manifests usually share an
output_dir. "The newest run" alone handed `paramify issues upload` an
evidence-only run while the scan run sat beside it, and the reverse for
`paramify upload`. Each stage now takes the newest run holding its own kind,
and `-f MANIFEST` narrows that to one manifest's runs.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from framework import api
from framework.cli import app
from framework.run_files import is_evidence_file

REPO_ROOT = Path(__file__).resolve().parent.parent
runner = CliRunner()


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def evidence_run(out: Path, run_id: str, manifest: str | None = None) -> Path:
    run = out / f"run-{run_id}"
    run.mkdir(parents=True)
    (run / "e.json").write_text(json.dumps({
        "schema_version": "1.0",
        "metadata": {"fetcher_name": "ev", "run_id": run_id, "status": "ok",
                     "evidence_set": {"reference_id": "EVD-1", "name": "E"}},
        "payload": {},
    }))
    (run / "_run_metadata.json").write_text(json.dumps({
        "run_id": run_id, "manifest": manifest,
        "invocations": [{"fetcher_name": "ev", "exit_code": 0, "outputs": ["e.json"]}],
    }))
    return run


def issue_run(out: Path, run_id: str, manifest: str | None = None) -> Path:
    run = out / f"run-{run_id}"
    reports = run / "issue-reports"
    reports.mkdir(parents=True)
    (reports / "scan.csv").write_bytes(b"ID,Severity\r\n1,High\r\n")
    (reports / "_issue_reports.json").write_text(json.dumps({
        "schema_version": "1.1", "run_id": run_id,
        "reports": [{"file": "scan.csv", "fetcher_name": "scan", "run_id": run_id,
                     "status": "success", "format": "csv", "assessment_id": "A-1",
                     "close_cycle": "never"}],
        "invocations": [{"fetcher_name": "scan", "status": "success", "files": ["scan.csv"],
                         "assessment_id": "A-1", "close_cycle": "never"}],
    }))
    (run / "_run_metadata.json").write_text(json.dumps({
        "run_id": run_id, "manifest": manifest,
        "invocations": [{"fetcher_name": "scan", "exit_code": 0,
                         "outputs": ["issue-reports/scan.csv"]}],
    }))
    return run


# --------------------------------------------------------------------------- #
# api.latest_run
# --------------------------------------------------------------------------- #

def test_latest_run_by_kind_skips_the_other_kinds_newer_run(tmp_path):
    scans = issue_run(tmp_path, "2026-09-01T00-00-00Z")
    evidence = evidence_run(tmp_path, "2026-09-02T00-00-00Z")
    assert api.latest_run(tmp_path)["dir"] == str(evidence)
    assert api.latest_run(tmp_path, kind="issue_report")["dir"] == str(scans)
    later_scans = issue_run(tmp_path, "2026-09-03T00-00-00Z")
    assert api.latest_run(tmp_path, kind="evidence")["dir"] == str(evidence)
    assert api.latest_run(tmp_path, kind="issue_report")["dir"] == str(later_scans)


def test_latest_run_by_manifest(tmp_path):
    a, b = tmp_path / "a.yaml", tmp_path / "b.yaml"
    mine = issue_run(tmp_path, "2026-09-01T00-00-00Z", manifest=str(a.resolve()))
    issue_run(tmp_path, "2026-09-02T00-00-00Z", manifest=str(b.resolve()))
    got = api.latest_run(tmp_path, kind="issue_report", manifest_path=a, root=REPO_ROOT)
    assert got["dir"] == str(mine)


def test_latest_run_is_none_when_nothing_matches(tmp_path):
    evidence_run(tmp_path, "2026-09-01T00-00-00Z")
    assert api.latest_run(tmp_path, kind="issue_report") is None


def test_unknown_kind_is_refused(tmp_path):
    evidence_run(tmp_path, "2026-09-01T00-00-00Z")
    with pytest.raises(ValueError, match="unknown run kind"):
        api.latest_run(tmp_path, kind="scans")


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

@pytest.fixture
def in_repo(monkeypatch):
    monkeypatch.chdir(REPO_ROOT)
    monkeypatch.delenv("PARAMIFY_UPLOAD_API_TOKEN", raising=False)
    monkeypatch.delenv("PARAMIFY_API_TOKEN", raising=False)


def test_issues_upload_picks_the_scan_run_not_the_newer_evidence_run(tmp_path, in_repo):
    scans = issue_run(tmp_path, "2026-09-01T00-00-00Z")
    evidence_run(tmp_path, "2026-09-02T00-00-00Z")
    result = runner.invoke(app, ["issues", "upload", "-o", str(tmp_path), "--dry-run", "--json"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.output)["run_dir"] == str(scans)


def test_evidence_upload_picks_the_evidence_run_not_the_newer_scan_run(tmp_path, in_repo):
    evidence = evidence_run(tmp_path, "2026-09-01T00-00-00Z")
    issue_run(tmp_path, "2026-09-02T00-00-00Z")
    result = runner.invoke(app, ["upload", "-o", str(tmp_path), "--dry-run", "--json"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.output)["run_dir"] == str(evidence)


def test_issues_upload_says_no_run_collected_reports(tmp_path, in_repo):
    evidence_run(tmp_path, "2026-09-01T00-00-00Z")
    result = runner.invoke(app, ["issues", "upload", "-o", str(tmp_path), "--dry-run", "--json"])
    assert result.exit_code == 1
    assert "collected issue reports" in json.loads(result.output)["errors"][0]


def test_dash_f_uses_the_manifests_output_dir_and_its_runs(tmp_path, in_repo):
    out = tmp_path / "shared"
    pipelines = tmp_path / "pipelines.yaml"
    other = tmp_path / "other-pipelines.yaml"
    for path in (pipelines, other):
        path.write_text(json.dumps({"run": {"output_dir": str(out), "fetchers": []}}))
    mine = issue_run(out, "2026-09-01T00-00-00Z", manifest=str(pipelines.resolve()))
    issue_run(out, "2026-09-02T00-00-00Z", manifest=str(other.resolve()))
    result = runner.invoke(
        app, ["issues", "upload", "-f", str(pipelines), "--dry-run", "--json"]
    )
    assert result.exit_code == 0, result.output
    assert json.loads(result.output)["run_dir"] == str(mine)


def test_dash_f_with_no_run_of_that_manifest_names_it(tmp_path, in_repo):
    out = tmp_path / "shared"
    pipelines = tmp_path / "pipelines.yaml"
    pipelines.write_text(json.dumps({"run": {"output_dir": str(out), "fetchers": []}}))
    issue_run(out, "2026-09-01T00-00-00Z", manifest="somewhere/else.yaml")
    result = runner.invoke(
        app, ["issues", "upload", "-f", str(pipelines), "--dry-run", "--json"]
    )
    assert result.exit_code == 1
    assert "produced by" in json.loads(result.output)["errors"][0]


# --------------------------------------------------------------------------- #
# Standalone uploaders
# --------------------------------------------------------------------------- #

def test_standalone_uploaders_pick_their_own_kind(tmp_path, monkeypatch):
    """Run as scripts with no run dir, each uploader takes the newest run of its
    own kind, the same choice `paramify upload` / `issues upload` make."""
    issues = _load(REPO_ROOT / "uploaders" / "paramify_issues" / "uploader.py", "issues_sel")
    evidence = _load(REPO_ROOT / "uploaders" / "paramify_evidence" / "uploader.py", "evidence_sel")
    picked = []
    monkeypatch.setattr(issues, "upload_run", lambda run_dir, **kw: picked.append(run_dir) or {"ok": True})
    monkeypatch.setattr(evidence, "_upload", lambda run_dir, *a: picked.append(run_dir) or {"ok": True})
    monkeypatch.setenv("PYTHON_DOTENV_DISABLED", "1")

    def latest(module):
        picked.clear()
        assert module.main(["--output-dir", str(tmp_path)]) == 0
        return picked[0]

    ev = evidence_run(tmp_path, "2026-09-01T00-00-00Z")
    sc = issue_run(tmp_path, "2026-09-02T00-00-00Z")
    assert latest(evidence) == ev, "took the newer scan-only run"
    later = evidence_run(tmp_path, "2026-09-03T00-00-00Z")
    assert latest(issues) == sc, "took the newer evidence-only run"
    assert latest(evidence) == later


def test_the_evidence_uploaders_log_is_not_evidence(tmp_path):
    """A scan-only run someone ran `paramify upload` on gains upload_log.json;
    it must not start looking like an evidence run."""
    run = issue_run(tmp_path, "2026-09-01T00-00-00Z")
    (run / "upload_log.json").write_text("{}")
    assert api.latest_run(tmp_path, kind="evidence") is None


def test_a_run_whose_listed_outputs_are_not_on_disk_has_no_evidence(tmp_path):
    """Metadata can name outputs that were deleted, or are not JSON: a run like
    that has nothing to upload, so the older run with a real file is the latest."""
    older = evidence_run(tmp_path, "2026-09-01T00-00-00Z")
    newer = tmp_path / "run-2026-09-02T00-00-00Z"
    newer.mkdir()
    (newer / "_run_metadata.json").write_text(json.dumps({
        "run_id": "2026-09-02T00-00-00Z",
        "invocations": [{"fetcher_name": "ev", "exit_code": 0, "outputs": ["notes.txt", "gone.json"]}],
    }))
    (newer / "notes.txt").write_text("not evidence")
    assert api.latest_run(tmp_path, kind="evidence")["dir"] == str(older)


def discovery_run(out: Path, run_id: str) -> Path:
    """A run whose only output is a discovery fetcher's, under discovery/."""
    run = out / f"run-{run_id}"
    (run / "discovery").mkdir(parents=True)
    (run / "discovery" / "aws_discovery.json").write_text(json.dumps({"payload": {}}))
    (run / "_run_metadata.json").write_text(json.dumps({
        "run_id": run_id,
        "invocations": [{"fetcher_name": "aws_discovery", "exit_code": 0,
                         "outputs": ["discovery/aws_discovery.json"]}],
    }))
    return run


def test_a_discovery_only_run_has_no_evidence(tmp_path, monkeypatch):
    """The upload reads only the run's top-level *.json, so discovery/ output is
    not evidence. The script picks the older evidence run, as it did before."""
    older = evidence_run(tmp_path, "2026-11-18T00-00-00Z")
    discovery_run(tmp_path, "2026-11-19T00-00-00Z")
    assert api.latest_run(tmp_path, kind="evidence")["dir"] == str(older)

    evidence = _load(REPO_ROOT / "uploaders" / "paramify_evidence" / "uploader.py", "evidence_disc")
    picked = []
    monkeypatch.setattr(evidence, "_upload", lambda run_dir, *a: picked.append(run_dir) or {"ok": True})
    monkeypatch.setenv("PYTHON_DOTENV_DISABLED", "1")
    assert evidence.main(["--output-dir", str(tmp_path)]) == 0
    assert picked == [older]


def test_paramify_upload_skips_a_discovery_only_run(tmp_path, in_repo):
    older = evidence_run(tmp_path, "2026-11-18T00-00-00Z")
    discovery_run(tmp_path, "2026-11-19T00-00-00Z")
    result = runner.invoke(app, ["upload", "-o", str(tmp_path), "--dry-run", "--json"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.output)["run_dir"] == str(older)


def _main_rule(run_dir: Path) -> bool:
    """The rule of the evidence script's find_latest_run before the de-duplication,
    which is also the set of files the upload sends."""
    return any(is_evidence_file(p) for p in sorted(run_dir.glob("*.json")))


def _layouts():
    """Run layouts, each (name, build), where build fills an empty run dir."""
    def meta(run, *outputs):
        (run / "_run_metadata.json").write_text(json.dumps({
            "run_id": run.name, "invocations": [{"fetcher_name": "f", "exit_code": 0, "outputs": list(outputs)}],
        }))

    def write(run, name, body="{}"):
        path = run / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body)

    return [
        ("evidence", lambda r: (write(r, "e.json"), meta(r, "e.json"))),
        ("evidence, no metadata", lambda r: write(r, "e.json")),
        ("evidence not in metadata", lambda r: (write(r, "e.json"), meta(r))),
        ("discovery only", lambda r: (write(r, "discovery/d.json"), meta(r, "discovery/d.json"))),
        ("other subdir only", lambda r: (write(r, "sub/x.json"), meta(r, "sub/x.json"))),
        ("issue reports only", lambda r: (write(r, "issue-reports/s.csv", "a"), meta(r, "issue-reports/s.csv"))),
        ("upload log only", lambda r: (write(r, "upload_log.json"), meta(r))),
        ("bookkeeping only", lambda r: (write(r, "_state.json"), meta(r, "_state.json"))),
        ("listed but deleted", lambda r: meta(r, "gone.json")),
        ("listed but not JSON", lambda r: (write(r, "notes.txt", "x"), meta(r, "notes.txt"))),
        ("discovery and evidence", lambda r: (write(r, "e.json"), write(r, "discovery/d.json"),
                                              meta(r, "e.json", "discovery/d.json"))),
    ]


@pytest.mark.parametrize("name,build", _layouts(), ids=[n for n, _ in _layouts()])
def test_evidence_kind_matches_the_rule_the_script_had(tmp_path, name, build):
    """`latest_run(kind="evidence")` replaced the evidence script's own
    find_latest_run. For each layout it must agree with that rule."""
    run = tmp_path / "run-2026-09-01T00-00-00Z"
    run.mkdir()
    build(run)
    expected = str(run) if _main_rule(run) else None
    got = api.latest_run(tmp_path, kind="evidence")
    assert (got["dir"] if got else None) == expected
