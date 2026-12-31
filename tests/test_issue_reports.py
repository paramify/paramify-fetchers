"""Tests for the issue-report collection path.

The property every test here defends is the same one: **the file on disk is the
tool's own bytes.** Paramify's assessment intake parses the vendor's format, so
anything the framework adds, reorders, or re-serializes is a broken import — and
it breaks silently, at parse time in someone else's system.

Covered:
  - the runner writes reports to <run>/issue-reports/ and nowhere else;
  - the envelope never touches them, including a .json report (the case an
    extension-based guard would get wrong);
  - the sidecar index carries what the envelope would have, including the
    assessment resolved from the manifest;
  - `paramify upload` cannot see them, so the evidence stage can't send a scan
    report to an evidence set;
  - the schema refuses the ways the two kinds could be mixed.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from framework import api, issue_reports
from framework.contract import Fetcher, InvocationResult, IssueReport
from framework.envelope import wrap_outputs
from framework.issue_reports import (
    ASSESSMENT_ID_FIELD,
    CLOSE_CYCLE_FIELD,
    ISSUE_REPORTS_DIR,
    build_record,
    read_index,
    record_outputs,
)
from framework.runner import executor
from framework.runner.executor import invocation_dir

REPO_ROOT = Path(__file__).resolve().parent.parent

# A Nessus-style CSV whose bytes are deliberately awkward: CRLF line endings, an
# unquoted trailing space, and a BOM. Every one of these survives a byte copy and
# dies in a parse-and-rewrite, which is exactly the distinction under test.
RAW_CSV = b"\xef\xbb\xbfPlugin ID,Severity,Name\r\n19506,Info,Nessus Scan Information \r\n"


# --------------------------------------------------------------------------- #
# Builders
# --------------------------------------------------------------------------- #

def make_issue_report_fetcher(path: Path, **overrides) -> Fetcher:
    defaults = dict(
        name="t_vuln_scan",
        version="0.1.0",
        description="test issue report",
        category="testcat",
        runtime_type="python",
        runtime_entry="fetcher.py",
        runtime_timeout=None,
        output_type="csv",
        output_path="scan.csv",
        output_aggregation=None,
        secrets=[],
        supports_targets=False,
        target_schema={},
        path=path,
        config_schema={},
        evidence_set=None,
        kind="issue_report",
        issue_report=IssueReport(assessment_type="VULNERABILITY", title="Test Scan"),
    )
    defaults.update(overrides)
    return Fetcher(**defaults)


def make_result(outputs, **overrides) -> InvocationResult:
    defaults = dict(
        fetcher_name="t_vuln_scan",
        fetcher_version="0.1.0",
        target=None,
        started_at="2026-08-21T00:00:00Z",
        completed_at="2026-08-21T00:00:01Z",
        duration_sec=1.0,
        exit_code=0,
        stdout="",
        stderr="",
        outputs=list(outputs),
        error=None,
        error_code=None,
    )
    defaults.update(overrides)
    return InvocationResult(**defaults)


def write_issue_report_fetcher(
    root: Path, *, output="scan.csv", fmt="csv", body=RAW_CSV,
    exit_code: int = 0, write_file: bool = True,
) -> None:
    """Stage a runnable issue-report fetcher in a temp repo root."""
    fdir = root / "fetchers" / "testcat" / "vuln_scan"
    fdir.mkdir(parents=True, exist_ok=True)
    (fdir / "fetcher.yaml").write_text(
        "name: t_vuln_scan\n"
        "version: 0.1.0\n"
        "description: test issue report\n"
        "category: testcat\n"
        "kind: issue_report\n"
        "runtime:\n  type: python\n  entry: fetcher.py\n"
        f"output:\n  type: {fmt}\n  path: {output}\n"
        "secrets: []\n"
        "issue_report:\n  assessment_type: VULNERABILITY\n  title: Test Scan\n"
    )
    (fdir / "fetcher.py").write_text(
        "import os\n"
        "from pathlib import Path\n"
        f"body = {body!r}\n"
        + (f'Path(os.environ["EVIDENCE_DIR"], {output!r}).write_bytes(body)\n' if write_file else "")
        + (f"raise SystemExit({exit_code})\n" if exit_code else "")
    )
    _stage_schemas(root)


def _stage_schemas(root: Path) -> None:
    """The runner validates every fetcher.yaml against the real schema."""
    schemas = root / "framework" / "schemas"
    if not schemas.exists():
        schemas.mkdir(parents=True)
        for src in (REPO_ROOT / "framework" / "schemas").glob("*.json"):
            (schemas / src.name).write_bytes(src.read_bytes())


def write_fanout_issue_report_fetcher(root: Path, *, per_target_filename: bool) -> None:
    """Stage a runnable issue-report fetcher that fans out over target_schema.

    `per_target_filename` picks between the convention the template teaches and
    the fixed name that loses every target but the last.
    """
    fdir = root / "fetchers" / "testcat" / "vuln_scan"
    fdir.mkdir(parents=True, exist_ok=True)
    (fdir / "fetcher.yaml").write_text(
        "name: t_vuln_scan\n"
        "version: 0.1.0\n"
        "description: test issue report\n"
        "category: testcat\n"
        "kind: issue_report\n"
        "runtime:\n  type: python\n  entry: fetcher.py\n"
        "output:\n  type: csv\n  path: scan.csv\n"
        "secrets: []\n"
        "supports_targets: true\n"
        "target_schema:\n"
        "  scanner_id:\n"
        "    type: string\n"
        "    required: true\n"
        "    env: TARGET_SCANNER_ID\n"
        "issue_report:\n  assessment_type: VULNERABILITY\n  title: Test Scan\n"
    )
    suffix = '"_" + scanner' if per_target_filename else '""'
    (fdir / "fetcher.py").write_text(
        "import os\n"
        "from pathlib import Path\n"
        'scanner = os.environ["TARGET_SCANNER_ID"]\n'
        f"suffix = {suffix}\n"
        'Path(os.environ["EVIDENCE_DIR"], f"scan{suffix}.csv").write_bytes(\n'
        '    f"Plugin ID,Severity,Scanner\\n19506,Info,{scanner}\\n".encode()\n'
        ")\n"
    )
    _stage_schemas(root)


# --------------------------------------------------------------------------- #
# Runner: where the file lands, and what it contains
# --------------------------------------------------------------------------- #

def test_invocation_dir_redirects_only_issue_reports(tmp_path):
    run_dir = tmp_path / "run-x"
    report = make_issue_report_fetcher(tmp_path)
    evidence = make_issue_report_fetcher(tmp_path, kind="evidence", issue_report=None)
    assert invocation_dir(report, run_dir) == run_dir / ISSUE_REPORTS_DIR
    assert invocation_dir(evidence, run_dir) == run_dir


def test_run_writes_report_bytes_unchanged(tmp_path):
    """The end-to-end property: a real subprocess writes the report, and the file
    in issue-reports/ is byte-identical to what it wrote."""
    write_issue_report_fetcher(tmp_path)
    manifest = {"run": {"output_dir": str(tmp_path / "out"),
                        "fetchers": [{"use": "t_vuln_scan",
                                      "config": {ASSESSMENT_ID_FIELD: "abc-123"}}]}}
    summary = api.run(manifest, tmp_path)

    assert summary["ok"], summary
    run_dir = Path(summary["run_dir"])
    report = run_dir / ISSUE_REPORTS_DIR / "scan.csv"
    assert report.read_bytes() == RAW_CSV, "the report was modified in flight"
    # Nothing leaked into the run root: only metadata and the subdirectory.
    assert {p.name for p in run_dir.iterdir()} == {"_run_metadata.json", ISSUE_REPORTS_DIR}


def test_run_records_outputs_relative_to_the_run_dir(tmp_path):
    """Outputs are reported as issue-reports/<file>, so every consumer reads one
    path convention regardless of which directory the fetcher wrote to."""
    write_issue_report_fetcher(tmp_path)
    manifest = {"run": {"output_dir": str(tmp_path / "out"),
                        "fetchers": [{"use": "t_vuln_scan"}]}}
    summary = api.run(manifest, tmp_path)
    assert summary["invocations"][0]["outputs"] == [f"{ISSUE_REPORTS_DIR}/scan.csv"]


def test_fanout_records_one_report_per_target(tmp_path):
    """Every target of a fanout run must reach the sidecar with its own file.

    The runner detects outputs by diffing the issue-reports/ directory around each
    invocation, so this holds only while the fetcher varies the filename per
    target — the convention fetchers/_template_issue_report/ teaches and the
    evidence side already follows.
    """
    write_fanout_issue_report_fetcher(tmp_path, per_target_filename=True)
    manifest = {"run": {"output_dir": str(tmp_path / "out"), "fetchers": [{
        "use": "t_vuln_scan",
        "config": {ASSESSMENT_ID_FIELD: "abc-123"},
        "targets": [{"scanner_id": "east"}, {"scanner_id": "west"}],
    }]}}
    summary = api.run(manifest, tmp_path)

    assert summary["ok"], summary
    run_dir = Path(summary["run_dir"])
    reports = run_dir / ISSUE_REPORTS_DIR
    assert {p.name for p in reports.iterdir() if not p.name.startswith("_")} == {
        "scan_east.csv", "scan_west.csv"
    }
    # Each target reports its own output rather than being swallowed by the diff.
    assert [inv["outputs"] for inv in summary["invocations"]] == [
        [f"{ISSUE_REPORTS_DIR}/scan_east.csv"],
        [f"{ISSUE_REPORTS_DIR}/scan_west.csv"],
    ]
    # And each gets a record whose bytes match the target it is labelled with.
    records = read_index(run_dir)["reports"]
    assert len(records) == 2
    for rec in records:
        scanner = rec["target"]["scanner_id"]
        assert rec["file"] == f"scan_{scanner}.csv"
        assert scanner in (reports / rec["file"]).read_text()
        assert rec["title"] == f"Test Scan - {scanner}"


def test_a_fixed_filename_fails_the_second_target_of_a_fanout_run(tmp_path):
    """The hazard the per-target filename convention exists to avoid.

    With one fixed name, target 2 overwrites target 1 on disk. The runner sees
    the overwrite and fails target 2. Target 1's record is dropped, because its
    file now holds target 2's rows, and no cycle closes on the run.
    """
    write_fanout_issue_report_fetcher(tmp_path, per_target_filename=False)
    manifest = {"run": {"output_dir": str(tmp_path / "out"), "fetchers": [{
        "use": "t_vuln_scan",
        "config": {ASSESSMENT_ID_FIELD: "abc-123"},
        "targets": [{"scanner_id": "east"}, {"scanner_id": "west"}],
    }]}}
    summary = api.run(manifest, tmp_path)

    assert summary["ok"] is False
    run_dir = Path(summary["run_dir"])
    body = (run_dir / ISSUE_REPORTS_DIR / "scan.csv").read_text()
    assert "west" in body and "east" not in body, "target 1's report was overwritten"
    second = summary["invocations"][1]
    assert second["outputs"] == [] and second["exit_code"] == 1
    assert "overwrote scan.csv, which an earlier entry or target wrote in this run." in second["stderr_tail"]

    index = read_index(run_dir)
    assert index["reports"] == [], "west's rows would go to east's assessment"
    assert "overwrote scan.csv" in index["cannot_close"]
    assert [(i["target"], i["status"]) for i in index["invocations"]] == [
        ({"scanner_id": "east"}, "success"), ({"scanner_id": "west"}, "failed")]
    assert index["invocations"][1]["error"].startswith("overwrote scan.csv")


def test_run_summary_counts_collected_reports(tmp_path):
    """A run that collected reports says so, because `paramify upload` cannot see
    them and stopping at the evidence stage leaves them unsent."""
    write_issue_report_fetcher(tmp_path)
    manifest = {"run": {"output_dir": str(tmp_path / "out"),
                        "fetchers": [{"use": "t_vuln_scan"}]}}
    summary = api.run(manifest, tmp_path)
    assert summary["issue_reports"] == 1


def test_run_summary_reports_zero_for_an_evidence_only_run(tmp_path):
    """The count must not fire on the common case, or the hint becomes noise."""
    fdir = tmp_path / "fetchers" / "testcat" / "ev"
    fdir.mkdir(parents=True)
    (fdir / "fetcher.yaml").write_text(
        "name: t_ev\nversion: 0.1.0\ndescription: d\ncategory: testcat\n"
        "runtime:\n  type: python\n  entry: fetcher.py\n"
        "output:\n  type: json\n  path: ev.json\n"
        "secrets: []\n"
        "evidence_set:\n  reference_id: EVD-T\n  name: T\n"
    )
    (fdir / "fetcher.py").write_text(
        "import json, os\nfrom pathlib import Path\n"
        'Path(os.environ["EVIDENCE_DIR"], "ev.json").write_text(json.dumps({"a": 1}))\n'
    )
    _stage_schemas(tmp_path)
    summary = api.run(
        {"run": {"output_dir": str(tmp_path / "out"), "fetchers": [{"use": "t_ev"}]}},
        tmp_path,
    )
    assert summary["issue_reports"] == 0


def test_json_issue_report_is_not_enveloped(tmp_path):
    """The case an extension-based guard gets wrong: a JSON scan report is still a
    scan report, and enveloping it would break intake exactly as for a CSV."""
    raw = b'{"findings": [{"id": 1}]}'
    write_issue_report_fetcher(tmp_path, output="scan.json", fmt="json", body=raw)
    manifest = {"run": {"output_dir": str(tmp_path / "out"),
                        "fetchers": [{"use": "t_vuln_scan"}]}}
    summary = api.run(manifest, tmp_path)
    written = (Path(summary["run_dir"]) / ISSUE_REPORTS_DIR / "scan.json").read_bytes()
    assert written == raw
    assert "metadata" not in json.loads(written)


def test_wrap_outputs_skips_issue_reports(tmp_path):
    """Unit-level guard on the envelope itself, independent of the runner."""
    reports = tmp_path / ISSUE_REPORTS_DIR
    reports.mkdir()
    payload = b'{"a": 1}'
    (reports / "scan.json").write_bytes(payload)
    fetcher = make_issue_report_fetcher(tmp_path, output_type="json", output_path="scan.json")
    wrap_outputs(make_result([f"{ISSUE_REPORTS_DIR}/scan.json"]), fetcher, "run-1", tmp_path)
    assert (reports / "scan.json").read_bytes() == payload


# --------------------------------------------------------------------------- #
# Sidecar index
# --------------------------------------------------------------------------- #

def test_sidecar_carries_identity_and_assessment(tmp_path):
    write_issue_report_fetcher(tmp_path)
    manifest = {"run": {"output_dir": str(tmp_path / "out"), "fetchers": [{
        "use": "t_vuln_scan",
        "config": {ASSESSMENT_ID_FIELD: "assess-uuid", "assessment_name": "Monthly Scan"},
    }]}}
    summary = api.run(manifest, tmp_path)
    index = read_index(Path(summary["run_dir"]))

    assert index["schema_version"] == "1.2"
    assert index["skipped"] == []
    assert len(index["reports"]) == 1
    rec = index["reports"][0]
    assert rec["file"] == "scan.csv"
    assert rec["fetcher_name"] == "t_vuln_scan"
    assert rec["category"] == "testcat"
    assert rec["status"] == "success"
    assert rec["exit_code"] == 0
    assert rec["format"] == "csv"
    assert rec["title"] == "Test Scan"
    assert rec["assessment_id"] == "assess-uuid"
    assert rec["assessment_name"] == "Monthly Scan"
    assert rec["assessment_type"] == "VULNERABILITY"
    assert rec["bytes"] == len(RAW_CSV)
    # The hash is the uploader's only integrity check, so it must be over the
    # real file rather than anything the framework reconstructed.
    assert rec["sha256"] == hashlib.sha256(RAW_CSV).hexdigest()


def test_sidecar_absent_when_a_run_collects_no_reports(tmp_path):
    """None and empty mean different things: no index at all is "this run had no
    issue-report fetchers", which is not an error the uploader should report."""
    assert read_index(tmp_path) is None


def test_record_outputs_ignores_files_outside_the_subdirectory(tmp_path):
    """An issue-report fetcher that also writes into the run root cannot get that
    file into the index — and therefore cannot get it intaken."""
    reports = tmp_path / ISSUE_REPORTS_DIR
    reports.mkdir()
    (reports / "scan.csv").write_bytes(RAW_CSV)
    (tmp_path / "stray.json").write_text("{}")
    fetcher = make_issue_report_fetcher(tmp_path)
    added = record_outputs(
        make_result([f"{ISSUE_REPORTS_DIR}/scan.csv", "stray.json"]),
        fetcher, "run-1", tmp_path,
    )
    assert [r["file"] for r in added] == ["scan.csv"]


def test_record_outputs_accumulates_across_invocations(tmp_path):
    """A fanout run appends; the index is complete on disk after each invocation
    so a run killed halfway still leaves an uploadable index."""
    reports = tmp_path / ISSUE_REPORTS_DIR
    reports.mkdir()
    fetcher = make_issue_report_fetcher(tmp_path)
    for name in ("a.csv", "b.csv"):
        (reports / name).write_bytes(RAW_CSV)
        record_outputs(make_result([f"{ISSUE_REPORTS_DIR}/{name}"]), fetcher, "run-1", tmp_path)
    assert [r["file"] for r in read_index(tmp_path)["reports"]] == ["a.csv", "b.csv"]


def test_failed_collection_is_still_recorded(tmp_path):
    """"The scan ran and came back empty" and "the scan never ran" are different
    facts, and the uploader has to be able to tell them apart."""
    reports = tmp_path / ISSUE_REPORTS_DIR
    reports.mkdir()
    (reports / "scan.csv").write_bytes(b"")
    fetcher = make_issue_report_fetcher(tmp_path)
    rec = build_record(
        "scan.csv",
        make_result([f"{ISSUE_REPORTS_DIR}/scan.csv"], exit_code=1,
                    error="scanner returned no data", error_code="partial_failure"),
        fetcher, "run-1", tmp_path,
    )
    assert rec["status"] == "failed"
    assert rec["error"] == "scanner returned no data"
    assert rec["error_code"] == "partial_failure"


def test_per_target_title_gets_the_target_suffix(tmp_path):
    reports = tmp_path / ISSUE_REPORTS_DIR
    reports.mkdir()
    (reports / "scan.csv").write_bytes(RAW_CSV)
    fetcher = make_issue_report_fetcher(tmp_path)
    rec = build_record(
        "scan.csv",
        make_result([f"{ISSUE_REPORTS_DIR}/scan.csv"], target={"region": "us-gov-west-1"}),
        fetcher, "run-1", tmp_path,
    )
    assert rec["title"] == "Test Scan - us-gov-west-1"


# --------------------------------------------------------------------------- #
# Separation from the evidence path
# --------------------------------------------------------------------------- #

def test_evidence_uploader_cannot_see_issue_reports(tmp_path):
    """The evidence stage globs the run root only. If that ever changed, a scan
    report would be posted to an evidence set as an opaque blob."""
    reports = tmp_path / ISSUE_REPORTS_DIR
    reports.mkdir()
    (reports / "scan.json").write_text('{"findings": []}')
    (reports / "_issue_reports.json").write_text('{"reports": []}')
    assert api.upload_preflight(tmp_path, tmp_path, None, dry_run=True)["file_count"] == 0


def test_run_with_only_reports_and_no_metadata_is_still_listed(tmp_path):
    """list_runs skips a run dir with neither metadata nor files as a ghost. A dir
    holding only reports is not a ghost — it has uploadable content — and the
    evidence path already has this fallback for a metadata-less run."""
    run_dir = tmp_path / "run-orphan" / ISSUE_REPORTS_DIR
    run_dir.mkdir(parents=True)
    (run_dir / "scan.csv").write_bytes(RAW_CSV)
    (run_dir / "_issue_reports.json").write_text('{"reports": []}')

    runs = api.list_runs(tmp_path)
    assert len(runs) == 1
    assert runs[0]["issue_reports"] == 1
    # The sidecar and log are bookkeeping, not reports.
    assert [f["name"] for f in runs[0]["files"]] == [f"{ISSUE_REPORTS_DIR}/scan.csv"]


def test_run_summary_counts_and_labels_issue_reports(tmp_path):
    write_issue_report_fetcher(tmp_path)
    out = tmp_path / "out"
    manifest = {"run": {"output_dir": str(out), "fetchers": [{"use": "t_vuln_scan"}]}}
    api.run(manifest, tmp_path)

    run = api.list_runs(out)[0]
    assert run["issue_reports"] == 1
    entry = next(f for f in run["files"] if f["name"].endswith("scan.csv"))
    # A viewer must not try to read a .csv or .nessus as an envelope.
    assert entry["kind"] == "issue_report"


def test_preview_issue_report_reads_the_sidecar_not_the_file(tmp_path):
    """Opening a .csv/.nessus in the TUI must not try to parse it as JSON —
    that is exactly the envelope mistake, just on the read side."""
    write_issue_report_fetcher(tmp_path)
    out = tmp_path / "out"
    manifest = {
        "run": {
            "output_dir": str(out),
            "fetchers": [{
                "use": "t_vuln_scan",
                "config": {"assessment_id": "123e4567-e89b-12d3-a456-426614174000",
                           "assessment_name": "Monthly Scan"},
            }],
        }
    }
    summary = api.run(manifest, tmp_path)
    report = Path(summary["run_dir"]) / ISSUE_REPORTS_DIR / "scan.csv"
    rec = api.read_issue_report(report)
    assert rec["fetcher_name"] == "t_vuln_scan"
    assert rec["assessment_name"] == "Monthly Scan"
    text = api.preview_issue_report(report)
    assert "issue report — raw, never enveloped" in text
    assert "Monthly Scan" in text
    assert "t_vuln_scan" in text
    assert "sha256:" in text
    # The preview never re-serializes the file — it quotes the sidecar, not the bytes.
    assert RAW_CSV.decode("utf-8", errors="replace") not in text


# --------------------------------------------------------------------------- #
# validate()
# --------------------------------------------------------------------------- #

def test_validate_flags_an_issue_report_with_no_assessment(tmp_path):
    """Reported at validate time, not upload time — after someone has already
    paid for a scan is too late to learn there is nowhere to put it."""
    write_issue_report_fetcher(tmp_path)
    manifest = {"run": {"output_dir": str(tmp_path / "out"),
                        "fetchers": [{"use": "t_vuln_scan"}]}}
    errors = api.validate(manifest, tmp_path)
    assert any(ASSESSMENT_ID_FIELD in e for e in errors), errors
    assert any("assessments select" in e for e in errors), errors


def test_one_unwired_report_does_not_block_the_others(tmp_path):
    """A report with no assessment_id is a warning, not a gate.

    upload_run already isolates that file and sends the rest, so failing the
    preflight stranded reports that were correctly wired — and blocked --dry-run
    from showing what would have gone.
    """
    reports = tmp_path / ISSUE_REPORTS_DIR
    reports.mkdir(parents=True)
    for name in ("wired.csv", "unwired.csv"):
        (reports / name).write_bytes(RAW_CSV)
    (reports / "_issue_reports.json").write_text(json.dumps({
        "schema_version": "1.0", "run_id": "r1", "reports": [
            {"file": "wired.csv", "fetcher_name": "fa", "run_id": "r1",
             "status": "success", "format": "csv", "assessment_id": "A-1"},
            {"file": "unwired.csv", "fetcher_name": "fb", "run_id": "r1",
             "status": "success", "format": "csv", "assessment_id": None},
        ],
    }))

    pf = api.issues_upload_preflight(tmp_path, REPO_ROOT, None, dry_run=True)
    assert pf["ok"], pf["errors"]
    assert pf["missing_assessment"] == ["fb"]
    assert any("fb" in w and "assessments select" in w for w in pf["warnings"]), pf


def test_validate_passes_once_an_assessment_is_set(tmp_path):
    write_issue_report_fetcher(tmp_path)
    manifest = {"run": {"output_dir": str(tmp_path / "out"), "fetchers": [
        {"use": "t_vuln_scan",
         "config": {ASSESSMENT_ID_FIELD: "abc-123", CLOSE_CYCLE_FIELD: "never"}}
    ]}}
    assert api.validate(manifest, tmp_path) == []


def test_structure_takes_an_assessment_reference_that_validate_names_as_unset(tmp_path, monkeypatch):
    write_issue_report_fetcher(tmp_path)
    monkeypatch.delenv("SCAN_ASSESSMENT", raising=False)
    manifest = {"run": {"output_dir": str(tmp_path / "out"), "fetchers": [
        {"use": "t_vuln_scan",
         "config": {ASSESSMENT_ID_FIELD: "${env:SCAN_ASSESSMENT}", CLOSE_CYCLE_FIELD: "never"}}
    ]}}
    assert api.validate(manifest, tmp_path) == [
        f"t_vuln_scan: {ASSESSMENT_ID_FIELD} reads ${{env:SCAN_ASSESSMENT}}, a reference unset in this environment"]
    assert api.validate(manifest, tmp_path, structure=True) == []


def test_validate_asks_for_a_close_policy(tmp_path):
    """No default: closing auto-closes the issues a cycle never saw, so whether a
    run closes is a fact about the customer, not something to guess."""
    write_issue_report_fetcher(tmp_path)
    manifest = {"run": {"output_dir": str(tmp_path / "out"), "fetchers": [
        {"use": "t_vuln_scan", "config": {ASSESSMENT_ID_FIELD: "abc-123"}}
    ]}}
    errors = api.validate(manifest, tmp_path)
    assert any(CLOSE_CYCLE_FIELD in e and "--close-cycle" in e for e in errors), errors


def test_validate_rejects_an_unknown_close_policy(tmp_path):
    write_issue_report_fetcher(tmp_path)
    manifest = {"run": {"output_dir": str(tmp_path / "out"), "fetchers": [
        {"use": "t_vuln_scan",
         "config": {ASSESSMENT_ID_FIELD: "abc-123", CLOSE_CYCLE_FIELD: "always"}}
    ]}}
    errors = api.validate(manifest, tmp_path)
    assert any("'always'" in e for e in errors), errors


def test_validate_reads_platform_level_assessment_and_policy(tmp_path):
    """validate reads the same merged config the runner does, so values set once
    for the category count for every entry that inherits them."""
    write_issue_report_fetcher(tmp_path)
    manifest = {"run": {
        "output_dir": str(tmp_path / "out"),
        "platforms": {"testcat": {"config": {
            ASSESSMENT_ID_FIELD: "abc-123", CLOSE_CYCLE_FIELD: "after_run",
        }}},
        "fetchers": [{"use": "t_vuln_scan"}],
    }}
    assert api.validate(manifest, tmp_path) == []


# --------------------------------------------------------------------------- #
# Invocation records: what lets the uploader tell a complete run from a partial one
# --------------------------------------------------------------------------- #

def _run_one(tmp_path, config=None):
    manifest = {"run": {"output_dir": str(tmp_path / "out"), "fetchers": [
        {"use": "t_vuln_scan", "config": config or {
            ASSESSMENT_ID_FIELD: "A-1", CLOSE_CYCLE_FIELD: "after_run"}},
    ]}}
    summary = api.run(manifest, tmp_path)
    return read_index(Path(summary["run_dir"]))


def test_a_successful_invocation_is_recorded_with_its_policy(tmp_path):
    write_issue_report_fetcher(tmp_path)
    index = _run_one(tmp_path)
    [inv] = index["invocations"]
    assert inv["status"] == "success"
    assert inv["files"] == ["scan.csv"]
    assert inv["assessment_id"] == "A-1"
    assert inv["close_cycle"] == "after_run"
    assert index["reports"][0]["close_cycle"] == "after_run"


def test_a_failed_invocation_that_wrote_nothing_is_still_recorded(tmp_path):
    """The case that made invocations necessary: no file means no report record,
    and without this entry the run would look complete."""
    write_issue_report_fetcher(tmp_path, exit_code=1, write_file=False)
    index = _run_one(tmp_path)
    assert index["reports"] == []
    [inv] = index["invocations"]
    assert inv["status"] == "failed"
    assert inv["files"] == []
    assert inv["assessment_id"] == "A-1"


def test_an_entry_that_raises_before_running_is_recorded(tmp_path, monkeypatch):
    write_issue_report_fetcher(tmp_path)

    def boom(*a, **k):
        raise RuntimeError("secret could not be resolved")

    monkeypatch.setattr("framework.runner.executor.run_entry", boom)
    manifest = {"run": {"output_dir": str(tmp_path / "out"), "fetchers": [
        {"use": "t_vuln_scan",
         "config": {ASSESSMENT_ID_FIELD: "A-1", CLOSE_CYCLE_FIELD: "after_run"}},
    ]}}
    summary = api.run(manifest, tmp_path)
    [inv] = read_index(Path(summary["run_dir"]))["invocations"]
    assert inv["status"] == "failed"
    assert "secret could not be resolved" in inv["error"]


# --------------------------------------------------------------------------- #
# A cycle closes only when every scan the manifest binds to it left a report
# --------------------------------------------------------------------------- #

def _entry(use, aid=None, **more):
    return {"use": use, **({"config": {ASSESSMENT_ID_FIELD: aid, CLOSE_CYCLE_FIELD: "after_run"}} if aid else {}), **more}


def _plan(run_dir, aid="A-1"):
    """What an upload would do with this assessment's cycle: (operation, why it stays open)."""
    plan = api.issues_upload_preflight(run_dir, REPO_ROOT, None, dry_run=True)["assessments"]
    return next((p["operation"], p["close_skipped"]) for p in plan if p["assessment_id"] == aid)


def _collect(tmp_path, entries, only=None, on_event=None, **run):
    """Run t_vuln_scan into A-1 (or the category's assessment), and `entries`."""
    write_issue_report_fetcher(tmp_path)
    fetchers = [_entry("t_vuln_scan", None if "platforms" in run else "A-1"), *entries]
    manifest = {"run": {"output_dir": str(tmp_path / "out"), "fetchers": fetchers, **run}}
    return api.run(manifest, tmp_path, only=only, on_event=on_event)["run_dir"]


@pytest.mark.parametrize("entry, run", [
    (_entry("testcat_gone", "A-1"), {}),
    (_entry("testcat_gone", "${env:SCAN_ASSESSMENT}"), {}),
    (_entry("testcat_gone", "A-2", targets=[{"name": "x", ASSESSMENT_ID_FIELD: "A-1"}]), {}),
    (_entry("testcat_gone", "A-1"), {"concurrent_categories": 2}),
], ids=["entry", "reference", "target", "categories at once"])
def test_a_scan_that_is_not_discovered_keeps_its_cycle_open(tmp_path, monkeypatch, entry, run):
    monkeypatch.setenv("SCAN_ASSESSMENT", "A-1")
    operation, why = _plan(_collect(tmp_path, [entry], **run))
    assert operation == "PROCESS" and "testcat_gone" in why and "not discovered" in why


def test_a_scan_that_is_not_discovered_takes_its_categorys_assessment(tmp_path):
    platforms = {"testcat": {"config": {ASSESSMENT_ID_FIELD: "A-1", CLOSE_CYCLE_FIELD: "after_run"}}}
    operation, why = _plan(_collect(tmp_path, [_entry("testcat_gone")], platforms=platforms))
    assert operation == "PROCESS" and "testcat_gone: not discovered" in why


@pytest.mark.parametrize("entry", [_entry("testcat_gone", "A-2"), _entry("testcat_gone")], ids=["other", "evidence"])
def test_an_entry_of_no_concern_to_the_cycle_does_not_hold_it(tmp_path, entry):
    assert _plan(_collect(tmp_path, [entry])) == ("PROCESS_CLOSE", None)


@pytest.mark.parametrize("aid, expected", [
    ("A-1", ("PROCESS", "close skipped: 1 scan(s) did not run (t_vuln_scan: left out by --only)")),
    ("A-2", ("PROCESS_CLOSE", None)),
])
def test_only_closes_no_cycle_that_a_left_out_scan_shares(tmp_path, aid, expected):
    run_dir = _collect(tmp_path, [_entry("t_vuln_scan", aid)], only=["t_vuln_scan#1"])
    assert _plan(run_dir, aid) == expected


@pytest.mark.parametrize("ref", ["${env:NOT_SET_ANYWHERE}", "${env:SCAN_API_KEY}"], ids=["unset", "a secret"])
def test_an_entry_whose_assessment_cannot_be_read_closes_no_cycle(tmp_path, monkeypatch, ref):
    monkeypatch.delenv("NOT_SET_ANYWHERE", raising=False)
    monkeypatch.setenv("SCAN_API_KEY", "made-up-value")
    for name in ("t_vuln_scan", "testcat_gone"):
        operation, why = _plan(_collect(tmp_path, [_entry(name, ref)]))
        assert operation == "PROCESS" and ref in why and "made-up-value" not in why


@pytest.mark.parametrize("reader", ["testcat_gone", "t_vuln_scan"], ids=["left out", "selected"])
def test_only_never_reads_the_secret_of_an_entry_it_leaves_out(tmp_path, monkeypatch, caplog, capfd, reader):
    """Nothing in the name SCANNER_LOGIN says it is a secret: only the left-out entry's `secrets` does."""
    monkeypatch.setenv("SCANNER_LOGIN", "made-up-value")
    caplog.set_level("DEBUG")
    events = []
    run_dir = Path(_collect(tmp_path, [_entry(reader, "${env:SCANNER_LOGIN}"),
                                       _entry("testcat_holder", "A-2", secrets={"api": "${env:SCANNER_LOGIN}"})],
                            only=["t_vuln_scan"], on_event=events.append))
    operation, why = _plan(run_dir)
    assert operation == "PROCESS" and "${env:SCANNER_LOGIN}" in why
    written = [p.read_text(errors="replace") for p in run_dir.rglob("*") if p.is_file()]
    assert len(written) >= 3
    assert "made-up-value" not in "".join([*written, caplog.text, *capfd.readouterr(), json.dumps(events, default=str)])


def _fan(aid, scanner, use="t_vuln_scan", **target):
    return _entry(use, aid, targets=[{"scanner_id": scanner, **target}])


def _collect_fan(tmp_path, entries, **run):
    """Like _collect, but each target writes its own file, so several scans can leave a report."""
    write_fanout_issue_report_fetcher(tmp_path, per_target_filename=True)
    return api.run({"run": {"output_dir": str(tmp_path / "out"), "fetchers": entries, **run}}, tmp_path)["run_dir"]


@pytest.mark.parametrize("use", ["t_vuln_scan", "testcat_gone"], ids=["ran", "not discovered"])
def test_a_category_value_does_not_answer_for_an_unset_reference(tmp_path, monkeypatch, use):
    """The category's assessment is used, but the reference may have meant A-2."""
    monkeypatch.delenv("NOT_SET_ANYWHERE", raising=False)
    run_dir = _collect_fan(
        tmp_path, [_fan(None, "east"), _fan("A-2", "west"), _fan("${env:NOT_SET_ANYWHERE}", "north", use)],
        platforms={"testcat": {"config": {ASSESSMENT_ID_FIELD: "A-1", CLOSE_CYCLE_FIELD: "after_run"}}})
    for aid in ("A-1", "A-2"):
        operation, why = _plan(run_dir, aid)
        assert operation == "PROCESS" and "${env:NOT_SET_ANYWHERE}" in why


def test_an_unset_reference_that_no_target_uses_holds_nothing(tmp_path, monkeypatch):
    monkeypatch.delenv("NOT_SET_ANYWHERE", raising=False)
    entry = _fan("${env:NOT_SET_ANYWHERE}", "east", **{ASSESSMENT_ID_FIELD: "A-1"})
    assert _plan(_collect_fan(tmp_path, [entry])) == ("PROCESS_CLOSE", None)


@pytest.mark.parametrize("nth, reason", [(1, "t_vuln_scan ran, but could not be written"),
                                         (2, "t_vuln_scan ran, but could not be written"),
                                         (3, "stopped before it ended")])
def test_a_failed_index_write_closes_no_cycle(tmp_path, monkeypatch, caplog, nth, reason):
    real, writes = issue_reports._atomic_write_json, []

    def disk_full_once(path, data):
        writes.append(path)
        if len(writes) == nth:
            raise OSError("no space left on device")
        real(path, data)

    monkeypatch.setattr(issue_reports, "_atomic_write_json", disk_full_once)
    operation, why = _plan(_collect_fan(tmp_path, [_fan("A-1", "east"), _fan("A-1", "west")]))
    assert operation == "PROCESS" and reason in why
    assert "no space left on device" in caplog.text


def test_a_run_stopped_partway_closes_no_cycle(tmp_path, monkeypatch):
    real, ran = executor.run_entry, []

    def stopped_at_the_second(*args, **kwargs):
        if ran:
            raise KeyboardInterrupt
        ran.append(args)
        return real(*args, **kwargs)

    monkeypatch.setattr(executor, "run_entry", stopped_at_the_second)
    with pytest.raises(KeyboardInterrupt):
        _collect(tmp_path, [_entry("t_vuln_scan", "A-1")])
    [run_dir] = (tmp_path / "out").iterdir()
    operation, why = _plan(run_dir)
    assert operation == "PROCESS" and "stopped before it ended" in why


def test_assessment_is_configurable_but_not_required_to_collect(tmp_path):
    """A missing assessment must not stop collection: the framework is supposed to
    run with no Paramify connection at all (docs/architecture_guide.md, step 3). If assessment_id were
    a required config field, this run would raise instead."""
    write_issue_report_fetcher(tmp_path)
    manifest = {"run": {"output_dir": str(tmp_path / "out"),
                        "fetchers": [{"use": "t_vuln_scan"}]}}
    summary = api.run(manifest, tmp_path)
    assert summary["ok"], summary
    rec = read_index(Path(summary["run_dir"]))["reports"][0]
    assert rec["assessment_id"] is None


def test_reserved_assessment_fields_are_offered_on_every_issue_report(tmp_path):
    """The fields are injected by the loader, so a fetcher.yaml never declares
    them and `describe` / the TUI form show them without special-casing."""
    write_issue_report_fetcher(tmp_path)
    from framework.config_loader import discover_fetchers

    fetcher = discover_fetchers(tmp_path)["t_vuln_scan"]
    assert ASSESSMENT_ID_FIELD in fetcher.config_schema
    assert "assessment_name" in fetcher.config_schema
    # No env mapping: the fetcher has no use for these, only the uploader does.
    assert fetcher.config_schema[ASSESSMENT_ID_FIELD].env is None


# --------------------------------------------------------------------------- #
# Schema: the two kinds must not mix
# --------------------------------------------------------------------------- #

@pytest.fixture(scope="module")
def fetcher_validator():
    schema = json.loads((REPO_ROOT / "framework" / "schemas" / "fetcher_schema.json").read_text())
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def _base(**overrides) -> dict:
    doc = {
        "name": "x_y", "version": "0.1.0", "description": "d",
        "runtime": {"type": "python", "entry": "fetcher.py"},
        "output": {"type": "json", "path": "o.json"},
        "secrets": [],
    }
    doc.update(overrides)
    return doc


def test_schema_evidence_fetchers_need_no_kind(fetcher_validator):
    """Every existing fetcher.yaml omits `kind`; none of them may start failing."""
    assert not list(fetcher_validator.iter_errors(_base()))


def test_schema_rejects_issue_report_without_its_block(fetcher_validator):
    doc = _base(kind="issue_report", output={"type": "csv", "path": "s.csv"})
    assert list(fetcher_validator.iter_errors(doc))


def test_schema_rejects_mixing_the_two_identities(fetcher_validator):
    """Either mix is a silently-ignored fetcher: an issue report with an
    evidence_set is picked up by neither uploader."""
    both = _base(
        kind="issue_report", output={"type": "csv", "path": "s.csv"},
        issue_report={"assessment_type": "VULNERABILITY"},
        evidence_set={"reference_id": "R", "name": "N"},
    )
    assert list(fetcher_validator.iter_errors(both))

    wrong_way = _base(issue_report={"assessment_type": "VULNERABILITY"})
    assert list(fetcher_validator.iter_errors(wrong_way))


def test_schema_allows_only_intakeable_formats_for_reports(fetcher_validator):
    for fmt in ("csv", "json", "xml", "nessus"):
        doc = _base(kind="issue_report", output={"type": fmt, "path": f"s.{fmt}"},
                    issue_report={"assessment_type": "VULNERABILITY"})
        assert not list(fetcher_validator.iter_errors(doc)), fmt
    # html has no path through intake, so it can never be uploaded.
    html = _base(kind="issue_report", output={"type": "html", "path": "s.html"},
                 issue_report={"assessment_type": "VULNERABILITY"})
    assert list(fetcher_validator.iter_errors(html))


def test_schema_constrains_assessment_type(fetcher_validator):
    doc = _base(kind="issue_report", output={"type": "csv", "path": "s.csv"},
                issue_report={"assessment_type": "PENTEST"})
    assert list(fetcher_validator.iter_errors(doc))


# --------------------------------------------------------------------------- #
# Assessment selection — resolving by name must never pick the wrong one
# --------------------------------------------------------------------------- #

_ASSESSMENTS = [
    {"id": "11111111-0000-4000-8000-000000000001", "name": "Monthly Nessus",
     "type": "VULNERABILITY", "mechanism_name": "Nessus"},
    {"id": "22222222-0000-4000-8000-000000000002", "name": "Weekly Wiz",
     "type": "CONFIGURATION", "mechanism_name": "Wiz"},
    {"id": "33333333-0000-4000-8000-000000000003", "name": "Monthly Wiz Config",
     "type": "CONFIGURATION", "mechanism_name": "Wiz"},
]


@pytest.mark.parametrize("selector", [
    "11111111-0000-4000-8000-000000000001",  # exact id
    "Monthly Nessus",                        # exact name
    "monthly nessus",                        # case-insensitive
    "Nessus",                                # unique substring of the name
])
def test_resolve_assessment_accepts_name_or_id(selector):
    chosen = api.resolve_assessment(_ASSESSMENTS, selector)
    assert chosen["id"] == "11111111-0000-4000-8000-000000000001"


def test_resolve_assessment_rejects_ambiguous_substring():
    """'Monthly' hits Nessus and Wiz Config. Silently picking one would intake
    a scan into the wrong assessment."""
    with pytest.raises(ValueError, match="ambiguous"):
        api.resolve_assessment(_ASSESSMENTS, "Monthly")


def test_list_assessments_rejects_an_unknown_type():
    with pytest.raises(ValueError, match="VULNERABILITY"):
        api.list_assessments("PENTEST")


def test_set_assessment_writes_id_and_name(tmp_path):
    write_issue_report_fetcher(tmp_path)
    m = {"run": {"output_dir": str(tmp_path / "out"), "fetchers": [{"use": "t_vuln_scan"}]}}
    api.set_assessment(m, "t_vuln_scan", {
        "id": "11111111-0000-4000-8000-000000000001",
        "name": "Monthly Nessus",
    })
    cfg = next(e for e in m["run"]["fetchers"] if e["use"] == "t_vuln_scan")["config"]
    assert cfg["assessment_id"] == "11111111-0000-4000-8000-000000000001"
    assert cfg["assessment_name"] == "Monthly Nessus"


def test_issue_report_fetchers_skips_evidence_entries(tmp_path):
    write_issue_report_fetcher(tmp_path)
    m = {"run": {"fetchers": [{"use": "t_vuln_scan"}, {"use": "does_not_exist"}]}}
    assert api.issue_report_fetchers(m, tmp_path) == ["t_vuln_scan"]


def test_describe_exposes_kind_and_issue_report_and_reserved_config(tmp_path):
    """A front-end filters the assessment picker from describe --json; if kind
    or issue_report drops out of the descriptor, the picker cannot tell a CSPM
    fetcher from a vulnerability scanner."""
    write_issue_report_fetcher(tmp_path)
    d = next(
        f for cat in api.catalog(tmp_path)["categories"] for f in cat["fetchers"]
        if f["name"] == "t_vuln_scan"
    )
    assert d["kind"] == "issue_report"
    assert d["issue_report"] == {
        "assessment_type": "VULNERABILITY",
        "title": "Test Scan",
        "format": "csv",
    }
    assert {c["name"] for c in d["config"]} >= {"assessment_id", "assessment_name"}


def _sidecar(tmp_path, *, close_cycle, failed_target=False):
    reports = tmp_path / ISSUE_REPORTS_DIR
    reports.mkdir(parents=True)
    (reports / "a.csv").write_bytes(RAW_CSV)
    invocations = [{"fetcher_name": "fa", "status": "success", "files": ["a.csv"],
                    "assessment_id": "A-1", "close_cycle": close_cycle}]
    if failed_target:
        invocations.append({"fetcher_name": "fa", "status": "failed", "files": [],
                            "assessment_id": "A-1", "close_cycle": close_cycle})
    (reports / "_issue_reports.json").write_text(json.dumps({
        "schema_version": "1.1", "run_id": "r1",
        "reports": [{"file": "a.csv", "fetcher_name": "fa", "run_id": "r1",
                     "status": "success", "format": "csv", "assessment_id": "A-1",
                     "assessment_name": "Monthly", "close_cycle": close_cycle}],
        "invocations": invocations,
        "skipped": [],
    }))


def test_preflight_plans_the_close_per_assessment(tmp_path):
    """What the TUI shows before the confirm: the close is the row to read."""
    _sidecar(tmp_path, close_cycle="after_run")
    pf = api.issues_upload_preflight(tmp_path, REPO_ROOT, None, dry_run=True)
    [plan] = pf["assessments"]
    assert plan["operation"] == "PROCESS_CLOSE"
    assert plan["assessment_name"] == "Monthly"


def test_preflight_plan_shows_why_a_close_is_skipped(tmp_path):
    _sidecar(tmp_path, close_cycle="after_run", failed_target=True)
    pf = api.issues_upload_preflight(tmp_path, REPO_ROOT, None, dry_run=True)
    [plan] = pf["assessments"]
    assert plan["operation"] == "PROCESS"
    assert "failed" in plan["close_skipped"]


def test_preflight_warns_on_a_missing_close_policy(tmp_path):
    _sidecar(tmp_path, close_cycle=None)
    pf = api.issues_upload_preflight(tmp_path, REPO_ROOT, None, dry_run=True)
    assert pf["ok"], pf["errors"]
    assert pf["assessments"][0]["error"]
    assert any("close_cycle" in w for w in pf["warnings"]), pf["warnings"]


@pytest.mark.parametrize("written", ["after_run", "${env:CLOSE_POLICY}"])
def test_upload_reads_close_cycle_from_the_producing_manifest(tmp_path, monkeypatch, written):
    """A run collected before close_cycle was set recorded none; setting it in the
    manifest afterwards must be enough, not a reason to collect again."""
    import yaml

    monkeypatch.setenv("CLOSE_POLICY", "after_run")
    write_issue_report_fetcher(tmp_path)
    (tmp_path / "uploaders").symlink_to(REPO_ROOT / "uploaders")
    manifest = {"run": {"output_dir": str(tmp_path / "out"), "fetchers": [
        {"use": "t_vuln_scan", "config": {ASSESSMENT_ID_FIELD: "A-1"}},
    ]}}
    path = tmp_path / "pipelines.yaml"
    path.write_text(yaml.safe_dump(manifest))
    summary = api.run(manifest, tmp_path, manifest_path=path)
    run_dir = Path(summary["run_dir"])
    assert read_index(run_dir)["reports"][0]["close_cycle"] is None

    before = api.issues_upload_preflight(run_dir, tmp_path, None, dry_run=True)
    assert before["assessments"][0]["error"]

    manifest["run"]["fetchers"][0]["config"][CLOSE_CYCLE_FIELD] = written
    path.write_text(yaml.safe_dump(manifest))
    after = api.issues_upload_preflight(run_dir, tmp_path, None, dry_run=True)
    [plan] = after["assessments"]
    assert plan["error"] is None
    assert plan["operation"] == "PROCESS_CLOSE"


def test_upload_never_resolves_a_close_cycle_reference_the_runner_refuses(tmp_path, monkeypatch):
    import yaml

    probe = "leak-probe-cccccccc"
    monkeypatch.setenv("PARAMIFY_UPLOAD_API_TOKEN", probe)
    write_issue_report_fetcher(tmp_path)
    (tmp_path / "uploaders").symlink_to(REPO_ROOT / "uploaders")
    manifest = {"run": {"output_dir": str(tmp_path / "out"), "fetchers": [
        {"use": "t_vuln_scan", "config": {ASSESSMENT_ID_FIELD: "A-1"}},
    ]}}
    path = tmp_path / "pipelines.yaml"
    path.write_text(yaml.safe_dump(manifest))
    run_dir = Path(api.run(manifest, tmp_path, manifest_path=path)["run_dir"])

    manifest["run"]["fetchers"][0]["config"][CLOSE_CYCLE_FIELD] = "${env:PARAMIFY_UPLOAD_API_TOKEN}"
    path.write_text(yaml.safe_dump(manifest))
    assert any("which holds a secret" in e for e in api.validate(manifest, tmp_path))
    preflight = api.issues_upload_preflight(run_dir, tmp_path, None, dry_run=True)
    assert preflight["assessments"][0]["error"]
    assert probe not in json.dumps(preflight, default=str)


# --------------------------------------------------------------------------- #
# Sidecar integrity
# --------------------------------------------------------------------------- #

def _record(tmp_path, name, **result_overrides):
    reports = tmp_path / ISSUE_REPORTS_DIR
    reports.mkdir(exist_ok=True)
    (reports / name).write_bytes(RAW_CSV)
    fetcher = make_issue_report_fetcher(tmp_path)
    return record_outputs(
        make_result([f"{ISSUE_REPORTS_DIR}/{name}"], **result_overrides), fetcher, "run-1", tmp_path,
        {ASSESSMENT_ID_FIELD: "assess-uuid", CLOSE_CYCLE_FIELD: "after_run"},
    )


def test_sidecar_is_written_atomically_via_a_temp_file_and_replace(tmp_path, monkeypatch):
    import os

    from framework import issue_reports

    calls = []
    real = os.replace
    monkeypatch.setattr(issue_reports.os, "replace",
                        lambda src, dst: (calls.append((Path(src).name, Path(dst).name)), real(src, dst))[1])
    _record(tmp_path, "a.csv")
    [(tmp, final)] = calls
    assert tmp.startswith("_issue_reports.json.") and final == "_issue_reports.json"
    assert not list((tmp_path / ISSUE_REPORTS_DIR).glob("*.tmp"))


def test_a_failed_write_leaves_the_previous_sidecar_intact(tmp_path, monkeypatch):
    from framework import issue_reports

    _record(tmp_path, "a.csv")
    path = tmp_path / ISSUE_REPORTS_DIR / "_issue_reports.json"
    before = path.read_bytes()

    def boom(src, dst):
        raise OSError("disk full")

    monkeypatch.setattr(issue_reports.os, "replace", boom)
    assert _record(tmp_path, "b.csv") == []          # reported as not recorded
    assert path.read_bytes() == before, "a half-finished write must not touch the index"
    assert not list((tmp_path / ISSUE_REPORTS_DIR).glob("*.tmp"))


def test_a_corrupt_sidecar_is_kept_and_the_new_index_cannot_close(tmp_path):
    reports = tmp_path / ISSUE_REPORTS_DIR
    reports.mkdir()
    (reports / "_issue_reports.json").write_text('{"reports": [ {"file": "a.csv", TRUNC')

    added = _record(tmp_path, "b.csv")

    assert [r["file"] for r in added] == ["b.csv"], "this invocation is still recorded"
    index = read_index(tmp_path)
    assert index["cannot_close"] and "unreadable" in index["cannot_close"]
    assert (reports / "_issue_reports.json.corrupt").read_text().endswith("TRUNC")


def test_cannot_close_survives_later_invocations(tmp_path):
    reports = tmp_path / ISSUE_REPORTS_DIR
    reports.mkdir()
    (reports / "_issue_reports.json").write_text("not json at all")
    _record(tmp_path, "b.csv")
    _record(tmp_path, "c.csv")
    index = read_index(tmp_path)
    assert index["cannot_close"]
    assert [r["file"] for r in index["reports"]] == ["b.csv", "c.csv"]


def test_a_healthy_sidecar_is_never_marked_cannot_close(tmp_path):
    _record(tmp_path, "a.csv")
    _record(tmp_path, "b.csv")
    assert "cannot_close" not in read_index(tmp_path)


def test_run_emits_the_recorded_error_for_a_failed_issue_report(tmp_path):
    """The Run tab's info column reads this: the reason the fetcher reported via
    $FETCHER_STATUS_FILE, with its code, on the fetcher_result event."""
    write_issue_report_fetcher(tmp_path, exit_code=1, write_file=False)
    fetcher_py = tmp_path / "fetchers" / "testcat" / "vuln_scan" / "fetcher.py"
    fetcher_py.write_text(
        "import json, os\n"
        "open(os.environ['FETCHER_STATUS_FILE'], 'w').write(json.dumps("
        "{'error': 'Wiz rejected the client credentials (HTTP 401)', 'code': 'auth_failed'}))\n"
        "raise SystemExit(1)\n"
    )
    events = []
    manifest = {"run": {"output_dir": str(tmp_path / "out"), "fetchers": [{"use": "t_vuln_scan"}]}}
    api.run(manifest, tmp_path, on_event=events.append)
    [result] = [e for e in events if e["event"] == "fetcher_result"]
    assert result["exit_code"] == 1
    assert result["error"] == "Wiz rejected the client credentials (HTTP 401)"
    assert result["error_code"] == "auth_failed"


def test_run_falls_back_to_the_last_stderr_line_when_no_status_was_reported(tmp_path):
    write_issue_report_fetcher(tmp_path, exit_code=1, write_file=False)
    (tmp_path / "fetchers" / "testcat" / "vuln_scan" / "fetcher.py").write_text(
        "import sys\nprint('starting', file=sys.stderr)\nprint('boom: no route to host', file=sys.stderr)\n"
        "raise SystemExit(1)\n"
    )
    events = []
    manifest = {"run": {"output_dir": str(tmp_path / "out"), "fetchers": [{"use": "t_vuln_scan"}]}}
    api.run(manifest, tmp_path, on_event=events.append)
    [result] = [e for e in events if e["event"] == "fetcher_result"]
    assert result["error"] == "boom: no route to host"


def test_a_successful_run_event_carries_no_error(tmp_path):
    write_issue_report_fetcher(tmp_path)
    events = []
    manifest = {"run": {"output_dir": str(tmp_path / "out"), "fetchers": [{"use": "t_vuln_scan"}]}}
    api.run(manifest, tmp_path, on_event=events.append)
    [result] = [e for e in events if e["event"] == "fetcher_result"]
    assert "error" not in result
