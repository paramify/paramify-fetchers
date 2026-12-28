"""Two targets that would write one file, or feed one evidence set, are refused before they run."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from framework import api
from framework.issue_reports import read_index
from tests.test_issue_reports import _stage_schemas

A, B = "11111111-0000-4000-8000-000000000001", "22222222-0000-4000-8000-000000000002"

SCRIPT = '''import json, os, re
from pathlib import Path
name = re.sub(r"[^A-Za-z0-9_-]", "_", os.environ["T_NAME"])
Path(os.environ["EVIDENCE_DIR"], f"{stem}_{name}{ext}").write_text(json.dumps({"rows": os.environ["T_NAME"]}))
'''


def _fetcher(root: Path, name: str, *, report: bool) -> None:
    fdir = root / "fetchers" / "testcat" / name
    fdir.mkdir(parents=True)
    ext = "csv" if report else "json"
    (fdir / "fetcher.yaml").write_text(
        f"name: {name}\nversion: 0.1.0\ndescription: d\ncategory: testcat\n"
        "runtime: {type: python, entry: fetcher.py}\n"
        f"output: {{type: {ext}, path: {name}_<name>.{ext}, aggregation: per_target}}\n"
        "secrets: []\nsupports_targets: true\n"
        "target_schema:\n  name: {type: string, required: true, env: T_NAME}\n"
        + ("kind: issue_report\nissue_report: {assessment_type: VULNERABILITY, title: Scan}\n" if report else
           "evidence_set: {reference_id: 'EVD-T-{name}', name: 'T {name}'}\n"))
    (fdir / "fetcher.py").write_text(SCRIPT.replace("{stem}", name).replace("{ext}", f".{ext}"))


@pytest.fixture
def root(tmp_path):
    _fetcher(tmp_path, "t_scan", report=True)
    _fetcher(tmp_path, "t_rows", report=False)
    _stage_schemas(tmp_path)
    return tmp_path


def _scan(*names):
    return {"use": "t_scan", "targets": [
        {"name": n, "assessment_id": aid, "close_cycle": "after_run"} for n, aid in zip(names, (A, B))]}


def _rows(*names):
    return {"use": "t_rows", "targets": [{"name": n} for n in names]}


def _manifest(root, *entries, **run):
    return {"run": {"output_dir": str(root / "out"), "fetchers": list(entries), **run}}


@pytest.mark.parametrize("names", [("prod.eu", "prod eu"), ("prod", "prod"), ("Prod", "prod")])
def test_validate_refuses_two_reports_with_one_file_name(root, names):
    errors = api.validate(_manifest(root, _scan(*names)), root)
    assert len(errors) == 2 and all("same output file" in e for e in errors)
    assert errors[0].startswith("t_scan target[0]") and "as t_scan target[1]" in errors[0]


def test_validate_compares_targets_across_entries(root):
    errors = api.validate(_manifest(root, _scan("prod.eu"), _scan("prod eu")), root)
    assert [e.split(":")[0] for e in errors] == ["t_scan target[0]", "t_scan#1 target[0]"]


def test_validate_refuses_two_targets_with_one_evidence_set(root):
    """The files differ, so nothing else would notice."""
    errors = api.validate(_manifest(root, _rows("net-devices", "net devices", "servers")), root)
    assert len(errors) == 2 and all("same evidence set (EVD-T-NET-DEVICES)" in e and "output file" not in e
                                    for e in errors)


def test_names_that_differ_pass(root):
    assert api.validate(_manifest(root, _scan("prod-eu", "prod-us"), _rows("prod-eu", "prod-us")), root) == []


def test_a_name_from_the_environment_is_compared_once_it_is_known(root, monkeypatch):
    m = _manifest(root, _scan("${env:T_ONE}", "${env:T_TWO}"))
    monkeypatch.setenv("T_ONE", "prod.eu")
    monkeypatch.setenv("T_TWO", "prod eu")
    assert len(api.validate(m, root)) == 2
    assert api.validate(m, root, structure=True) == []


@pytest.mark.parametrize("run", [{}, {"concurrent_categories": 2}])
def test_a_run_starts_neither_target_and_closes_nothing(root, run):
    summary = api.run(_manifest(root, _scan("prod.eu", "prod eu"), _rows("net-devices", "net devices", "ok"), **run), root)
    assert summary["ok"] is False
    run_dir = Path(summary["run_dir"])
    assert [p.name for p in run_dir.glob("t_rows*")] == ["t_rows_ok.json"]
    assert json.loads((run_dir / "t_rows_ok.json").read_text())["metadata"]["evidence_set"]["reference_id"] == "EVD-T-OK"
    index = read_index(run_dir)
    assert index["reports"] == []
    assert [(i["assessment_id"], i["status"]) for i in index["invocations"]] == [(A, "failed"), (B, "failed")]
    assert "same output file" in index["invocations"][0]["error"]
