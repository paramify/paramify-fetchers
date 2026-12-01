"""resource_exclusions and resource_inclusions in the Defender SQL vulnerability report, a CSV issue report: what a
pattern or an inclusion leaves out never reaches the report. Synthetic payloads, no network."""

from __future__ import annotations

import csv
import importlib.util
import json
import logging
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "fetchers" / "_lib"))
sys.path.insert(0, str(REPO_ROOT / "fetchers" / "azure" / "_shared"))

import resource_exclusions  # noqa: E402
import tag_index  # noqa: E402
from resource_exclusions import ENV, INCLUSIONS_ENV  # noqa: E402


def _load(name):
    path = Path(__file__).parent / f"test_azure_{name}.py"
    spec = importlib.util.spec_from_file_location(f"azure_{name}_for_report_exclusions", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sql_tests = _load("defender_sql_vulnerability_report")
rep = sql_tests.rep
SUB = sql_tests.SUB
MI_IN = f"/subscriptions/{SUB}/resourceGroups/rg-in/providers/Microsoft.Sql/managedInstances/mi-in"
MI_OUT = f"/subscriptions/{SUB}/resourceGroups/rg-out/providers/Microsoft.Sql/managedInstances/mi-out"


def run_sql_report(monkeypatch, tmp_path, patterns, tags_fail=False):
    """(exit code, the scope main() reported as evidence would hold it, the report's rows or None). The CSV carries no
    excluded list or summary, so they are read from what collect() handed main()."""
    instances = [sql_tests.instance(MI_IN), sql_tests.instance(MI_OUT, "westus")]
    records = [sql_tests.record(MI_IN, "AppDb", sql_tests.RULE_SA),
               sql_tests.record(MI_OUT, "OutDb", sql_tests.RULE_TDE)]
    monkeypatch.setattr(rep, "read_instances", lambda cred, sub: [dict(i) for i in instances])
    monkeypatch.setattr(rep, "read_assessments", lambda sub, cred, collector: ([dict(r) for r in records], True))
    monkeypatch.setattr(rep, "resolve_subscription", lambda c: {"subscription_id": SUB, "subscription_source": "env"})
    monkeypatch.setattr(rep, "credential", lambda: object())
    monkeypatch.setattr(rep, "load_dotenv", lambda *a, **k: False)
    out = tmp_path / "issue-reports"
    monkeypatch.setenv("EVIDENCE_DIR", str(out))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
    if patterns is None:
        monkeypatch.delenv(ENV, raising=False)
    else:
        monkeypatch.setenv(ENV, patterns)
    if tags_fail:
        monkeypatch.setattr(tag_index, "load_subscription", _refused)
    seen: dict = {}
    collect = rep.collect

    def capture(collector, exclusions):
        rows, subscription_id, counts = collect(collector, exclusions)
        seen.update(counts)
        return rows, subscription_id, counts

    monkeypatch.setattr(rep, "collect", capture)
    code = rep.main()
    files = sorted(out.glob("*.csv")) if out.exists() else []
    rows = list(csv.DictReader(files[0].open(newline="", encoding="utf-8"))) if files else None
    return code, {"results": {"excluded": seen.get("left_out")}, "summary": seen.get("scope")}, rows


def _refused(subscription_id):
    raise RuntimeError("(AuthorizationFailed) Resource Graph read refused")


def test_an_excluded_instance_leaves_the_report_with_its_findings(monkeypatch, tmp_path):
    code, evidence, rows = run_sql_report(monkeypatch, tmp_path, "rg:rg-out")
    assert code == 0 and [r["Instance"] for r in rows] == ["mi-in"]
    assert [(e["kind"], e["name"], e["pattern"]) for e in evidence["results"]["excluded"]] == [
        ("managed_instance", "mi-out", "rg:rg-out"), ("assessment", "rule 00000002", "rg:rg-out")]
    assert (evidence["summary"]["excluded_managed_instances"], evidence["summary"]["in_scope_managed_instances"]) == (
        1, 1)


def test_an_instance_no_inclusion_matches_leaves_the_report(monkeypatch, tmp_path, caplog):
    monkeypatch.setenv(INCLUSIONS_ENV, "rg:rg-in")
    with caplog.at_level(logging.INFO):
        code, evidence, rows = run_sql_report(monkeypatch, tmp_path, None)
    assert code == 0 and [r["Instance"] for r in rows] == ["mi-in"]
    assert evidence["summary"]["not_included_managed_instances"] == 1
    assert "mi-out (not included)" in caplog.records[-1].getMessage()


def test_not_included_instances_past_the_cap_are_counted_in_the_log(monkeypatch, tmp_path, caplog):
    monkeypatch.setattr(resource_exclusions, "NOT_INCLUDED_LIST_CAP", 0)
    monkeypatch.setenv(INCLUSIONS_ENV, "rg:rg-in")
    with caplog.at_level(logging.INFO):
        assert run_sql_report(monkeypatch, tmp_path, None)[0] == 0
    message = caplog.records[-1].getMessage()
    assert "mi-out" not in message and "and 1 more not included" in message


def test_a_failed_tag_read_writes_no_report(monkeypatch, tmp_path):
    monkeypatch.setenv(INCLUSIONS_ENV, "tag:Boundary=FedRAMP")
    code, _, rows = run_sql_report(monkeypatch, tmp_path, None, tags_fail=True)
    assert code == 1 and rows is None
    assert "Resource Graph read refused" in json.loads((tmp_path / "status.json").read_text())["error"]
