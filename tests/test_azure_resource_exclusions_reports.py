"""resource_exclusions and resource_inclusions in the Defender SQL vulnerability report, a CSV issue report: what a
pattern or an inclusion leaves out never reaches the report. Synthetic payloads, no network."""

from __future__ import annotations

import csv
import importlib.util
import json
import logging
import sys
from pathlib import Path

import pytest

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
_ASSET = f"/subscriptions/{SUB}/resourcegroups/rg-in/providers/microsoft.sql/managedinstances/mi-in/databases/appdb"
EXCLUSION_ONLY_CSV = (
    "ID,Asset ID,Instance,Database,Subscription ID,Finding Key,Title,Severity,Status,Status Cause,First Evaluated At,"
    "Status Changed At,Defender Assessment ID\n"
    f"{_ASSET}|{sql_tests.RULE_SA},{_ASSET},mi-in,AppDb,{SUB},{sql_tests.RULE_SA},rule 00000001,Low,Unhealthy,,"
    f"2026-06-05T04:01:19Z,2026-09-14T23:00:28Z,{MI_IN}/databases/AppDb/providers/Microsoft.Security/assessments/"
    f"{sql_tests.RULE_SA}\n"
)


def run_sql_report(monkeypatch, tmp_path, patterns, tags_fail=False, extra_records=()):
    """(exit code, the scope main() reported as evidence would hold it, the report's rows or None). The CSV carries no
    excluded list or summary, so they are read from what collect() handed main()."""
    instances = [sql_tests.instance(MI_IN), sql_tests.instance(MI_OUT, "westus")]
    records = [sql_tests.record(MI_IN, "AppDb", sql_tests.RULE_SA),
               sql_tests.record(MI_OUT, "OutDb", sql_tests.RULE_TDE), *extra_records]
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


def _tag(monkeypatch, *tagged):
    """Resource Graph holds both instances and their databases; only the ids in tagged carry Boundary=FedRAMP."""
    ids = [MI_IN, MI_OUT, f"{MI_IN}/databases/AppDb", f"{MI_OUT}/databases/OutDb"]
    held = {tag_index.key(f"/subscriptions/{SUB}"): ({}, None)}
    held.update({tag_index.key(i): (resource_exclusions.own_tags({"Boundary": "FedRAMP"} if i in tagged else {}),
                                    "eastus") for i in ids})
    monkeypatch.setattr(tag_index, "load_subscription", lambda subscription_id: held)


@pytest.mark.parametrize("tagged, kept", [
    ((MI_IN,), "AppDb"),  # the instance tagged, its database not: the findings stay
    ((f"{MI_IN}/databases/AppDb", MI_OUT), "OutDb"),  # a database tagged, its instance not: left out with it
])
def test_under_inclusions_a_database_follows_its_instance(monkeypatch, tmp_path, tagged, kept):
    monkeypatch.setenv(INCLUSIONS_ENV, "tag:Boundary=FedRAMP")
    _tag(monkeypatch, *tagged)
    code, evidence, rows = run_sql_report(monkeypatch, tmp_path, None)
    assert code == 0 and [r["Database"] for r in rows] == [kept]
    assert [(e["kind"], e["reason"]) for e in evidence["results"]["excluded"]] == [
        ("managed_instance", "not_included"), ("assessment", "not_included")]
    summary = evidence["summary"]
    assert (summary["not_included_managed_instances"], summary["not_included_assessments"],
            summary["in_scope_assessments"], summary["resource_inclusion_patterns_unmatched"]) == (1, 1, 1, [])


def test_under_inclusions_an_exclusion_still_takes_out_an_instance_and_its_databases(monkeypatch, tmp_path):
    monkeypatch.setenv(INCLUSIONS_ENV, "tag:Boundary=FedRAMP")
    _tag(monkeypatch, MI_IN, MI_OUT)
    code, evidence, rows = run_sql_report(monkeypatch, tmp_path, "id:*/managedInstances/mi-out")
    assert code == 0 and [r["Instance"] for r in rows] == ["mi-in"]
    assert [(e["kind"], e["pattern"], e["reason"]) for e in evidence["results"]["excluded"]] == [
        ("managed_instance", "id:*/managedInstances/mi-out", "resource_matched"),
        ("assessment", "id:*/managedInstances/mi-out", "resource_matched")]
    assert evidence["summary"]["resource_exclusion_patterns_unmatched"] == []


def test_an_exclusion_only_run_writes_the_same_report(monkeypatch, tmp_path):
    """The CSV the report wrote before databases followed their instance under inclusions."""
    log_db = sql_tests.record(MI_IN, "LogDb", sql_tests.RULE_TDE)
    code, _, _ = run_sql_report(monkeypatch, tmp_path, "rg:rg-out,id:*/databases/LogDb", extra_records=[log_db])
    assert code == 0
    assert (tmp_path / "issue-reports" / f"{rep.NAME}_{SUB}.csv").read_text(encoding="utf-8") == EXCLUSION_ONLY_CSV
