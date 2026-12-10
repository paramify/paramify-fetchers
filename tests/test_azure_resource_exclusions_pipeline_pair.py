"""resource_exclusions and resource_inclusions in the Azure pipeline pair, azure_asset_inventory and
azure_defender_vulnerability_report: the run_* harnesses that tests/test_azure_resource_inclusions_adopters.py runs for
every adopter, and what each pattern leaves out. Synthetic payloads, no network. tests/test_azure_pipeline_pair.py
checks that the two leave out the same resources."""

from __future__ import annotations

import csv
import importlib.util
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
AZURE = REPO_ROOT / "fetchers" / "azure"
sys.path.insert(0, str(AZURE / "_shared"))

from resource_exclusions import ENV, INCLUSIONS_ENV  # noqa: E402


def _load(name):
    spec = importlib.util.spec_from_file_location(f"azure_{name}_pair_exclusions_under_test", AZURE / name / "fetcher.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


inv = _load("asset_inventory")
rep = _load("defender_vulnerability_report")

SUB = "11111111-1111-1111-1111-111111111111"
VM_IN = f"/subscriptions/{SUB}/resourceGroups/rg-in/providers/Microsoft.Compute/virtualMachines/vm-in"
VM_OUT = f"/subscriptions/{SUB}/resourceGroups/rg-out/providers/Microsoft.Compute/virtualMachines/vm-out"
ACR_EAST = f"/subscriptions/{SUB}/resourceGroups/rg-in/providers/Microsoft.ContainerRegistry/registries/acreast"


def _resource(rid, location="regionwest"):
    return {"id": rid, "name": rid.rsplit("/", 1)[1], "type": rid.split("/providers/")[1].rsplit("/", 1)[0].lower(),
            "location": location, "resourceGroup": rid.split("/")[4], "tags": {"owner": "x"}, "sku": None,
            "kind": "", "provisioningState": "Succeeded"}


def _finding(rid, n):
    return {"id": f"{rid}/providers/Microsoft.Security/assessments/a{n}/subAssessments/s{n}", "parentId": rid.lower(),
            "art": "ServerVulnerability", "assessmentKey": f"a{n}", "severity": "High", "statusCode": "Unhealthy",
            "cveId": f"CVE-2026-0000{n}", "displayName": f"CVE-2026-0000{n}", "timeGenerated": "2026-11-20T04:00:00Z"}


RESOURCES = [_resource(VM_IN), _resource(VM_OUT), _resource(ACR_EAST, "regioneast")]
FINDINGS = [_finding(VM_IN, 1), _finding(VM_OUT, 2), _finding(ACR_EAST, 3)]


def _env(monkeypatch, tmp_path, module, patterns):
    monkeypatch.setattr(module, "load_dotenv", lambda *a, **k: False)
    monkeypatch.setattr(module, "resolve_subscription", lambda c: {"subscription_id": SUB, "subscription_source": "env"})
    monkeypatch.setattr(module, "credential", lambda: object())
    monkeypatch.setattr(module, "resource_graph_client", lambda cred: object())
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
    if patterns is None:
        monkeypatch.delenv(ENV, raising=False)
    else:
        monkeypatch.setenv(ENV, patterns)


def run_asset_inventory(monkeypatch, tmp_path, patterns):
    _env(monkeypatch, tmp_path, inv, patterns)
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setattr(inv, "query_all", lambda client, sub, query: {
        "rows": json.loads(json.dumps(RESOURCES)), "total_records": len(RESOURCES), "pages": 1})
    code = inv.main()
    return code, json.loads((tmp_path / f"azure_asset_inventory_{SUB}.json").read_text())


def run_vulnerability_report(monkeypatch, tmp_path, patterns):
    """(exit code, the scope main() judged as evidence would hold it, the report's rows or None). The CSV carries no
    excluded list or summary, so they are read from what in_scope() handed main()."""
    _env(monkeypatch, tmp_path, rep, patterns)
    out = tmp_path / "issue-reports"
    monkeypatch.setenv("EVIDENCE_DIR", str(out))
    monkeypatch.setattr(rep, "query_all", lambda client, sub, query: {
        "rows": json.loads(json.dumps(FINDINGS)), "total_records": len(FINDINGS), "pages": 1})
    by_id = {r["id"].lower(): {"id": r["id"], "location": r["location"], "tags": r["tags"]} for r in RESOURCES}
    monkeypatch.setattr(rep, "lookup_by_ids", lambda client, ids, query, label, collector, subscription_id=None: (
        {i.lower(): by_id[i.lower()] for i in ids if i and i.lower() in by_id}, set()))
    seen: dict = {}
    in_scope = rep.in_scope

    def capture(*args):
        kept, excluded, summary = in_scope(*args)
        seen.update(excluded=excluded, summary=summary)
        return kept, excluded, summary

    monkeypatch.setattr(rep, "in_scope", capture)
    code = rep.main()
    files = sorted(out.glob("*.csv")) if out.exists() else []
    rows = list(csv.DictReader(files[0].open(newline="", encoding="utf-8"))) if files else None
    return code, {"results": {"excluded": seen.get("excluded")}, "summary": seen.get("summary")}, rows


def _excluded(evidence):
    return sorted((e["kind"], e["id"].lower(), e["pattern"]) for e in evidence["results"]["excluded"])


def test_inventory_leaves_out_a_group_and_a_region(monkeypatch, tmp_path, assert_summary_documented):
    code, evidence = run_asset_inventory(monkeypatch, tmp_path, "rg:rg-out, location:regioneast, rg:typo")
    summary = evidence["summary"]
    assert code == 0
    assert [r["unique_asset_identifier"] for r in evidence["data"]] == [VM_IN.lower()]
    assert _excluded(evidence) == [("resource", ACR_EAST.lower(), "location:regioneast"),
                                   ("resource", VM_OUT.lower(), "rg:rg-out")]
    assert (summary["excluded_resources"], summary["in_scope_resources"]) == (2, 1)
    assert summary["resource_exclusion_patterns_unmatched"] == ["rg:typo"]
    assert_summary_documented("azure/asset_inventory", summary)


def test_inventory_inclusions_keep_only_what_they_match(monkeypatch, tmp_path, assert_summary_documented):
    monkeypatch.setenv(INCLUSIONS_ENV, "rg:rg-in, rg:nowhere")
    code, evidence = run_asset_inventory(monkeypatch, tmp_path, "location:regioneast")
    summary = evidence["summary"]
    assert code == 0
    assert [r["unique_asset_identifier"] for r in evidence["data"]] == [VM_IN.lower()]
    assert sorted((e["id"].lower(), e["reason"]) for e in evidence["results"]["excluded"]) == [
        (ACR_EAST.lower(), "resource_matched"), (VM_OUT.lower(), "not_included")]
    assert (summary["excluded_resources"], summary["not_included_resources"], summary["in_scope_resources"]) == (1, 1, 1)
    assert summary["resource_inclusion_patterns_unmatched"] == ["rg:nowhere"]
    assert_summary_documented("azure/asset_inventory", summary)


def test_report_leaves_out_findings_by_their_resources_group_and_region(monkeypatch, tmp_path):
    code, evidence, rows = run_vulnerability_report(monkeypatch, tmp_path, "rg:rg-out, location:regioneast")
    assert code == 0 and [r["Asset ID"] for r in rows] == [VM_IN.lower()]
    assert _excluded(evidence) == [("finding", ACR_EAST.lower(), "location:regioneast"),
                                   ("finding", VM_OUT.lower(), "rg:rg-out")]
    assert (evidence["summary"]["excluded_findings"], evidence["summary"]["in_scope_findings"]) == (2, 1)


def test_report_inclusions_keep_only_findings_on_what_they_match(monkeypatch, tmp_path):
    monkeypatch.setenv(INCLUSIONS_ENV, "location:regionwest")
    code, evidence, rows = run_vulnerability_report(monkeypatch, tmp_path, "rg:rg-out")
    assert code == 0 and [r["Asset ID"] for r in rows] == [VM_IN.lower()]
    assert sorted((e["id"].lower(), e["reason"]) for e in evidence["results"]["excluded"]) == [
        (ACR_EAST.lower(), "not_included"), (VM_OUT.lower(), "resource_matched")]
    assert evidence["summary"]["not_included_findings"] == 1


def test_inventory_tag_patterns_use_each_records_own_tags(monkeypatch, tmp_path, assert_summary_documented):
    """The tag read fails to hold vm-out (newer than the read), so its record's own tags judge it."""
    import tag_index
    from resource_exclusions import own_tags

    held = {tag_index.key(f"/subscriptions/{SUB}"): ({}, None),
            tag_index.key(VM_IN): (own_tags({"Boundary": "FedRAMP"}), "regionwest"),
            tag_index.key(ACR_EAST): ({}, "regioneast")}
    monkeypatch.setattr(tag_index, "load_subscription", lambda subscription_id: held)
    monkeypatch.setenv(INCLUSIONS_ENV, "tag:Boundary=FedRAMP")
    code, evidence = run_asset_inventory(monkeypatch, tmp_path, "tag:owner=x")
    summary = evidence["summary"]
    assert code == 0
    assert [r["unique_asset_identifier"] for r in evidence["data"]] == [VM_IN.lower()]
    assert sorted((e["id"].lower(), e["pattern"] or e["reason"]) for e in evidence["results"]["excluded"]) == [
        (ACR_EAST.lower(), "not_included"), (VM_OUT.lower(), "tag:owner=x")]
    assert summary["scope_not_found_resources"] == 0
    assert_summary_documented("azure/asset_inventory", summary)
