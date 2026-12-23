"""azure_asset_inventory and azure_defender_vulnerability_report: the inventory contract, the report's columns,
every page read with no cap, the all-or-nothing failure paths, and the asset-ID match between the two. No SDK or
network: a fake Resource Graph client pages the fixture rows through the real resource_graph.query_all.

Fixtures live beside each fetcher: fetchers/azure/asset_inventory/tests/resources.json and
fetchers/azure/defender_vulnerability_report/tests/open_subassessments.json (synthetic ids only).
"""

from __future__ import annotations

import csv
import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest
import yaml

from framework import inventory

REPO_ROOT = Path(__file__).resolve().parent.parent
AZURE = REPO_ROOT / "fetchers" / "azure"
sys.path.insert(0, str(AZURE / "_shared"))

import tag_index  # noqa: E402
from resource_exclusions import ResourceScope, own_tags  # noqa: E402


def _load(name):
    spec = importlib.util.spec_from_file_location(f"azure_{name}_under_test", AZURE / name / "fetcher.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


inv = _load("asset_inventory")
rep = _load("defender_vulnerability_report")

SUB = "00000000-0000-0000-0000-000000000000"
RESOURCES = json.loads((AZURE / "asset_inventory" / "tests" / "resources.json").read_text())["rows"]
FINDINGS = json.loads((AZURE / "defender_vulnerability_report" / "tests" / "open_subassessments.json").read_text())["rows"]
ACR = f"/subscriptions/{SUB}/resourcegroups/rg-app/providers/microsoft.containerregistry/registries/acrcontoso"
VM = f"/subscriptions/{SUB}/resourcegroups/rg-app/providers/microsoft.compute/virtualmachines/vm-runner"


class FakeGraph:
    """Pages rows `page_size` at a time by skip token, for the inventory (Resources) and the report (securityresources).

    fail_page raises on that page (1-based); truncate and overcount break the result the way query_all checks for.
    lookup holds Resources rows for an `id in~ (...)` lookup query, which gets the rows whose id it names, in one page.
    """

    def __init__(self, rows, page_size=1000, fail_page=None, truncate=False, overcount=False, lookup=()):
        self.rows, self.page_size = rows, page_size
        self.fail_page, self.truncate, self.overcount = fail_page, truncate, overcount
        self.lookup = lookup
        self.pages = 0

    def resources(self, request):
        self.pages += 1
        if self.pages == self.fail_page:
            raise RuntimeError("(429) TooManyRequests")
        if " id in~ (" in request.query:
            named = request.query.lower()
            data = [{"id": r["id"], "location": r["location"], "tags": r.get("tags")}
                    for r in self.lookup if f"@'{r['id'].lower()}'" in named]
            return SimpleNamespace(total_records=len(data), result_truncated="false", data=data, skip_token=None)
        start = int(request.options.skip_token or 0)
        end = start + self.page_size
        return SimpleNamespace(total_records=len(self.rows) + (1 if self.overcount else 0),
                               result_truncated="true" if self.truncate else "false",
                               data=self.rows[start:end], skip_token=str(end) if end < len(self.rows) else None)


@pytest.fixture(autouse=True)
def env(monkeypatch, tmp_path):
    models = ModuleType("azure.mgmt.resourcegraph.models")
    models.QueryRequest = lambda **kw: SimpleNamespace(**kw)
    models.QueryRequestOptions = lambda **kw: SimpleNamespace(**kw)
    monkeypatch.setitem(sys.modules, "azure.mgmt.resourcegraph.models", models)
    for module in (inv, rep):
        monkeypatch.setattr(module, "resolve_subscription",
                            lambda c: {"subscription_id": SUB, "subscription_source": "target"})
        monkeypatch.setattr(module, "credential", lambda: object())
        monkeypatch.setattr(module, "load_dotenv", lambda *a, **k: False)
    for name in ("AZURE_RESOURCE_EXCLUSIONS", "AZURE_RESOURCE_INCLUSIONS", "AZURE_VULN_REPORT_ALLOW_EMPTY",
                 "AZURE_VULN_MAX_FINDINGS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))


def status(tmp_path):
    path = tmp_path / "status.json"
    return json.loads(path.read_text()) if path.exists() else None


def run_inventory(monkeypatch, tmp_path, graph):
    monkeypatch.setattr(inv, "resource_graph_client", lambda cred: graph)
    out = tmp_path / "evidence"
    monkeypatch.setenv("EVIDENCE_DIR", str(out))
    code = inv.main()
    path = out / f"azure_asset_inventory_{SUB}.json"
    return code, json.loads(path.read_text()) if path.exists() else None


def tag_read(monkeypatch, rows=RESOURCES, fail=False):
    """The tag index's one Resource Graph read (tag_index.load_subscription) answers from rows, or fails."""
    def load(subscription_id):
        if fail:
            raise RuntimeError("(AuthorizationFailed) Resource Graph read refused")
        held = {tag_index.key(f"/subscriptions/{subscription_id}"): ({}, None)}
        held.update({tag_index.key(r["id"]): (own_tags(r.get("tags")), r.get("location")) for r in rows})
        return held

    monkeypatch.setattr(tag_index, "load_subscription", load)


def run_report(monkeypatch, tmp_path, graph):
    monkeypatch.setattr(rep, "resource_graph_client", lambda cred: graph)
    out = tmp_path / "run" / "issue-reports"
    monkeypatch.setenv("EVIDENCE_DIR", str(out))
    code = rep.main()
    path = out / f"azure_defender_vulnerability_report_{SUB}.csv"
    if not path.exists():
        return code, None
    with path.open(newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        return code, {"header": reader.fieldnames, "rows": list(reader)}


def assert_withheld(code, payload, tmp_path):
    assert code == 1
    assert payload["records_included"] is False and payload["data"] == []
    assert payload["metadata"]["partial_failure"] is True
    assert inventory.check(payload, code)["complete"] is False
    assert "records withheld" in status(tmp_path)["error"]


# --- azure_asset_inventory ----------------------------------------------------------------------------------------

def test_inventory_records_follow_the_contract(monkeypatch, tmp_path):
    code, payload = run_inventory(monkeypatch, tmp_path, FakeGraph(RESOURCES))
    assert code == 0 and status(tmp_path) is None
    verdict = inventory.check(payload, code)
    assert verdict["complete"] is True, verdict
    assert verdict["by_asset_type"]["microsoft.compute/virtualmachines"] == 1
    data = payload["data"]
    assert len(data) == len(RESOURCES) == payload["record_count"]
    assert len({frozenset(r) for r in data}) == 1, "every record must have the same keys"
    vm = next(r for r in data if r["asset_type"] == "microsoft.compute/virtualmachines")
    assert vm["unique_asset_identifier"] == VM
    assert vm["resource_id"] == RESOURCES[1]["id"]  # Azure's own casing is kept beside the key
    assert (vm["subscription_id"], vm["resource_group"], vm["tags"], vm["sku_name"], vm["kind"]) == (
        SUB, "rg-app", {}, None, None)
    sa = next(r for r in data if r["name"] == "salegacy")
    assert (sa["sku_name"], sa["sku_tier"], sa["kind"]) == ("Standard_LRS", "Standard", "StorageV2")
    assert all(r["unique_asset_identifier"] == r["resource_id"].lower() for r in data)
    assert payload["results"]["asset_id_normalization"] == "lowercase"


def test_inventory_runs_the_resource_inventory_query():
    twin = _load("resource_inventory")
    assert inv.INVENTORY_QUERY == twin.INVENTORY_QUERY


def test_inventory_reads_every_page(monkeypatch, tmp_path):
    graph = FakeGraph(RESOURCES, page_size=1)
    code, payload = run_inventory(monkeypatch, tmp_path, graph)
    assert code == 0 and graph.pages == len(RESOURCES)
    assert payload["results"]["pages_read"] == len(RESOURCES) and len(payload["data"]) == len(RESOURCES)


@pytest.mark.parametrize("graph", [
    FakeGraph(RESOURCES, page_size=1, fail_page=3),
    FakeGraph(RESOURCES, truncate=True),
    FakeGraph(RESOURCES, overcount=True),
], ids=["failed-page", "truncated", "short-count"])
def test_inventory_incomplete_collection_withholds_every_record(monkeypatch, tmp_path, graph):
    code, payload = run_inventory(monkeypatch, tmp_path, graph)
    assert_withheld(code, payload, tmp_path)
    assert payload["results"]["pages_read"] is None


def test_inventory_failed_page_reports_its_code(monkeypatch, tmp_path):
    run_inventory(monkeypatch, tmp_path, FakeGraph(RESOURCES, page_size=1, fail_page=2))
    assert status(tmp_path)["code"] == "rate_limited"


def test_inventory_row_without_id_withholds_every_record(monkeypatch, tmp_path):
    rows = RESOURCES + [{**RESOURCES[0], "id": None, "name": "ghost"}]
    code, payload = run_inventory(monkeypatch, tmp_path, FakeGraph(rows))
    assert_withheld(code, payload, tmp_path)


def test_inventory_ids_that_differ_only_in_case_are_one_resource_and_withhold(monkeypatch, tmp_path):
    rows = RESOURCES + [{**RESOURCES[0], "id": RESOURCES[0]["id"].upper()}]
    code, payload = run_inventory(monkeypatch, tmp_path, FakeGraph(rows))
    assert_withheld(code, payload, tmp_path)
    assert "more than once" in payload["metadata"]["api_failures"][0]["message"]


def test_inventory_exclusions_leave_out_a_resource_group(monkeypatch, tmp_path):
    monkeypatch.setenv("AZURE_RESOURCE_EXCLUSIONS", "rg:RG-LEGACY")
    code, payload = run_inventory(monkeypatch, tmp_path, FakeGraph(RESOURCES))
    assert code == 0
    assert "salegacy" not in {r["name"] for r in payload["data"]}
    assert [e["name"] for e in payload["results"]["excluded"]] == ["salegacy"]
    assert (payload["summary"]["excluded_resources"], payload["summary"]["in_scope_resources"]) == (1, 3)


def test_inventory_invalid_exclusion_fails_before_any_query(monkeypatch, tmp_path):
    monkeypatch.setenv("AZURE_RESOURCE_EXCLUSIONS", "legacy")
    graph = FakeGraph(RESOURCES)
    code, payload = run_inventory(monkeypatch, tmp_path, graph)
    assert_withheld(code, payload, tmp_path)
    assert graph.pages == 0
    assert status(tmp_path)["code"] == "bad_config"


# --- azure_defender_vulnerability_report --------------------------------------------------------------------------

def test_report_columns_and_rows(monkeypatch, tmp_path):
    code, report = run_report(monkeypatch, tmp_path, FakeGraph(FINDINGS))
    assert code == 0 and status(tmp_path) is None
    assert report["header"] == list(rep.COLUMNS)
    rows = report["rows"]
    assert len(rows) == len(FINDINGS)
    assert len({r["ID"] for r in rows}) == len(rows)
    assert all(r["ID"] == r["ID"].lower() and r["Asset ID"] == r["Asset ID"].lower() for r in rows)
    assert all(r["ID"].startswith(r["Asset ID"] + "/providers/microsoft.security/assessments/") for r in rows)
    # The same CVE on two images in one registry, and on a machine: three rows, two assets.
    cve = [r for r in rows if r["CVE ID"] == "CVE-2026-10001"]
    assert sorted(r["Image Digest"][:8] for r in cve) == ["", "sha256:a", "sha256:b"]
    assert {r["Asset ID"] for r in cve} == {ACR, VM}
    vm = next(r for r in rows if r["Asset ID"] == VM)
    assert (vm["Subscription ID"], vm["Resource Group"], vm["Resource Name"], vm["Finding Kind"]) == (
        SUB, "rg-app", "vm-runner", "server")
    assert (vm["Severity"], vm["Status"], vm["CVSS"], vm["Exploit Steps Published"]) == (
        "Critical", "Unhealthy", "9.8", "true")
    image = next(r for r in rows if r["Repository"] == "app/api")
    assert (image["Fix Available"], image["Fixed Version"], image["Package"], image["Finding Kind"]) == (
        "true", "3.0.15", "openssl", "container_image")
    qid = next(r for r in rows if r["Vulnerability ID"] == "376012")
    assert (qid["CVE ID"], qid["CVSS"], qid["Fix Available"], qid["Published At"]) == ("", "", "false", "")


def test_report_has_no_cap_and_reads_every_page(monkeypatch, tmp_path):
    monkeypatch.setenv("AZURE_VULN_MAX_FINDINGS", "1")  # the evidence fetcher's cap; the report ignores it
    graph = FakeGraph(FINDINGS, page_size=1)
    code, report = run_report(monkeypatch, tmp_path, graph)
    assert code == 0 and graph.pages == len(FINDINGS)
    assert len(report["rows"]) == len(FINDINGS)


@pytest.mark.parametrize("graph", [
    FakeGraph(FINDINGS, page_size=1, fail_page=2),
    FakeGraph(FINDINGS, truncate=True),
    FakeGraph(FINDINGS, overcount=True),
], ids=["failed-page", "truncated", "short-count"])
def test_report_incomplete_collection_writes_nothing(monkeypatch, tmp_path, graph):
    code, report = run_report(monkeypatch, tmp_path, graph)
    assert code == 1 and report is None
    assert "no issue report written" in status(tmp_path)["error"]
    assert not list(tmp_path.rglob("*.csv"))
    assert not list(tmp_path.rglob(".*.tmp"))


def test_report_repeated_finding_id_writes_nothing(monkeypatch, tmp_path):
    rows = FINDINGS + [{**FINDINGS[0], "id": FINDINGS[0]["id"].upper()}]
    code, report = run_report(monkeypatch, tmp_path, FakeGraph(rows))
    assert code == 1 and report is None
    assert "more than once" in status(tmp_path)["error"]


def test_report_zero_findings_fails_unless_allowed(monkeypatch, tmp_path):
    code, report = run_report(monkeypatch, tmp_path, FakeGraph([]))
    assert code == 1 and report is None
    assert status(tmp_path)["code"] == "bad_config"
    (tmp_path / "status.json").unlink()
    monkeypatch.setenv("AZURE_VULN_REPORT_ALLOW_EMPTY", "true")
    code, report = run_report(monkeypatch, tmp_path, FakeGraph([]))
    assert code == 0 and report == {"header": list(rep.COLUMNS), "rows": []}


def test_report_invalid_allow_empty_is_bad_config(monkeypatch, tmp_path):
    monkeypatch.setenv("AZURE_VULN_REPORT_ALLOW_EMPTY", "yes")
    graph = FakeGraph(FINDINGS)
    code, report = run_report(monkeypatch, tmp_path, graph)
    assert code == 1 and report is None and graph.pages == 0
    assert status(tmp_path)["code"] == "bad_config"


def test_report_formula_cells_are_quoted(monkeypatch, tmp_path):
    _, report = run_report(monkeypatch, tmp_path, FakeGraph(FINDINGS))
    vm = next(r for r in report["rows"] if r["Asset ID"] == VM)
    assert vm["Title"].startswith("'=HYPERLINK")
    assert vm["Package"] == "'@example/agent"
    assert rep.cell("  -1") == "'  -1" and rep.cell(None) == "" and rep.cell(False) == "false"


def test_report_exclusions_leave_out_findings_under_the_resource(monkeypatch, tmp_path):
    monkeypatch.setenv("AZURE_RESOURCE_EXCLUSIONS", "id:*/registries/ACRCONTOSO")
    code, report = run_report(monkeypatch, tmp_path, FakeGraph(FINDINGS))
    assert code == 0
    assert ACR not in {r["Asset ID"] for r in report["rows"]} and len(report["rows"]) == 2


def test_report_failed_location_lookup_writes_nothing(monkeypatch, tmp_path):
    """With exclusions set, page 2 is the lookup of each finding's resource location; its failure fails the run."""
    monkeypatch.setenv("AZURE_RESOURCE_EXCLUSIONS", "location:eastus")
    code, report = run_report(monkeypatch, tmp_path, FakeGraph(FINDINGS, fail_page=2, lookup=RESOURCES))
    assert code == 1 and report is None
    assert "no issue report written" in status(tmp_path)["error"]


def test_report_runs_the_evidence_fetchers_findings_query():
    twin = _load("defender_vulnerability_findings")
    assert rep.FINDINGS_QUERY == twin.findings_query()


def test_report_declares_its_asset_id_column():
    spec = yaml.safe_load((AZURE / "defender_vulnerability_report" / "fetcher.yaml").read_text())
    inventory_spec = yaml.safe_load((AZURE / "asset_inventory" / "fetcher.yaml").read_text())
    assert spec["pipeline"]["asset_id_field"] == rep.ASSET_ID_COLUMN
    assert rep.ASSET_ID_COLUMN in rep.COLUMNS
    assert spec["pipeline"]["id_scheme"] == inventory_spec["pipeline"]["id_scheme"] == "azure-resource-id"


# --- the pair -----------------------------------------------------------------------------------------------------

def test_every_report_asset_id_is_an_inventory_id(monkeypatch, tmp_path):
    """Defender's casing differs from Resource Graph's in the fixtures; both sides lowercase, so every row links."""
    assert any(r["parentId"] != r["parentId"].lower() for r in FINDINGS)
    assert all(r["id"] != r["id"].lower() for r in RESOURCES[:2])
    _, payload = run_inventory(monkeypatch, tmp_path, FakeGraph(RESOURCES))
    _, report = run_report(monkeypatch, tmp_path, FakeGraph(FINDINGS))
    inventory_ids = {r["unique_asset_identifier"] for r in payload["data"]}
    assert {r["Asset ID"] for r in report["rows"]} <= inventory_ids


def test_a_location_exclusion_leaves_the_same_resources_out_of_both(monkeypatch, tmp_path):
    """A finding has no region, so the report matches location: against the region of the resource it is on."""
    monkeypatch.setenv("AZURE_RESOURCE_EXCLUSIONS", "location:eastus")
    inv_code, payload = run_inventory(monkeypatch, tmp_path, FakeGraph(RESOURCES))
    rep_code, report = run_report(monkeypatch, tmp_path, FakeGraph(FINDINGS, lookup=RESOURCES))
    assert inv_code == rep_code == 0
    excluded = {e["id"].lower() for e in payload["results"]["excluded"]}
    assert {ACR, VM} <= excluded
    reported = {r["Asset ID"] for r in report["rows"]}
    assert reported == {rep.arm_id_key(f["parentId"]) for f in FINDINGS} - excluded
    assert reported and reported <= {r["unique_asset_identifier"] for r in payload["data"]}


HOST = f"/subscriptions/{SUB}/resourcegroups/rg-onprem/providers/microsoft.hybridcompute/machines/host-01"
SA_LEGACY = f"/subscriptions/{SUB}/resourcegroups/rg-legacy/providers/microsoft.storage/storageaccounts/salegacy"


@pytest.mark.parametrize("exclusions, inclusions, left_out", [
    (None, "location:eastus", {HOST}),  # a finding has no region: the report reads its resource's
    (None, "rg:rg-app", {HOST}),
    ("tag:env=prod", None, {ACR}),  # only acrContoso carries env=prod
    (None, "tag:ENV=Prod", {VM, HOST}),  # names and values compare without case
    (None, "tag:env", {VM, HOST}),  # vm-Runner has no tags (null) and host-01 has none ({})
    ("id:*/registries/acrcontoso", "location:eastus", {ACR, HOST}),  # an exclusion still wins over an inclusion
    ("tag:owner", "tag:env=prod, rg:rg-onprem, location:eastus2", {VM}),
], ids=["location-inclusion", "rg-inclusion", "tag-exclusion", "tag-inclusion", "tag-name-inclusion",
        "exclusion-and-inclusion", "tag-exclusion-and-inclusions"])
def test_inclusions_and_tags_leave_the_same_resources_out_of_both(monkeypatch, tmp_path, exclusions, inclusions,
                                                                  left_out):
    """resource_exclusions and resource_inclusions, tag: patterns included, judge a finding by the resource it is on,
    so the report's Asset IDs stay inventory ids and every resource the inventory leaves out leaves the report."""
    for name, value in (("AZURE_RESOURCE_EXCLUSIONS", exclusions), ("AZURE_RESOURCE_INCLUSIONS", inclusions)):
        if value:
            monkeypatch.setenv(name, value)
    tag_read(monkeypatch)
    inv_code, payload = run_inventory(monkeypatch, tmp_path, FakeGraph(RESOURCES))
    rep_code, report = run_report(monkeypatch, tmp_path, FakeGraph(FINDINGS, lookup=RESOURCES))
    assert inv_code == rep_code == 0
    inventory_ids = {r["unique_asset_identifier"] for r in payload["data"]}
    excluded = {e["id"].lower() for e in payload["results"]["excluded"]}
    assert left_out <= excluded and not left_out & inventory_ids
    reported = {r["Asset ID"] for r in report["rows"]}
    assert reported == {rep.arm_id_key(f["parentId"]) for f in FINDINGS} - excluded
    assert reported and reported <= inventory_ids


def test_a_resource_newer_than_the_tag_read_is_judged_by_the_same_tags_in_both(monkeypatch, tmp_path):
    """The report's tag read does not hold acrContoso, so it falls back to the same Resources row's tags from its
    lookup; the inventory judges the registry by its own row, and both leave it out."""
    monkeypatch.setenv("AZURE_RESOURCE_EXCLUSIONS", "tag:env=prod")
    tag_read(monkeypatch, rows=[r for r in RESOURCES if "acrContoso" not in r["id"]])
    inv_code, payload = run_inventory(monkeypatch, tmp_path, FakeGraph(RESOURCES))
    rep_code, report = run_report(monkeypatch, tmp_path, FakeGraph(FINDINGS, lookup=RESOURCES))
    assert inv_code == rep_code == 0
    assert [e["id"].lower() for e in payload["results"]["excluded"]] == [ACR]
    assert ACR not in {r["Asset ID"] for r in report["rows"]} and len(report["rows"]) == 2


def test_report_scope_counts_follow_the_inventory(monkeypatch, tmp_path):
    """The report's own scope summary (it writes none) counts a finding left out by resource, as the inventory does."""
    monkeypatch.setenv("AZURE_RESOURCE_INCLUSIONS", "tag:env=prod, tag:nowhere")
    tag_read(monkeypatch)
    seen = {}
    in_scope = rep.in_scope

    def capture(*args):
        seen["kept"], seen["excluded"], seen["summary"] = in_scope(*args)
        return seen["kept"], seen["excluded"], seen["summary"]

    monkeypatch.setattr(rep, "in_scope", capture)
    assert run_report(monkeypatch, tmp_path, FakeGraph(FINDINGS, lookup=RESOURCES))[0] == 0
    summary = seen["summary"]
    assert (summary["in_scope_findings"], summary["not_included_findings"], summary["excluded_findings"]) == (2, 2, 0)
    assert summary["resource_inclusion_patterns_unmatched"] == ["tag:nowhere"]
    assert sorted({(e["id"].lower(), e["reason"]) for e in seen["excluded"]}) == [
        (VM, "not_included"), (HOST, "not_included")]


@pytest.mark.parametrize("variable, pattern", [
    ("AZURE_RESOURCE_INCLUSIONS", "tag:env=prod"),
    ("AZURE_RESOURCE_EXCLUSIONS", "tag:env=prod"),
])
def test_a_failed_tag_read_writes_no_report_and_the_inventory_needs_none(monkeypatch, tmp_path, variable, pattern):
    """The report reads tags apart from its findings, so a failed tag read fails it; the inventory judges each resource
    by the tags in its own row and makes no tag read."""
    monkeypatch.setenv(variable, pattern)
    tag_read(monkeypatch, fail=True)
    code, report = run_report(monkeypatch, tmp_path, FakeGraph(FINDINGS, lookup=RESOURCES))
    assert code == 1 and report is None
    assert not list(tmp_path.rglob("*.csv"))
    assert "Resource Graph read refused" in status(tmp_path)["error"]
    (tmp_path / "status.json").unlink()
    code, payload = run_inventory(monkeypatch, tmp_path, FakeGraph(RESOURCES))
    assert code == 0 and payload["records_included"] is True
    left_out = sorted(e["id"].lower() for e in payload["results"]["excluded"])
    assert left_out == ([ACR] if variable == "AZURE_RESOURCE_EXCLUSIONS" else sorted([VM, HOST, SA_LEGACY]))


def test_report_a_finding_without_a_resource_under_a_tag_pattern_writes_nothing(monkeypatch, tmp_path):
    """No resource id: no tag can judge it, so it is of unknown scope and the run fails rather than drop it."""
    monkeypatch.setenv("AZURE_RESOURCE_EXCLUSIONS", "tag:env=prod")
    tag_read(monkeypatch)
    rows = FINDINGS + [{**FINDINGS[0], "id": FINDINGS[0]["id"] + "x", "parentId": None}]
    code, report = run_report(monkeypatch, tmp_path, FakeGraph(rows, lookup=RESOURCES))
    assert code == 1 and report is None
    assert "no issue report written" in status(tmp_path)["error"]


# --- azure_asset_inventory: the tag index is seeded with the inventory's own rows ------------------------------------

RG_APP = f"/subscriptions/{SUB}/resourceGroups/RG-App"
SQL = f"{RG_APP}/providers/Microsoft.Sql/servers/sql-Contoso"


def _row(rid, location="eastus", tags=None):
    parts = rid.split("/")
    return {"id": rid, "name": parts[-1], "type": "/".join([parts[6]] + parts[7::2]).lower(), "location": location,
            "resourceGroup": parts[4].lower(), "tags": tags, "sku": None, "kind": "", "provisioningState": "Succeeded"}


# Beside the fixture: a server and its database (a child with its own, empty, tags), a rule shaped like a record on
# its group, and a resource with no region.
CHILDREN = [
    _row(SQL, tags={"env": "prod", "owner": "data"}),
    _row(f"{SQL}/databases/db-1"),
    _row(f"{RG_APP}/providers/microsoft.alertsManagement/smartDetectorAlertRules/failure-anomalies", "global",
         {"env": "prod"}),
    _row(f"/subscriptions/{SUB}/resourceGroups/rg-legacy/providers/Microsoft.Network/dnszones/contoso.example", "",
         {"owner": "platform"}),
]
ROWS = sorted(RESOURCES + CHILDREN, key=lambda r: r["id"].lower())
# What the index's own read adds: the subscription and its groups, whose tags never pass down.
CONTAINERS = [
    {"id": f"/subscriptions/{SUB}", "tags": None, "location": None},
    {"id": RG_APP, "tags": {"env": "prod", "owner": "app"}, "location": "eastus"},
    {"id": f"/subscriptions/{SUB}/resourceGroups/rg-onprem", "tags": {}, "location": "westus2"},
    {"id": f"/subscriptions/{SUB}/resourceGroups/rg-legacy", "tags": {"env": "prod"}, "location": "eastus2"},
]


class IndexedGraph(FakeGraph):
    """FakeGraph that also answers the tag index's own query (Resources | union ResourceContainers, ids lowercased),
    recording every query sent; fail_index fails that query."""

    def __init__(self, rows, fail_index=False):
        super().__init__(rows)
        self.index_rows = sorted(({"id": r["id"].lower(), "tags": r["tags"], "location": r["location"]}
                                  for r in rows + CONTAINERS), key=lambda r: r["id"])
        self.fail_index = fail_index
        self.queries = []

    def resources(self, request):
        self.queries.append(request.query)
        if request.query != tag_index.QUERY:
            return super().resources(request)
        if self.fail_index:
            raise RuntimeError("(429) TooManyRequests")
        return SimpleNamespace(total_records=len(self.index_rows), result_truncated="false", data=self.index_rows,
                               skip_token=None)


SCOPES = [
    ("tag:env=prod", None),
    (None, "tag:ENV=Prod"),
    (None, "tag:owner"),
    ("tag:owner", "tag:env=prod, rg:rg-onprem, location:eastus2"),
    ("rg:rg-legacy", "tag:env=prod, id:*/servers/*"),
    ("id:*/servers/sql-contoso", "tag:env"),
    (None, "location:eastus"),
    (None, "location:global"),
    (None, "rg:rg-app"),
    ("location:westus2", None),
]


@pytest.fixture
def scoped(monkeypatch, tmp_path):
    """run(exclusions, inclusions, seeded): (exit code, evidence, queries sent) for this fetcher, or with seeded=False
    for it as it ran before, its tag index making its own read."""
    def run(exclusions, inclusions, seeded, fail_index=False):
        graph = IndexedGraph(ROWS, fail_index)
        out = tmp_path / f"{'seeded' if seeded else 'read'}-{len(list(tmp_path.iterdir()))}"
        out.mkdir()
        with monkeypatch.context() as m:
            for name, value in (("AZURE_RESOURCE_EXCLUSIONS", exclusions), ("AZURE_RESOURCE_INCLUSIONS", inclusions)):
                if value:
                    m.setenv(name, value)
            m.setattr(tag_index, "_clients", [graph])
            if not seeded:
                m.setattr(ResourceScope, "seed_tag_index", lambda self, subscription_id, rows: None)
            code, payload = run_inventory(m, out, graph)
        return code, payload, graph.queries
    return run


def test_a_tag_pattern_run_makes_one_resource_graph_read(scoped):
    code, _, queries = scoped("tag:env=prod", "tag:owner, location:eastus", seeded=True)
    assert code == 0 and queries == [inv.INVENTORY_QUERY]
    code, _, queries = scoped("tag:env=prod", "tag:owner, location:eastus", seeded=False)
    assert code == 0 and queries == [inv.INVENTORY_QUERY, tag_index.QUERY]  # before: a second read


@pytest.mark.parametrize("exclusions, inclusions", SCOPES)
def test_scope_results_are_the_same_as_with_the_indexs_own_read(scoped, exclusions, inclusions):
    """Excluded, included, not_included, scope_unknown and scope_not_found_resources, children and groups included."""
    code, before, _ = scoped(exclusions, inclusions, seeded=False)
    seeded_code, after, queries = scoped(exclusions, inclusions, seeded=True)
    assert seeded_code == code == 0 and queries == [inv.INVENTORY_QUERY]
    assert after["data"] == before["data"]
    assert after["results"]["excluded"] == before["results"]["excluded"]
    assert after["summary"] == before["summary"]


@pytest.mark.parametrize("exclusions, inclusions", [s for s in SCOPES if "tag:" in f"{s}"])
def test_a_tag_pattern_run_succeeds_where_the_second_read_failed(scoped, exclusions, inclusions):
    code, payload, _ = scoped(exclusions, inclusions, seeded=False, fail_index=True)
    assert code == 1 and payload is None  # before: the failed second read failed the run
    _, expected, _ = scoped(exclusions, inclusions, seeded=False)
    code, payload, queries = scoped(exclusions, inclusions, seeded=True, fail_index=True)
    assert code == 0 and queries == [inv.INVENTORY_QUERY]
    assert payload["data"] == expected["data"] and payload["summary"] == expected["summary"]
    assert payload["results"]["excluded"] == expected["results"]["excluded"]
    summary = payload["summary"]
    assert summary["excluded_resources"] + summary["in_scope_resources"] + (
        summary.get("not_included_resources") or 0) == len(ROWS)
