"""resource_exclusions in the Azure inventory, residual, Defender assessment and Policy compliance fetchers: excluded
resources leave every count and stay listed under excluded."""

from __future__ import annotations

import importlib.util
import json
import logging
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import ModuleType
from types import SimpleNamespace as NS

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
AZURE = REPO_ROOT / "fetchers" / "azure"
sys.path.insert(0, str(AZURE / "_shared"))

from resource_exclusions import ENV, ResourceExclusions  # noqa: E402

SUB = "/subscriptions/s1"
IN_RG = f"{SUB}/resourceGroups/rg-in"
OUT_RG = f"{SUB}/resourceGroups/rg-out"
PATTERNS = "rg:rg-out, location:regioneast, rg:typo"
NEW_KEYS = {"resource_exclusion_patterns", "resource_exclusion_patterns_unmatched"}


def _load(name):
    spec = importlib.util.spec_from_file_location(f"azure_{name}_exclusions_under_test", AZURE / name / "fetcher.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


inv = _load("resource_inventory")
rr = _load("residual_resources")
da = _load("defender_assessments")
pc = _load("policy_compliance")


def _env(monkeypatch, tmp_path, module, patterns):
    monkeypatch.setattr(module, "load_dotenv", lambda: None)
    monkeypatch.setattr(module, "resolve_subscription", lambda c: {"subscription_id": "s1", "subscription_source": "env"})
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    if patterns is None:
        monkeypatch.delenv(ENV, raising=False)
    else:
        monkeypatch.setenv(ENV, patterns)


def _entries(results):
    return sorted((e["kind"], e["name"], e["pattern"]) for e in results["excluded"])


# --- resource_inventory ---

SA_IN = f"{IN_RG}/providers/Microsoft.Storage/storageAccounts/sa-in"
SA_OUT = f"{OUT_RG}/providers/Microsoft.Storage/storageAccounts/sa-out"
VM_EAST = f"{IN_RG}/providers/Microsoft.Compute/virtualMachines/vm-east"
VNET_IN = f"{IN_RG}/providers/Microsoft.Network/virtualNetworks/vnet-in"


def _resource(rid, rtype, location="regionwest"):
    return {"id": rid, "name": rid.rsplit("/", 1)[-1], "type": rtype, "location": location,
            "resourceGroup": rid.split("/")[4], "tags": {"owner": "x"}, "sku": None, "kind": "", "provisioningState": ""}


def _assessment(target, status="Unhealthy", severity="High"):
    return {"id": f"{target}/providers/Microsoft.Security/assessments/a1",
            "resourceDetails": {"Source": "Azure", "Id": target}, "status": status, "severity": severity}


def _state(target, compliance="NonCompliant"):
    return {"id": f"{target}/providers/Microsoft.PolicyInsights/policyStates/latest/1", "resourceId": target,
            "complianceState": compliance}


INVENTORY_TABLES = {
    "Resources": [_resource(SA_IN, "microsoft.storage/storageaccounts"),
                  _resource(SA_OUT, "microsoft.storage/storageaccounts"),
                  _resource(VM_EAST, "microsoft.compute/virtualmachines", "regioneast"),
                  _resource(VNET_IN, "microsoft.network/virtualnetworks")],
    # The resource group itself is outside the inventory; an excluded one leaves the outside counts too.
    "SecurityResources": [_assessment(SA_IN, "Healthy"), _assessment(SA_OUT), _assessment(VM_EAST),
                          _assessment(f"{VNET_IN}/subnets/snet-in", severity="Low"), _assessment(OUT_RG),
                          _assessment(SUB)],
    "PolicyResources": [_state(SA_IN, "Compliant"), _state(SA_OUT), _state(VM_EAST), _state(OUT_RG)],
}


def run_inventory(monkeypatch, tmp_path, patterns):
    _env(monkeypatch, tmp_path, inv, patterns)
    monkeypatch.setattr(inv, "credential", lambda: object())
    monkeypatch.setattr(inv, "resource_graph_client", lambda cred: object())
    monkeypatch.setattr(inv, "query_all", lambda client, sub, query: {
        "rows": INVENTORY_TABLES[query.split(" ", 1)[0]], "total_records": 0, "pages": 1})
    code = inv.main()
    return code, json.loads((tmp_path / "azure_resource_inventory_s1.json").read_text())


def _inventory_summary_before():
    resources = sorted((inv.resource_record(r) for r in INVENTORY_TABLES["Resources"]), key=lambda r: r["id"])
    keys = {r["id"].lower() for r in resources}
    defender = inv.tally_defender(INVENTORY_TABLES["SecurityResources"], keys, "s1")
    policy = inv.tally_policy(INVENTORY_TABLES["PolicyResources"], keys, "s1")
    return inv.summarize(inv.with_coverage(resources, defender, policy), defender, policy)


def test_inventory_without_patterns_adds_only_empty_exclusion_fields(monkeypatch, tmp_path):
    code, evidence = run_inventory(monkeypatch, tmp_path, None)
    summary = evidence["summary"]
    assert code == 0 and evidence["results"]["excluded"] == []
    expected = {"required_resources", "required_resources_missing", "required_resources_missing_ids",
                "allowed_resource_patterns", "allowed_resource_patterns_unmatched", "unexpected_resources",
                "unexpected_resources_by_type", "inventory_matches_expected"}
    new = NEW_KEYS | expected | {"excluded_resources", "in_scope_resources"}
    assert {k: v for k, v in summary.items() if k not in new} == _inventory_summary_before()
    assert summary["resource_exclusion_patterns"] == summary["resource_exclusion_patterns_unmatched"] == []
    assert (summary["excluded_resources"], summary["in_scope_resources"], summary["total_resources"]) == (0, 4, 4)


def test_inventory_summary_fields_match_the_instructions(monkeypatch, tmp_path, assert_summary_documented):
    _, evidence = run_inventory(monkeypatch, tmp_path, None)
    assert_summary_documented("azure/resource_inventory", evidence["summary"])


def test_inventory_excluded_resources_leave_every_tally_and_the_region_counts(monkeypatch, tmp_path):
    code, evidence = run_inventory(monkeypatch, tmp_path, PATTERNS)
    summary, results = evidence["summary"], evidence["results"]
    assert code == 0
    assert [r["name"] for r in results["resources"]] == ["vnet-in", "sa-in"]
    assert _entries(results) == [("resource", "sa-out", "rg:rg-out"), ("resource", "vm-east", "location:regioneast")]
    assert (summary["total_resources"], summary["in_scope_resources"], summary["excluded_resources"]) == (2, 2, 2)
    assert summary["resources_by_location"] == {"regionwest": 2} and summary["location_count"] == 1
    assert summary["resources_by_type"] == {"microsoft.network/virtualnetworks": 1,
                                            "microsoft.storage/storageaccounts": 1}
    # The subnet's assessment still counts for its in-scope VNet; the excluded group's own does not count outside.
    assert (summary["defender_assessments_total"], summary["defender_assessments_outside_inventory"]) == (3, 1)
    assert (summary["unhealthy_high_severity_assessments"],
            summary["defender_unhealthy_high_severity_outside_inventory"]) == (0, 1)
    assert summary["all_assessable_resources_assessed_by_defender"] is True
    assert (summary["policy_evaluations_total"], summary["non_compliant_policy_evaluations"],
            summary["policy_non_compliant_outside_inventory"]) == (1, 0, 0)
    assert summary["resource_exclusion_patterns_unmatched"] == ["rg:typo"]


def test_inventory_bare_pattern_fails_the_run(monkeypatch, tmp_path):
    code, evidence = run_inventory(monkeypatch, tmp_path, "rg-out")
    assert code == 1
    assert evidence["summary"]["total_resources"] == 4


def _refuse(*args):
    raise RuntimeError("sign-in failed")


def _inventory_counts(monkeypatch, tmp_path, query_all, credential=lambda: object()):
    _env(monkeypatch, tmp_path, inv, "rg:rg-out")
    monkeypatch.setattr(inv, "credential", credential)
    monkeypatch.setattr(inv, "resource_graph_client", lambda cred: object())
    monkeypatch.setattr(inv, "query_all", query_all)
    code = inv.main()
    summary = json.loads((tmp_path / "azure_resource_inventory_s1.json").read_text())["summary"]
    return code, (summary["in_scope_resources"], summary["excluded_resources"])


def test_inventory_in_scope_count_is_null_when_the_resource_list_was_not_read(monkeypatch, tmp_path):
    assert _inventory_counts(monkeypatch, tmp_path, None, credential=_refuse) == (1, (None, None))
    assert _inventory_counts(monkeypatch, tmp_path, _refuse) == (1, (None, None))


def test_inventory_in_scope_count_is_zero_when_the_resource_list_is_read_and_empty(monkeypatch, tmp_path):
    def empty(client, sub, query):
        return {"rows": [], "total_records": 0, "pages": 1}
    assert _inventory_counts(monkeypatch, tmp_path, empty) == (0, (0, 0))


# --- residual_resources ---

DISK_IN = f"{IN_RG}/providers/Microsoft.Compute/disks/disk-in"
DISK_EAST = f"{IN_RG}/providers/Microsoft.Compute/disks/disk-east"
ID_IN = f"{IN_RG}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-in"
ID_OUT = f"{OUT_RG}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-out"
ID_FIC = f"{IN_RG}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-fic"
# id-fic is attached to nothing and holds no role, but a federated credential keeps it in use.
FEDERATED = {ID_FIC: 1}
SITE = f"{IN_RG}/providers/Microsoft.Web/sites/app-in"
ROLE = f"{SUB}/providers/Microsoft.Authorization/roleDefinitions/r1"


def _row(rid, location="regionwest", **extra):
    return {"id": rid, "name": rid.rsplit("/", 1)[-1], "type": "t", "resourceGroup": rid.split("/")[4],
            "location": location, "tags": None, **extra}


def _role_assignment(scope, name, principal):
    return {"id": f"{scope}/providers/Microsoft.Authorization/roleAssignments/{name}", "principalId": principal,
            "principalType": "User", "roleDefinitionId": ROLE, "scope": scope, "createdOn": "2026-01-01T00:00:00Z"}


def _residual_rows():
    recent = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S")
    return {
        rr.ORPHAN_QUERIES["unattached_disk"]: [_row(DISK_IN), _row(DISK_EAST, "regioneast")],
        # rg-out holds no resources, so it is an empty group; it matches rg: through its own id.
        rr.RESOURCE_GROUPS_QUERY: [_row(IN_RG), _row(OUT_RG)],
        rr.OCCUPIED_GROUPS_QUERY: [{"id": "rg-in", "resources": 4}],
        rr.SLOTS_QUERY: [_row(f"{SITE}/slots/live", state="Running", lastModified=recent),
                         _row(f"{SITE}/slots/old", "regioneast", state="Stopped", lastModified=recent)],
        rr.ASSIGNMENTS_QUERY: [_role_assignment(SUB, "ra-sub", "p-gone"), _role_assignment(IN_RG, "ra-in", "p-here"),
                               _role_assignment(OUT_RG, "ra-out", "p-gone-too")],
        rr.IDENTITIES_QUERY: [_row(ID_FIC, principalId="p-id-fic"), _row(ID_IN, principalId="p-id-in"),
                              _row(ID_OUT, principalId="p-id-out", clientId="p-client")],
        # id-in is used only by a resource in the excluded group: still in use.
        rr.IDENTITY_REFERENCES_QUERY: [{"id": f"{OUT_RG}/providers/Microsoft.Web/sites/app-out",
                                        "identityId": ID_IN.lower()}],
        rr.SUBSCRIPTION_QUERY: [{"id": SUB, "tenantId": "t1"}],
    }


def _residual_fakes(monkeypatch, failing=()):
    rows = _residual_rows()
    reads: list = []

    def federated(arm, identity_id):
        reads.append(identity_id)
        if identity_id in failing:
            raise RuntimeError("403 Forbidden")
        return FEDERATED.get(identity_id, 0)

    async def principals(collector, cred, ids, home=None):
        return {"p-here"}

    monkeypatch.setattr(rr, "pinned_credential", lambda sub: object())
    monkeypatch.setattr(rr, "resource_graph_client", lambda cred: object())
    monkeypatch.setattr(rr, "query_all", lambda client, sub, query: {
        "rows": rows.get(query, []), "total_records": len(rows.get(query, [])), "pages": 1})
    monkeypatch.setattr(rr, "role_definition_names", lambda sub, cred: {})
    monkeypatch.setattr(rr, "existing_principals", principals)
    monkeypatch.setattr(rr, "arm_rest_client", lambda cred: object())
    monkeypatch.setattr(rr, "list_all", lambda *args, **kwargs: {"items": [], "pages": 1})
    monkeypatch.setattr(rr, "federated_credential_count", federated)
    monkeypatch.delenv("AZURE_STALE_SLOT_DAYS", raising=False)
    return reads


def run_residual(monkeypatch, tmp_path, patterns, failing=()):
    _env(monkeypatch, tmp_path, rr, patterns)
    reads = _residual_fakes(monkeypatch, failing)
    code = rr.main()
    return code, json.loads((tmp_path / "azure_residual_resources_s1.json").read_text()), reads


def _residual_counts(monkeypatch, tmp_path, refuse=None, rows=None, sign_in=True):
    """(exit code, (in_scope_orphaned_resources, in_scope_role_assignments)) with the query `refuse` raising."""
    _env(monkeypatch, tmp_path, rr, "rg:rg-out")
    _residual_fakes(monkeypatch)
    table = _residual_rows() if rows is None else rows

    def query_all(client, sub, query):
        if query == refuse:
            raise RuntimeError("403")
        found = table.get(query, [])
        return {"rows": found, "total_records": len(found), "pages": 1}

    monkeypatch.setattr(rr, "query_all", query_all)
    if not sign_in:
        monkeypatch.setattr(rr, "pinned_credential", _refuse)
    code = rr.main()
    summary = json.loads((tmp_path / "azure_residual_resources_s1.json").read_text())["summary"]
    return code, (summary["in_scope_orphaned_resources"], summary["in_scope_role_assignments"])


def test_residual_in_scope_counts_are_null_when_their_lists_were_not_read(monkeypatch, tmp_path):
    assert _residual_counts(monkeypatch, tmp_path, sign_in=False) == (1, (None, None))
    # Role assignments are one of the lists orphans are found from.
    assert _residual_counts(monkeypatch, tmp_path, refuse=rr.ASSIGNMENTS_QUERY) == (1, (None, None))
    assert _residual_counts(monkeypatch, tmp_path, refuse=rr.ORPHAN_QUERIES["unattached_disk"]) == (1, (None, 2))


def test_residual_in_scope_counts_are_zero_when_the_lists_are_read_and_empty(monkeypatch, tmp_path):
    assert _residual_counts(monkeypatch, tmp_path, rows={}) == (0, (0, 0))


def test_residual_without_patterns_adds_only_empty_exclusion_fields(monkeypatch, tmp_path):
    code, evidence, _ = run_residual(monkeypatch, tmp_path, None)
    summary = evidence["summary"]
    assert code == 0 and evidence["results"]["excluded"] == []
    resources, assignments, _, check, checked, _, _ = rr.collect("s1", object(), rr.Collector(logging.getLogger("t")))
    new = NEW_KEYS | {"excluded_orphaned_resources", "excluded_role_assignments", "in_scope_orphaned_resources",
                      "in_scope_role_assignments", "in_scope_managed_identities", "excluded_managed_identities"}
    assert {k: v for k, v in summary.items() if k not in new} == rr.summarize(resources, assignments, check, checked)
    assert summary["resource_exclusion_patterns"] == summary["resource_exclusion_patterns_unmatched"] == []
    assert (summary["total_orphans"], summary["identities_checked"], summary["slots_checked"]) == (7, 3, 2)
    assert (summary["excluded_orphaned_resources"], summary["excluded_role_assignments"]) == (0, 0)
    assert (summary["in_scope_orphaned_resources"], summary["in_scope_role_assignments"]) == (5, 3)


def test_residual_excludes_orphans_and_assignments_but_keeps_cross_references(monkeypatch, tmp_path):
    code, evidence, _ = run_residual(monkeypatch, tmp_path, PATTERNS)
    summary, results = evidence["summary"], evidence["results"]
    assert code == 0
    assert [r["name"] for r in results["orphaned_resources"]] == ["disk-in"]
    assert [a["id"].rsplit("/", 1)[-1] for a in results["role_assignments"]] == ["ra-sub", "ra-in"]
    assert _entries(results) == [
        ("managed_identity", "id-out", "rg:rg-out"),
        ("orphaned_resource", "disk-east", "location:regioneast"),
        ("orphaned_resource", "old", "location:regioneast"),
        ("orphaned_resource", "rg-out", "rg:rg-out"),
        ("role_assignment", "ra-out", "rg:rg-out"),
    ]
    assert summary["orphans_by_kind"] == {"deleted_principal_assignment": 1, "unattached_disk": 1}
    assert (summary["total_orphans"], summary["deleted_principal_assignments"], summary["principals_checked"]) == (
        2, 1, 2)
    assert (summary["identities_checked"], summary["slots_checked"]) == (2, 1)
    assert (summary["excluded_orphaned_resources"], summary["excluded_role_assignments"]) == (3, 1)
    assert (summary["in_scope_orphaned_resources"], summary["in_scope_role_assignments"]) == (1, 2)
    assert summary["resource_exclusion_patterns_unmatched"] == ["rg:typo"]


def test_residual_bare_pattern_fails_the_run(monkeypatch, tmp_path):
    code, evidence, _ = run_residual(monkeypatch, tmp_path, "rg-out")
    assert code == 1
    assert evidence["summary"]["total_orphans"] == 7


def test_residual_records_excluded_identities_and_in_scope_federation(monkeypatch, tmp_path):
    code, evidence, reads = run_residual(monkeypatch, tmp_path, PATTERNS)
    assert code == 0 and reads == [ID_FIC]
    results = evidence["results"]
    excluded = next(row for row in results["excluded"] if row.get("id") == ID_OUT)
    assert excluded["kind"] == "managed_identity"
    assert excluded["access_evaluation"] == "unevaluated"
    assert excluded["federated_credentials"] is None
    identity = next(row for row in results["managed_identities"] if row["id"] == ID_FIC)
    assert identity["federated_credentials"] == 1
    assert identity["access_evaluation"] == "configured_access"
    assert identity["orphan_kind"] is None


def test_residual_preserves_the_reason_when_an_identity_is_not_included(monkeypatch, tmp_path):
    monkeypatch.setenv("AZURE_RESOURCE_INCLUSIONS", "rg:rg-in")
    code, evidence, reads = run_residual(monkeypatch, tmp_path, None)
    assert code == 0 and reads == [ID_FIC]
    excluded = next(row for row in evidence["results"]["excluded"] if row.get("id") == ID_OUT)
    assert excluded["reason"] == "not_included"
    assert excluded["access_evaluation"] == "unevaluated"


def test_residual_skips_excluded_federation_and_reports_a_denied_in_scope_read(monkeypatch, tmp_path):
    code, evidence, reads = run_residual(monkeypatch, tmp_path, PATTERNS, failing={ID_OUT})
    assert code == 0 and reads == [ID_FIC]
    code, evidence, reads = run_residual(monkeypatch, tmp_path, None, failing={ID_OUT})
    assert code == 1 and ID_OUT in reads
    identity = next(row for row in evidence["results"]["managed_identities"] if row["id"] == ID_OUT)
    assert identity["access_evaluation"] == "unevaluated"
    assert identity["federated_credentials"] is None
    assert identity["orphan_kind"] is None
    assert evidence["summary"]["in_scope_orphaned_resources"] is None


@pytest.mark.parametrize("policy_rows,expected_count,expected_status,expected_code", [
    # Match exact principal IDs without regard to case. Repeated entries in the
    # same vault are one reference. The other vault uses RBAC, so ignore its policy.
    ([{"rbac_enabled": False, "access_policies": [{"objectId": "P-ID-OUT"}, {"objectId": "p-id-out"}]},
      {"rbac_enabled": True, "access_policies": [{"objectId": "p-id-out"}]}], 1, "configured_access", 0),
    ([{"rbac_enabled": False, "access_policies": [{"objectId": "p-id-out-other"}, {"objectId": "p-client"}]},
      {"rbac_enabled": True, "access_policies": [{"objectId": "p-id-out"}]}], 0, "unused", 0),
    ([{"rbac_enabled": False, "access_policies": None}], None, "unevaluated", 1),
    ([{"rbac_enabled": None, "access_policies": []}], None, "unevaluated", 1),
    (None, None, "unevaluated", 1),
])
def test_residual_vault_grants_and_unavailable_reads(
    monkeypatch, tmp_path, policy_rows, expected_count, expected_status, expected_code
):
    _env(monkeypatch, tmp_path, rr, None)
    reads = _residual_fakes(monkeypatch)
    def vaults(client, path, api_version, *, require_value_array):
        assert path == "/subscriptions/s1/providers/Microsoft.KeyVault/vaults"
        assert require_value_array
        if policy_rows is None:
            raise RuntimeError("403 Forbidden")
        return {"items": [
            {"id": f"{OUT_RG}/providers/Microsoft.KeyVault/vaults/vault-{i}",
             "properties": {"enableRbacAuthorization": row["rbac_enabled"], "accessPolicies": row["access_policies"]}}
            for i, row in enumerate(policy_rows)
        ], "pages": 2}

    monkeypatch.setattr(rr, "list_all", vaults)
    assert rr.main() == expected_code
    evidence = json.loads((tmp_path / "azure_residual_resources_s1.json").read_text())
    results = evidence["results"]
    identity = next(row for row in results["managed_identities"] if row["id"] == ID_OUT)
    assert identity["key_vault_access_policy_vaults"] == expected_count
    assert identity["access_evaluation"] == expected_status
    is_orphan = ID_OUT in {row["id"] for row in results["orphaned_resources"]}
    assert is_orphan is (expected_status == "unused")
    assert (ID_OUT in reads) is (expected_count == 0)
    assert evidence["metadata"]["partial_failure"] is bool(expected_code)
    if expected_code:
        assert evidence["summary"]["in_scope_orphaned_resources"] is None
        assert "key_vault_access_policies" not in results["sources"]
    else:
        assert results["sources"]["key_vault_access_policies"]["pages"] == 2


# --- defender_assessments ---

APP_IN = f"{IN_RG}/providers/Microsoft.Web/sites/app-in"
APP_OUT = f"{OUT_RG}/providers/Microsoft.Web/sites/app-out"


def _defender_record(resource, check, status="Unhealthy", details=None, scope=None):
    return da.project_assessment(NS(
        id=f"{scope or resource}/providers/Microsoft.Security/assessments/{check}", name=check,
        display_name=f"check {check}",
        resource_details=details or NS(source="Azure", id=resource, additional_properties={}),
        status=NS(code=status, cause=None, description=None, status_change_date=None, first_evaluation_date=None),
        metadata=None))


DEFENDER_RECORDS = [_defender_record(APP_IN, "c1"), _defender_record(f"{APP_IN}/slots/staging", "c2"),
                    _defender_record(APP_OUT, "c3"), _defender_record(SUB, "c4", "Healthy")]


def run_defender(monkeypatch, tmp_path, patterns, records=DEFENDER_RECORDS):
    _env(monkeypatch, tmp_path, da, patterns)
    monkeypatch.setattr(da, "credential", lambda: object())
    monkeypatch.setattr(da, "collect_assessments", lambda sub, cred, collector: (list(records), da.REGISTERED))
    code = da.main()
    return code, json.loads((tmp_path / "azure_defender_assessments_s1.json").read_text())


def _defender_counts(monkeypatch, tmp_path, collect, sign_in=True):
    _env(monkeypatch, tmp_path, da, "rg:rg-out")
    monkeypatch.setattr(da, "credential", (lambda: object()) if sign_in else _refuse)
    monkeypatch.setattr(da, "collect_assessments", collect)
    code = da.main()
    summary = json.loads((tmp_path / "azure_defender_assessments_s1.json").read_text())["summary"]
    return code, (summary["in_scope_assessments"], summary["excluded_assessments"])


def test_defender_in_scope_count_is_null_when_the_list_was_not_read_in_full(monkeypatch, tmp_path):
    def cut_off(sub, cred, collector):
        collector.record("security.assessments.list", RuntimeError("throttled"))
        return list(DEFENDER_RECORDS[:1]), da.UNKNOWN

    assert _defender_counts(monkeypatch, tmp_path, None, sign_in=False) == (1, (None, None))
    assert _defender_counts(monkeypatch, tmp_path, cut_off) == (1, (None, None))


def test_defender_in_scope_count_is_zero_when_the_list_is_read_and_empty_or_defender_is_off(monkeypatch, tmp_path):
    for status in (da.REGISTERED, da.NOT_REGISTERED):
        assert _defender_counts(monkeypatch, tmp_path, lambda sub, cred, collector: ([], status)) == (0, (0, 0))


def test_defender_without_patterns_adds_only_empty_exclusion_fields(monkeypatch, tmp_path):
    code, evidence = run_defender(monkeypatch, tmp_path, None)
    summary = evidence["summary"]
    assert code == 0 and evidence["results"]["excluded"] == []
    sla = {"sla_days_by_severity", "unhealthy_past_sla_by_severity", "unhealthy_past_sla_count",
           "unhealthy_days_open_unknown_count"}
    new = NEW_KEYS | {"excluded_assessments", "in_scope_assessments"} | sla
    assert {k: v for k, v in summary.items() if k not in new} == da.summarize(DEFENDER_RECORDS, da.REGISTERED)
    assert summary["resource_exclusion_patterns"] == summary["resource_exclusion_patterns_unmatched"] == []
    assert (summary["excluded_assessments"], summary["in_scope_assessments"], summary["total_assessments"]) == (0, 4, 4)


def test_defender_assessments_follow_their_resource_and_never_match_a_region(monkeypatch, tmp_path):
    code, evidence = run_defender(monkeypatch, tmp_path, PATTERNS)
    summary, results = evidence["summary"], evidence["results"]
    assert code == 0
    assert [a["name"] for a in results["assessments"]] == ["c1", "c2", "c4"]
    (entry,) = results["excluded"]
    assert (entry["kind"], entry["name"], entry["pattern"], entry["id"], entry["resource_group"]) == (
        "assessment", "check c3", "rg:rg-out", APP_OUT, "rg-out")
    assert (summary["total_assessments"], summary["unhealthy_count"], summary["healthy_percentage"]) == (3, 2, 33)
    assert (summary["excluded_assessments"], summary["in_scope_assessments"]) == (1, 3)
    assert summary["resource_exclusion_patterns_unmatched"] == ["location:regioneast", "rg:typo"]


def test_defender_id_pattern_takes_the_resource_and_its_children(monkeypatch, tmp_path):
    _, evidence = run_defender(monkeypatch, tmp_path, f"id:{APP_IN.upper()}")
    assert [a["name"] for a in evidence["results"]["assessments"]] == ["c3", "c4"]
    assert _entries(evidence["results"]) == [("assessment", "check c1", f"id:{APP_IN.upper()}"),
                                             ("assessment", "check c2", f"id:{APP_IN.upper()}")]


def test_defender_on_premises_ids_never_match(monkeypatch, tmp_path):
    records = [
        _defender_record(None, "c5", scope=SUB, details=NS(source="OnPremise", machine_name="machine-01",
                                                           additional_properties={})),
        _defender_record(None, "c6", scope=SUB, details=NS(source="OnPremise", vmuuid="vm-uuid-01",
                                                           additional_properties={})),
        _defender_record(APP_OUT, "c3"),
    ]
    assert [r["resource_id"] for r in records[:2]] == ["machine-01", "vm-uuid-01"]
    _, evidence = run_defender(monkeypatch, tmp_path, "rg:*, id:machine-01, id:*vm-uuid*", records)
    assert [a["name"] for a in evidence["results"]["assessments"]] == ["c5", "c6"]
    assert _entries(evidence["results"]) == [("assessment", "check c3", "rg:*")]
    assert evidence["summary"]["resource_exclusion_patterns_unmatched"] == ["id:machine-01", "id:*vm-uuid*"]


def test_defender_raw_pascal_case_id_is_matched(monkeypatch, tmp_path):
    # The SDK leaves .id None and parks the payload's PascalCase keys in additional_properties.
    raw = _defender_record(None, "c7", scope=SUB, details=NS(additional_properties={"Source": "Azure", "Id": APP_OUT}))
    assert raw["resource_id"] == APP_OUT
    _, evidence = run_defender(monkeypatch, tmp_path, "rg:rg-out", [raw, _defender_record(APP_IN, "c1")])
    assert [a["name"] for a in evidence["results"]["assessments"]] == ["c1"]
    (entry,) = evidence["results"]["excluded"]
    assert (entry["name"], entry["pattern"], entry["id"], entry["resource_group"]) == (
        "check c7", "rg:rg-out", APP_OUT, "rg-out")


def test_defender_bare_pattern_fails_the_run(monkeypatch, tmp_path):
    code, evidence = run_defender(monkeypatch, tmp_path, "rg-out")
    assert code == 1
    assert evidence["summary"]["total_assessments"] == 4


# --- policy_compliance ---

VM_IN = f"{IN_RG}/providers/Microsoft.Compute/virtualMachines/vm-in"
VM_OUT = f"{OUT_RG}/providers/Microsoft.Compute/virtualMachines/vm-out"
VM_EAST2 = f"{IN_RG}/providers/Microsoft.Compute/virtualMachines/vm-east"
ASSIGN_SUB = f"{SUB}/providers/Microsoft.Authorization/policyAssignments/a-sub"
ASSIGN_DENY = f"{SUB}/providers/Microsoft.Authorization/policyAssignments/a-deny"
ASSIGN_OUT = f"{OUT_RG}/providers/Microsoft.Authorization/policyAssignments/a-out"
DEF = "/providers/Microsoft.Authorization/policyDefinitions/d1"
DEF_DENY = "/providers/Microsoft.Authorization/policyDefinitions/d2"
WHEN = datetime(2026, 10, 1, tzinfo=timezone.utc)


def _results(non_compliant, policies=1):
    return NS(query_results_uri=None, non_compliant_resources=non_compliant, non_compliant_policies=policies,
              resource_details=[NS(compliance_state="NonCompliant", count=non_compliant),
                                NS(compliance_state="Compliant", count=2)],
              policy_details=[NS(compliance_state="NonCompliant", count=policies),
                              NS(compliance_state="Compliant", count=5)],
              policy_group_details=[])


def _policy_state(resource, location="regionwest", assignment=ASSIGN_SUB, definition=DEF, action="audit"):
    return NS(resource_id=resource, resource_type="t", resource_location=location, compliance_state="NonCompliant",
              policy_assignment_id=assignment, policy_assignment_name=assignment.rsplit("/", 1)[-1],
              policy_assignment_scope=None, policy_definition_id=definition,
              policy_definition_name=definition.rsplit("/", 1)[-1], policy_definition_reference_id=None,
              policy_definition_action=action, policy_set_definition_id=None, policy_set_definition_name=None,
              timestamp=WHEN)


# a-deny is a subscription-scope deny assignment whose only non-compliant resource sits in the excluded group.
POLICY_STATES = (_policy_state(VM_IN), _policy_state(VM_OUT), _policy_state(VM_EAST2, "regioneast"),
                 _policy_state(SUB, None), _policy_state(VM_OUT, assignment=ASSIGN_DENY, definition=DEF_DENY,
                                                         action="deny"))

NSG_IN = f"{IN_RG}/providers/Microsoft.Network/networkSecurityGroups/nsg-in"
ST_OUT = f"{OUT_RG}/providers/Microsoft.Storage/storageAccounts/st-out"
# Every latest (resource, policy) pair, spelled in lower case as grouped rows are: the non-compliant ones above, plus
# compliant and exempt pairs in and out of scope.
LATEST_GROUPS = (
    (VM_IN, "regionwest", ASSIGN_SUB, DEF, "noncompliant"), (VM_OUT, "regionwest", ASSIGN_SUB, DEF, "noncompliant"),
    (VM_EAST2, "regioneast", ASSIGN_SUB, DEF, "noncompliant"), (SUB, None, ASSIGN_SUB, DEF, "noncompliant"),
    (VM_OUT, "regionwest", ASSIGN_DENY, DEF_DENY, "noncompliant"),
    (VM_IN, "regionwest", ASSIGN_DENY, DEF_DENY, "compliant"), (VNET_IN, "regionwest", ASSIGN_SUB, DEF, "compliant"),
    (VNET_IN, "regionwest", ASSIGN_DENY, DEF_DENY, "exempt"), (NSG_IN, "regionwest", ASSIGN_DENY, DEF_DENY, "exempt"),
    (ST_OUT, "regionwest", ASSIGN_SUB, DEF, "compliant"),
)

HISTORY_GROUPS = ((VM_IN, "NonCompliant", "regionwest"), (VM_IN, "Compliant", "regionwest"),
                  (VM_OUT, "NonCompliant", "regionwest"), (VM_OUT, "Compliant", "regionwest"),
                  (VM_EAST2, "NonCompliant", "regioneast"))


def _group(resource, state, location, apply, n=2):
    # A grouped row carries only the grouped keys, so the region comes back only when it is grouped on.
    return NS(resource_id=resource, resource_location=location if "ResourceLocation" in apply else None,
              policy_assignment_id=ASSIGN_SUB, policy_definition_id=DEF, policy_definition_reference_id=None,
              compliance_state=state, additional_properties={"evaluations": n})


def _latest(resource, location, assignment, definition, state):
    return NS(resource_id=resource, resource_location=location, policy_assignment_id=assignment,
              policy_definition_id=definition, policy_definition_reference_id=None, compliance_state=state,
              additional_properties={})


def _task(scope, name, failed=0, total=2):
    return NS(id=f"{scope}/providers/Microsoft.PolicyInsights/remediations/{name}", name=name,
              policy_assignment_id=ASSIGN_SUB, policy_definition_reference_id=None, provisioning_state="Succeeded",
              resource_discovery_mode=None, deployment_status=NS(total_deployments=total,
                                                                 successful_deployments=total - failed,
                                                                 failed_deployments=failed),
              created_on=WHEN, last_updated_on=WHEN)


def _deployment(resource, location, status="Succeeded"):
    return NS(remediated_resource_id=resource, deployment_id=None, status=status, resource_location=location,
              error=None, created_on=WHEN, last_updated_on=WHEN)


def _policy_client(calls, refuse=(), fail=(), assignments=()):
    timeline = [NS(timestamp=datetime(2026, 10, d, tzinfo=timezone.utc), compliance_state=s)
                for d, s in ((1, "NonCompliant"), (2, "Compliant"), (3, "NonCompliant"))]

    def cut_off(rows):
        yield from rows
        raise RuntimeError("request timed out")

    def member(definition, effect, non_compliant):
        return NS(policy_definition_id=definition, policy_definition_reference_id=None, effect=effect,
                  results=_results(non_compliant))

    def summarize_for_subscription(resource, sub):
        return NS(value=[NS(results=_results(3, policies=2), policy_assignments=[
            NS(policy_assignment_id=ASSIGN_SUB, policy_set_definition_id=None, results=_results(3),
               policy_definitions=[member(DEF, "audit", 3)]),
            NS(policy_assignment_id=ASSIGN_DENY, policy_set_definition_id=None, results=_results(1),
               policy_definitions=[member(DEF_DENY, "deny", 1)]),
            NS(policy_assignment_id=ASSIGN_OUT, policy_set_definition_id=None, results=_results(1),
               policy_definitions=[]),
            *(NS(policy_assignment_id=a, policy_set_definition_id=None, results=_results(0), policy_definitions=[])
              for a in assignments)])])

    def for_subscription(resource, sub, query_options):
        apply = getattr(query_options, "apply", None) or ""
        if resource == pc.LATEST and apply:
            calls.append(("latest", apply))
            if "latest" in fail:
                raise RuntimeError("request timed out")
            groups = [] if "latest_empty" in fail else [_latest(*g) for g in LATEST_GROUPS]
            if apply.endswith("/aggregate($count as n)"):
                if "latest_count" in fail:
                    raise RuntimeError("request timed out")
                if "latest_uncounted" in fail or "latest_empty" in fail:
                    return []
                if "latest_over_cap" in fail:
                    return [NS(additional_properties={"n": pc.MAX_GROUP_ROWS + 1})]
                return [NS(additional_properties={"n": len(groups) + ("latest_short" in fail)})]
            return groups
        if apply.endswith("/aggregate($count as n)"):
            return [NS(additional_properties={"n": len(HISTORY_GROUPS)})]
        if apply:
            return [_group(*g, apply) for g in HISTORY_GROUPS]
        if resource == pc.HISTORY:
            calls.append(("timeline", query_options.filter))
            return timeline
        if getattr(query_options, "select", None):
            calls.append(("state", query_options.filter))
            if any(r.lower() in query_options.filter for r in refuse):
                raise RuntimeError("403 Forbidden")
            return []
        top = getattr(query_options, "top", None)
        calls.append(("states", top))
        if "states" in fail:
            return cut_off(POLICY_STATES[:2])
        return list(POLICY_STATES[:top] if top else POLICY_STATES)

    def for_resource(resource, resource_id, query_options):
        calls.append(("details", "/" + resource_id))
        return []

    def at_subscription(name):
        calls.append(("deployments", name))
        if "deployments" in fail:
            raise RuntimeError("403 Forbidden")
        return [_deployment(VM_EAST2, "regioneast", "Failed"), _deployment(VM_IN, "regionwest"),
                _deployment(VNET_IN, "regionwest")]

    def at_resource_group(rg, name):
        calls.append(("deployments", name))
        if name == "t-in":
            raise RuntimeError("403 Forbidden")
        return [_deployment(VM_OUT, "regionwest")]

    def tasks():
        if "tasks" in fail:
            raise RuntimeError("403 Forbidden")
        # "later_deployments" adds an in-scope task, after one with rows, whose deployment list fails.
        return [_task(SUB, "t-sub", failed=1, total=3), _task(OUT_RG, "t-out")] + (
            [_task(IN_RG, "t-in")] if "later_deployments" in fail else [])

    return NS(policy_states=NS(summarize_for_subscription=summarize_for_subscription,
                               list_query_results_for_subscription=for_subscription,
                               list_query_results_for_resource=for_resource),
              remediations=NS(list_for_subscription=tasks,
                              list_deployments_at_subscription=at_subscription,
                              list_deployments_at_resource_group=at_resource_group))


def _stub_policyinsights(monkeypatch, client):
    insights = ModuleType("azure.mgmt.policyinsights")
    insights.PolicyInsightsClient = lambda **kw: client
    models = ModuleType("azure.mgmt.policyinsights.models")
    models.QueryOptions = lambda **kw: NS(**kw)
    monkeypatch.setitem(sys.modules, "azure.mgmt.policyinsights", insights)
    monkeypatch.setitem(sys.modules, "azure.mgmt.policyinsights.models", models)


def run_policy(monkeypatch, tmp_path, patterns, refuse=(), env=None, fail=(), assignments=()):
    _env(monkeypatch, tmp_path, pc, patterns)
    calls: list = []
    _stub_policyinsights(monkeypatch, _policy_client(calls, refuse, fail, assignments))
    monkeypatch.setattr(pc, "credential", lambda: object())
    monkeypatch.setattr(pc, "provider_registration_status", lambda *a: "registered")
    for name in (pc.MAX_NON_COMPLIANT_ENV, pc.MAX_DETAIL_RESOURCES_ENV, pc.MAX_RECURRENCE_PAIRS_ENV,
                 pc.MAX_REMEDIATION_DEPLOYMENTS_ENV):
        monkeypatch.delenv(name, raising=False)
    for name, value in (env or {}).items():
        monkeypatch.setenv(name, value)
    code = pc.main()
    return code, json.loads((tmp_path / "azure_policy_compliance_s1.json").read_text()), calls


def _members(assignment):
    members = assignment["non_compliant_member_policies"]
    return None if members is None else [(m["policy_definition_name"], m["effect"], m["non_compliant_resources"])
                                         for m in members]


def test_policy_without_patterns_adds_only_empty_exclusion_fields(monkeypatch, tmp_path):
    code, evidence, calls = run_policy(monkeypatch, tmp_path, None)
    summary, results = evidence["summary"], evidence["results"]
    assert code == 0 and results["excluded"] == []
    assert summary["resource_exclusion_patterns"] == summary["resource_exclusion_patterns_unmatched"] == []
    assert "service_counts_include_excluded_resources" not in summary
    # Without patterns the service's counts stand, so the latest pairs are not read.
    assert [c for c in calls if c[0] == "latest"] == []
    assert summary["in_scope_states_status"] is None
    assert (summary["assignments_evaluated"], summary["listed_non_compliant_states"], summary["remediation_tasks"],
            summary["remediation_deployments_listed"], summary["history_non_compliant_pairs"],
            summary["recurrence_pairs_read"]) == (3, 5, 2, 4, 3, 2)
    for kind, plural, total in (("policy_assignment", "policy_assignments", 3), ("policy_state", "policy_states", 5),
                                ("remediation_task", "remediation_tasks", 2),
                                ("remediation_deployment", "remediation_deployments", 4)):
        assert (summary[f"excluded_{kind}s"], summary[f"in_scope_{plural}"]) == (0, total)
    assert sorted(c for c in calls if c[0] == "details") == [("details", VM_EAST2), ("details", VM_IN),
                                                              ("details", VM_OUT)]
    # The service's own counts pass through, and the list is capped by the service.
    assert [c for c in calls if c[0] == "states"] == [("states", pc.DEFAULT_MAX_NON_COMPLIANT + 1)]
    assert results["subscription_compliance"] == pc.project_summary_results(_results(3, policies=2))
    assert (summary["non_compliant_resources"], summary["non_compliant_policies"], summary["non_compliant_assignments"],
            summary["compliant_assignments"]) == (3, 2, 3, 0)
    assert summary["resources_by_compliance_state"] == {"Compliant": 2, "NonCompliant": 3}
    assert [_members(a) for a in results["assignment_compliance"]] == [[("d2", "deny", 1)], [("d1", "audit", 3)], []]
    assert (summary["remediation_failed_deployments"], summary["remediation_successful_deployments"]) == (1, 4)


def test_policy_records_follow_their_resource_and_tasks_their_scope(monkeypatch, tmp_path):
    code, evidence, calls = run_policy(monkeypatch, tmp_path, PATTERNS)
    summary, results = evidence["summary"], evidence["results"]
    assert code == 0
    assert [a["policy_assignment_name"] for a in results["assignment_compliance"]] == ["a-deny", "a-sub"]
    assert [s["resource_id"] for s in results["non_compliant_states"]] == [SUB, VM_IN]
    assert [t["name"] for t in results["remediation_tasks"]] == ["t-sub"]
    assert [d["remediated_resource_id"] for d in results["remediation_deployments"]] == [VM_IN, VNET_IN]
    assert _entries(results) == [
        ("policy_assignment", "a-out", "rg:rg-out"),
        ("policy_state", "d1", "location:regioneast"),
        ("policy_state", "d1", "rg:rg-out"),
        ("policy_state", "d2", "rg:rg-out"),
        ("remediation_deployment", "t-sub", "location:regioneast"),
        ("remediation_task", "t-out", "rg:rg-out"),
    ]
    # Excluded states are not read for details, nor an excluded task for its deployments.
    assert [c for c in calls if c[0] in ("details", "deployments")] == [("details", VM_IN), ("deployments", "t-sub")]
    # History pairs follow their resource's group and region: the excluded group's pair and the east one go.
    assert [r["resource_id"] for r in results["non_compliance_recurrence"]] == [VM_IN]
    assert (summary["history_non_compliant_pairs"], summary["history_persistently_non_compliant_pairs"],
            summary["max_non_compliant_episodes"]) == (1, 0, 2)
    # Only in-scope remediated resources are read for their latest state.
    assert [c for c in calls if c[0] == "state" and VM_EAST2.lower() in c[1]] == []
    assert (summary["assignments_evaluated"], summary["listed_non_compliant_states"],
            summary["listed_distinct_non_compliant_resources"], summary["remediation_tasks"],
            summary["remediation_deployments_listed"]) == (2, 2, 2, 1, 2)
    assert (summary["excluded_policy_assignments"], summary["excluded_policy_states"],
            summary["excluded_remediation_tasks"], summary["excluded_remediation_deployments"]) == (1, 3, 1, 1)
    assert (summary["in_scope_policy_assignments"], summary["in_scope_policy_states"],
            summary["in_scope_remediation_tasks"], summary["in_scope_remediation_deployments"]) == (2, 2, 1, 2)
    assert summary["resource_exclusion_patterns_unmatched"] == ["rg:typo"]


def test_policy_counts_are_recounted_over_the_in_scope_latest_pairs(monkeypatch, tmp_path):
    _, evidence, calls = run_policy(monkeypatch, tmp_path, PATTERNS)
    summary, results = evidence["summary"], evidence["results"]
    assert "service_counts_include_excluded_resources" not in summary
    assert summary["in_scope_states_status"] == "read"
    # With patterns set the service can't cap the list, which counts in-scope states only.
    assert [c for c in calls if c[0] == "states"] == [("states", None)]
    # Every latest pair is read grouped, after a count of the groups.
    assert [c[1] for c in calls if c[0] == "latest"] == [f"groupby(({pc.PAIR_GROUP_KEYS}))/aggregate($count as n)",
                                                          f"groupby(({pc.PAIR_GROUP_KEYS}))"]
    deny, sub = results["assignment_compliance"]
    # The deny assignment's only non-compliant resource is excluded, so it reads compliant.
    assert (deny["is_compliant"], deny["non_compliant_resources"], deny["non_compliant_policies"], _members(deny)) == (
        True, 0, 0, [])
    assert (sub["is_compliant"], sub["non_compliant_resources"], _members(sub)) == (False, 2, [("d1", "audit", 2)])
    # Each resource once, under its highest-ranked state; the service's states stay, at 0 when none is in scope.
    assert deny["resource_details"] == {"Compliant": 1, "NonCompliant": 0, "exempt": 2}
    assert (deny["compliant_resources"], deny["compliance_percentage"]) == (1, 100)
    assert sub["resource_details"] == {"Compliant": 1, "NonCompliant": 2}
    assert (sub["compliant_resources"], sub["compliance_percentage"]) == (1, 33)
    assert (summary["non_compliant_assignments"], summary["compliant_assignments"]) == (1, 1)
    # vm-in is compliant with a-deny but non-compliant with a-sub, so it counts once, as non-compliant.
    assert summary["resources_by_compliance_state"] == {"Compliant": 1, "NonCompliant": 2, "exempt": 1}
    assert summary["policies_by_compliance_state"] == {"Compliant": 1, "NonCompliant": 1}
    assert (summary["non_compliant_resources"], summary["non_compliant_policies"], summary["compliant_resources"],
            summary["resources_evaluated"], summary["resource_compliance_percentage"]) == (2, 1, 1, 4, 33)
    compliance = results["subscription_compliance"]
    assert (compliance["non_compliant_resources"], compliance["non_compliant_policies"]) == (2, 1)
    assert compliance["resource_details"] == summary["resources_by_compliance_state"]
    assert compliance["policy_details"] == summary["policies_by_compliance_state"]
    # The only failed deployment is on the excluded east VM.
    assert (summary["remediation_failed_deployments"], summary["remediation_successful_deployments"]) == (0, 2)
    assert summary["remediation_tasks_by_provisioning_state"] == {"Succeeded": 1}


def test_policy_pattern_matching_only_a_compliant_resource_counts_as_used(monkeypatch, tmp_path):
    _, evidence, _ = run_policy(monkeypatch, tmp_path, "id:*/storageaccounts/st-out")
    summary = evidence["summary"]
    assert summary["resource_exclusion_patterns_unmatched"] == [] and summary["excluded_policy_states"] == 0
    assert (summary["compliant_resources"], summary["non_compliant_resources"], summary["resources_evaluated"]) == (
        1, 4, 6)


def test_policy_excluded_states_do_not_use_up_the_list_limit(monkeypatch, tmp_path):
    _, evidence, _ = run_policy(monkeypatch, tmp_path, PATTERNS, env={pc.MAX_NON_COMPLIANT_ENV: "2"})
    summary = evidence["summary"]
    assert [s["resource_id"] for s in evidence["results"]["non_compliant_states"]] == [SUB, VM_IN]
    assert summary["non_compliant_states_truncated"] is False and summary["non_compliant_resources"] == 2


def test_policy_list_limits_leave_the_recount_known_but_cut_deployments_null_their_totals(monkeypatch, tmp_path):
    _, evidence, _ = run_policy(monkeypatch, tmp_path, PATTERNS, env={pc.MAX_NON_COMPLIANT_ENV: "1",
                                                                       pc.MAX_REMEDIATION_DEPLOYMENTS_ENV: "1"})
    summary, results = evidence["summary"], evidence["results"]
    assert (summary["non_compliant_states_truncated"], summary["remediation_deployments_truncated"]) == (True, True)
    # The counts come from the latest pairs, not the itemized list.
    assert (summary["non_compliant_resources"], summary["non_compliant_policies"], summary["compliant_resources"],
            summary["non_compliant_assignments"]) == (2, 1, 1, 1)
    assert [_members(a) for a in results["assignment_compliance"]] == [[], [("d1", "audit", 2)]]
    for key in ("remediation_failed_deployments", "remediation_successful_deployments"):
        assert summary[key] is None, key
    # 0 skips the list and the deployments; the totals are unknown, the recount isn't.
    _, evidence, _ = run_policy(monkeypatch, tmp_path, PATTERNS, env={pc.MAX_NON_COMPLIANT_ENV: "0",
                                                                       pc.MAX_REMEDIATION_DEPLOYMENTS_ENV: "0"})
    assert evidence["summary"]["remediation_failed_deployments"] is None
    assert evidence["summary"]["non_compliant_resources"] == 2


def test_policy_recount_survives_a_states_read_that_fails_partway(monkeypatch, tmp_path):
    code, evidence, _ = run_policy(monkeypatch, tmp_path, PATTERNS, fail=("states",))
    summary, results = evidence["summary"], evidence["results"]
    assert code == 1 and summary["non_compliant_states_truncated"] is None
    assert (summary["non_compliant_resources"], summary["non_compliant_assignments"]) == (2, 1)
    assert [a["is_compliant"] for a in results["assignment_compliance"]] == [True, False]
    assert summary["remediation_failed_deployments"] == 0


def test_policy_recounts_are_null_when_the_latest_pairs_are_not_read_in_full(monkeypatch, tmp_path):
    for fail, exit_code, status in (("latest", 1, "failed"), ("latest_short", 0, "truncated"),
                                    ("latest_over_cap", 0, "truncated"), ("latest_uncounted", 0, "uncounted"),
                                    ("latest_count", 1, "failed")):
        code, evidence, calls = run_policy(monkeypatch, tmp_path, PATTERNS, fail=(fail,))
        summary, results = evidence["summary"], evidence["results"]
        assert (code, summary["in_scope_states_status"]) == (exit_code, status), fail
        if fail == "latest_over_cap":
            # The count is over the cap, so the groups aren't read at all.
            assert len([c for c in calls if c[0] == "latest"]) == 1
        if status in ("truncated", "uncounted"):
            assert summary["resource_exclusion_patterns_unmatched"] is None, fail
        for key in ("non_compliant_resources", "non_compliant_policies", "compliant_resources", "resources_evaluated",
                    "resource_compliance_percentage", "non_compliant_assignments", "compliant_assignments"):
            assert summary[key] is None, (fail, key)
        assert summary["resources_by_compliance_state"] == {"Compliant": None, "NonCompliant": None}, fail
        assert summary["policies_by_compliance_state"] == {"Compliant": None, "NonCompliant": None}, fail
        for assignment in results["assignment_compliance"]:
            assert (assignment["is_compliant"], assignment["non_compliant_resources"],
                    assignment["compliant_resources"], assignment["non_compliant_member_policies"]) == (
                None, None, None, None), fail
            assert set(assignment["resource_details"].values()) == {None}, fail
        assert results["subscription_compliance"]["non_compliant_resources"] is None, fail
        # The itemized list and the deployment totals don't depend on that read.
        assert (summary["listed_non_compliant_states"], summary["remediation_failed_deployments"]) == (2, 0), fail


def test_policy_recount_reads_an_empty_count_with_no_groups_as_none_evaluated(monkeypatch, tmp_path):
    code, evidence, _ = run_policy(monkeypatch, tmp_path, PATTERNS, fail=("latest_empty",))
    summary = evidence["summary"]
    assert (code, summary["in_scope_states_status"]) == (0, "read")
    assert (summary["non_compliant_resources"], summary["resources_evaluated"]) == (0, 0)


def test_policy_remediation_totals_are_null_when_a_task_or_deployment_list_fails(monkeypatch, tmp_path):
    for fail in ("deployments", "tasks"):
        code, evidence, _ = run_policy(monkeypatch, tmp_path, PATTERNS, fail=(fail,))
        summary = evidence["summary"]
        assert code == 1 and summary["remediation_deployments_truncated"] is None, fail
        assert (summary["remediation_failed_deployments"], summary["remediation_successful_deployments"]) == (
            None, None), fail
        assert summary["non_compliant_resources"] == 2, fail


def test_policy_bare_pattern_fails_the_run(monkeypatch, tmp_path):
    code, evidence, _ = run_policy(monkeypatch, tmp_path, "rg-out")
    assert code == 1
    assert evidence["summary"]["listed_non_compliant_states"] == 5


def test_policy_failed_state_read_on_an_excluded_deployment_leaves_the_run_ok(monkeypatch, tmp_path):
    code, evidence, calls = run_policy(monkeypatch, tmp_path, PATTERNS, refuse=(VM_EAST2,))
    assert code == 0
    assert [c for c in calls if c[0] == "state"] == [
        ("state", f"PolicyAssignmentId eq '{ASSIGN_SUB.lower()}' and (ResourceId eq '{VM_IN.lower()}' "
                  f"or ResourceId eq '{VNET_IN.lower()}')")]
    # Without the pattern the same read fails the run.
    assert run_policy(monkeypatch, tmp_path, None, refuse=(VM_EAST2,))[0] == 1


def test_policy_deployment_limit_counts_only_in_scope_deployments(monkeypatch):
    listed, states = [], []
    by_task = {"t1": [_deployment(VM_EAST2, "regioneast"), _deployment(VM_OUT, "regionwest"),
                      _deployment(VM_IN, "regionwest")],
               "t2": [_deployment(VM_OUT, "regionwest")],
               "t3": [_deployment(VM_IN, "regionwest")]}

    def at_subscription(name):
        listed.append(name)
        return by_task[name]

    def latest(resource, sub, query_options):
        states.append(query_options.filter)
        return []

    client = NS(policy_states=NS(list_query_results_for_subscription=latest),
                remediations=NS(list_deployments_at_subscription=at_subscription))
    _stub_policyinsights(monkeypatch, client)
    tasks = [pc.project_remediation(_task(SUB, name, total=len(rows))) for name, rows in by_task.items()]
    collector = pc.Collector(logging.getLogger("t"))
    exclusions = ResourceExclusions(["rg:rg-out", "location:regioneast"])

    # Excluded rows don't use up the limit, and a later task holding only excluded ones is no truncation.
    rows, truncated, excluded = pc.collect_remediation_deployments(client, "s1", tasks[:2], 1, collector, exclusions)
    assert [d["remediated_resource_id"] for d in rows] == [VM_IN] and truncated is False
    assert [(e["name"], e["id"], e["pattern"]) for e in excluded] == [
        ("t1", VM_EAST2, "location:regioneast"), ("t1", VM_OUT, "rg:rg-out"), ("t2", VM_OUT, "rg:rg-out")]
    assert listed == ["t1", "t2"] and len(states) == 1 and VM_IN.lower() in states[0]
    assert collector.ok

    # An in-scope deployment past the limit is truncation.
    rows, truncated, _ = pc.collect_remediation_deployments(client, "s1", tasks, 1, collector, exclusions)
    assert [d["remediated_resource_id"] for d in rows] == [VM_IN] and truncated is True

    # Without patterns the limit is spent on the first row and later tasks are not listed.
    listed.clear()
    rows, truncated, excluded = pc.collect_remediation_deployments(client, "s1", tasks, 1, collector)
    assert [d["remediated_resource_id"] for d in rows] == [VM_EAST2] and truncated is True
    assert excluded == [] and listed == ["t1"]


# --- an unread list leaves the unmatched patterns null ---

def test_inventory_unmatched_patterns_are_null_when_the_inventory_was_not_read(monkeypatch, tmp_path, caplog):
    _env(monkeypatch, tmp_path, inv, PATTERNS)
    monkeypatch.setattr(inv, "credential", lambda: object())
    monkeypatch.setattr(inv, "resource_graph_client", lambda cred: object())
    monkeypatch.setattr(inv, "query_all", lambda client, sub, query: None)
    with caplog.at_level(logging.WARNING):
        inv.main()
    evidence = json.loads((tmp_path / "azure_resource_inventory_s1.json").read_text())
    assert evidence["summary"]["resource_exclusion_patterns_unmatched"] is None
    assert "matched nothing" not in caplog.text
    assert run_inventory(monkeypatch, tmp_path, PATTERNS)[1]["summary"]["resource_exclusion_patterns_unmatched"] == [
        "rg:typo"]


def _inventory_with_failed_query(monkeypatch, tmp_path, failed):
    _env(monkeypatch, tmp_path, inv, PATTERNS)
    monkeypatch.setattr(inv, "credential", lambda: object())
    monkeypatch.setattr(inv, "resource_graph_client", lambda cred: object())

    def query_all(client, sub, query):
        table = query.split(" ", 1)[0]
        if table == failed:
            raise RuntimeError("request timed out")
        return {"rows": INVENTORY_TABLES[table], "total_records": 0, "pages": 1}

    monkeypatch.setattr(inv, "query_all", query_all)
    code = inv.main()
    return code, json.loads((tmp_path / "azure_resource_inventory_s1.json").read_text())["summary"]


def test_inventory_unmatched_patterns_are_null_when_the_assessments_query_fails(monkeypatch, tmp_path):
    code, summary = _inventory_with_failed_query(monkeypatch, tmp_path, "SecurityResources")
    assert code == 1 and summary["resource_exclusion_patterns_unmatched"] is None


def test_inventory_unmatched_patterns_are_null_when_the_policy_states_query_fails(monkeypatch, tmp_path):
    code, summary = _inventory_with_failed_query(monkeypatch, tmp_path, "PolicyResources")
    assert code == 1 and summary["resource_exclusion_patterns_unmatched"] is None


def test_residual_unmatched_patterns_are_null_when_a_query_was_not_read(monkeypatch, tmp_path):
    _env(monkeypatch, tmp_path, rr, PATTERNS)
    _residual_fakes(monkeypatch)
    read = rr.query_all
    monkeypatch.setattr(rr, "query_all", lambda client, sub, query: None if query == rr.ASSIGNMENTS_QUERY
                        else read(client, sub, query))
    rr.main()
    evidence = json.loads((tmp_path / "azure_residual_resources_s1.json").read_text())
    assert evidence["summary"]["resource_exclusion_patterns_unmatched"] is None


def test_defender_unmatched_patterns_are_null_when_the_list_was_not_read(monkeypatch, tmp_path, caplog):
    _env(monkeypatch, tmp_path, da, PATTERNS)
    monkeypatch.setattr(da, "credential", lambda: object())
    monkeypatch.setattr(da, "collect_assessments", lambda sub, cred, collector: ([], da.UNKNOWN))
    with caplog.at_level(logging.WARNING):
        da.main()
    evidence = json.loads((tmp_path / "azure_defender_assessments_s1.json").read_text())
    assert evidence["summary"]["resource_exclusion_patterns_unmatched"] is None
    assert "matched nothing" not in caplog.text


def test_policy_unmatched_patterns_are_null_when_a_list_was_not_read(monkeypatch, tmp_path):
    for fail in ("deployments", "tasks"):
        evidence = run_policy(monkeypatch, tmp_path, PATTERNS, fail=(fail,))[1]
        assert evidence["summary"]["resource_exclusion_patterns_unmatched"] is None, fail


def test_policy_later_task_with_unread_deployments_leaves_them_incomplete(monkeypatch, tmp_path):
    collected = []
    collect = pc.collect_compliance
    monkeypatch.setattr(pc, "collect_compliance", lambda *a: collected.append(collect(*a)) or collected[-1])
    code, evidence, calls = run_policy(monkeypatch, tmp_path, PATTERNS, fail=("later_deployments",))
    assert [c for c in calls if c[0] == "deployments"] == [("deployments", "t-sub"), ("deployments", "t-in")]
    assert code == 1 and collected[0]["deployments_complete"] is False
    summary = evidence["summary"]
    assert (summary["remediation_failed_deployments"], summary["remediation_successful_deployments"]) == (None, None)
    assert summary["resource_exclusion_patterns_unmatched"] is None


ASSIGN_MG = "/providers/Microsoft.Management/managementGroups/mg-contoso/providers/Microsoft.Authorization/" \
            "policyAssignments/a-mg"


@pytest.mark.parametrize("inclusion", ["tag:Boundary=FedRAMP", "rg:rg-in", f"id:{VM_IN}", "location:regionwest"])
def test_policy_keeps_assignments_that_reach_an_in_scope_resource(monkeypatch, tmp_path, inclusion):
    import tag_index
    from resource_exclusions import INCLUSIONS_ENV

    held = {SUB.lower(): ({}, None), IN_RG.lower(): ({}, None), OUT_RG.lower(): ({}, None),
            VM_IN.lower(): ({"boundary": "FedRAMP"}, "regionwest"), VM_OUT.lower(): ({}, "regioneast")}

    class OnlyVmInTagged(tag_index.TagIndex):
        """Every resource in s1 is held untagged except vm-in; only vm-in sits in rg-in."""

        def tags_of(self, resource_id):
            return held.get(resource_id.lower(), ({}, None))[0] if tag_index.subscription_of(resource_id) else None

    monkeypatch.setattr(tag_index, "TagIndex", lambda: OnlyVmInTagged(lambda sub: held))
    monkeypatch.setenv(INCLUSIONS_ENV, inclusion)
    code, evidence, _ = run_policy(monkeypatch, tmp_path, None, assignments=(ASSIGN_MG,))
    assert code == 0
    kept = {a["policy_assignment_id"] for a in evidence["results"]["assignment_compliance"]}
    # The management group's and the subscription's reach the boundary; the group's holds nothing in it.
    assert kept == {ASSIGN_MG, ASSIGN_SUB, ASSIGN_DENY}
    assert [(e["kind"], e["id"], e["reason"]) for e in evidence["results"]["excluded"]
            if e["kind"] == "policy_assignment"] == [("policy_assignment", ASSIGN_OUT, "not_included")]
