"""resource_exclusions in the AKS workload, Velero, flexible server backup and zone redundancy fetchers: an excluded resource leaves every count and stays listed under excluded."""

from __future__ import annotations

import importlib.util
import json
import sys
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

import pytest
import requests

REPO_ROOT = Path(__file__).resolve().parent.parent
AZURE = REPO_ROOT / "fetchers" / "azure"
sys.path.insert(0, str(REPO_ROOT / "fetchers" / "_lib"))
sys.path.insert(0, str(AZURE / "_shared"))

from resource_exclusions import ENV  # noqa: E402


def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _fetcher(name):
    return _load(AZURE / name / "fetcher.py", f"azure_{name}_workloads_exclusions_under_test")


def _tests(name):
    return _load(REPO_ROOT / "tests" / f"test_azure_{name}.py", f"test_azure_{name}_for_workloads_exclusions")


aks, velero, flexible, zone = (_fetcher(n) for n in ("aks_workload_security", "velero_backups",
                                                    "flexible_server_backups", "zone_redundancy"))
aks_t, velero_t, flexible_t, zone_t = (_tests(n) for n in ("aks_workload_security", "velero_backups",
                                                          "flexible_server_backups", "zone_redundancy"))
azure_common = sys.modules["azure_common"]
azure_rest = sys.modules["azure_rest"]

SUB = "/subscriptions/s1"
OUT_RG = f"{SUB}/resourceGroups/rg-out"


def _setup(monkeypatch, tmp_path, patterns, cred, *unset):
    monkeypatch.setattr(azure_rest, "pinned_credential", lambda sub: cred)
    monkeypatch.setattr(azure_rest, "REPO_ROOT", tmp_path / "repo")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("AZURE_SUBSCRIPTION_ID", "s1")
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
    for env in ("AZURE_AUTHORITY_HOST", "AZURE_TENANT_ID", "AZURE_ENVIRONMENT", "AZURE_TARGET_SUBSCRIPTION_ONLY", *unset):
        monkeypatch.delenv(env, raising=False)
    if patterns is None:
        monkeypatch.delenv(ENV, raising=False)
    else:
        monkeypatch.setenv(ENV, patterns)


def _frozen(now):
    class Frozen(datetime):
        @classmethod
        def now(cls, tz=None):
            return now

    return Frozen


def _evidence(tmp_path, name):
    [path] = tmp_path.glob(f"azure_{name}_s1.json")
    return json.loads(path.read_text())


# --- AKS workload security ---

AKS_OUT = f"{OUT_RG}/providers/Microsoft.ContainerService/managedClusters/aks-out"


def run_aks(monkeypatch, tmp_path, patterns):
    _setup(monkeypatch, tmp_path, patterns, aks_t._Cred(), aks.SYSTEM_NAMESPACES_ENV)
    monkeypatch.setattr(azure_rest.time, "sleep", lambda s: None)
    api = aks_t._Api(clusters=[aks_t.raw_cluster(aks_t.CLUSTER), aks_t.raw_cluster(AKS_OUT)])
    monkeypatch.setattr(requests, "Session", lambda: api)
    return aks.main(), _evidence(tmp_path, "aks_workload_security")


def test_aks_rg_out_takes_a_cluster_out_and_reads_nothing_from_it(monkeypatch, tmp_path):
    code, evidence = run_aks(monkeypatch, tmp_path, "rg:rg-out")
    assert code == 0
    assert [(e["kind"], e["id"], e["pattern"]) for e in evidence["results"]["excluded"]] == [
        ("cluster", AKS_OUT, "rg:rg-out")]
    assert [c["name"] for c in evidence["results"]["clusters"]] == ["aks-app"]
    assert (evidence["summary"]["clusters"], evidence["summary"]["excluded_clusters"]) == (1, 1)


# --- Velero backups ---

VELERO_OUT = f"{OUT_RG}/providers/Microsoft.Storage/storageAccounts/outsa"


class _VeleroAzure(velero_t._Azure):
    """The Velero fake with a second storage account in rg-out, and every time fixed."""

    def __init__(self):
        super().__init__()
        now = velero_t.NOW
        self.blobs["backups/daily-1/velero-backup.json"] = json.dumps(
            velero_t.backup("daily-1", done_hours_ago=5, now=now)).encode()
        self.blobs["backups/old-1/velero-backup.json"] = json.dumps(
            velero_t.backup("old-1", schedule=None, expires_in_hours=-48, now=now)).encode()

    def get(self, url, params=None, headers=None, timeout=None, allow_redirects=True):
        resp = super().get(url, params, headers, timeout, allow_redirects)
        if urlparse(url).path.endswith("/providers/Microsoft.Storage/storageAccounts"):
            out = json.loads(json.dumps(resp.json()["value"][0]))
            out.update(id=VELERO_OUT, name="outsa")
            out["properties"]["primaryEndpoints"]["blob"] = "https://outsa.blob.core.windows.net/"
            return velero_t._Resp(200, {"value": [*resp.json()["value"], out]})
        return resp


def run_velero(monkeypatch, tmp_path, patterns):
    _setup(monkeypatch, tmp_path, patterns, velero_t._Cred(), velero.CONTAINERS_ENV, velero.LOCATIONS_ENV,
           velero.WINDOW_ENV, velero.GRACE_ENV, velero.INTERVAL_ENV, velero.EXPECTED_ENV, velero.RPO_ENV,
           velero.MISSED_LOOKBACK_ENV, velero.RETRY_SUFFIX_ENV, velero.VALIDATION_LABEL_ENV)
    monkeypatch.setattr(velero, "datetime", _frozen(velero_t.NOW))
    session = _VeleroAzure()
    monkeypatch.setattr("requests.Session", lambda: session)
    return velero.main(), _evidence(tmp_path, "velero_backups")


def test_velero_rg_out_takes_a_storage_account_out_and_keeps_the_other(monkeypatch, tmp_path):
    code, evidence = run_velero(monkeypatch, tmp_path, "rg:rg-out")
    assert code == 0
    assert [(e["kind"], e["id"], e["pattern"]) for e in evidence["results"]["excluded"]] == [
        ("storage_account", VELERO_OUT, "rg:rg-out")]
    assert evidence["summary"]["backups_total"] == 2
    assert (evidence["summary"]["in_scope_storage_accounts"], evidence["summary"]["excluded_storage_accounts"]) == (1, 1)


# --- Flexible server backups ---

def _in_rg_out(server):
    return json.loads(json.dumps(server).replace("/resourceGroups/rg1/", "/resourceGroups/rg-out/"))


class _FlexibleArm(flexible_t._Arm):
    """The flexible server fake with a PostgreSQL server in rg-out, and backups dated from the fixed clock."""

    def get(self, url, params=None, headers=None, timeout=None, allow_redirects=True):
        path = urlparse(url).path
        if path.endswith("/flexibleServers"):
            if "DBforPostgreSQL" in path:
                body = [flexible_t.raw_server("pg1"), _in_rg_out(flexible_t.raw_server("pg-out"))]
            else:
                body = [flexible_t.raw_server("my1", "mysql", geo="Disabled")]
            return flexible_t._Resp(200, {"value": body})
        if path.endswith("/backups"):
            now = flexible_t.NOW
            return flexible_t._Resp(200, {"value": [flexible_t.backup(4, now), flexible_t.backup(28, now)]})
        return super().get(url, params, headers, timeout, allow_redirects)


def run_flexible(monkeypatch, tmp_path, patterns):
    _setup(monkeypatch, tmp_path, patterns, flexible_t._Cred(), flexible.WINDOW_ENV, flexible.RETENTION_ENV,
           flexible.LOOKBACK_ENV)
    monkeypatch.setattr(flexible, "datetime", _frozen(flexible_t.NOW))
    session = _FlexibleArm()
    monkeypatch.setattr("requests.Session", lambda: session)
    return flexible.main(), _evidence(tmp_path, "flexible_server_backups")


def test_flexible_rg_out_takes_a_server_out_and_keeps_the_rest(monkeypatch, tmp_path):
    code, evidence = run_flexible(monkeypatch, tmp_path, "rg:rg-out")
    assert code == 0
    assert [(e["kind"], e["name"], e["pattern"]) for e in evidence["results"]["excluded"]] == [
        ("database_server", "pg-out", "rg:rg-out")]
    assert sorted(s["name"] for s in evidence["results"]["database_servers"]) == ["my1", "pg1"]
    assert (evidence["summary"]["in_scope_database_servers"], evidence["summary"]["excluded_database_servers"]) == (2, 1)


# --- Zone redundancy ---

ZONE_OUT = f"{OUT_RG}/providers/Microsoft.Compute/virtualMachines/vm-out"


def run_zone(monkeypatch, tmp_path, patterns):
    _setup(monkeypatch, tmp_path, patterns, zone_t._Cred())
    rows = [zone_t.row("Microsoft.Compute/virtualMachineScaleSets", "vmss1", zones=["1", "2", "3"],
                       sku={"capacity": 3}, rg="rg-in"),
            zone_t.row("Microsoft.Network/publicIPAddresses", "pip-zr", zones=["1", "2", "3"],
                       sku={"name": "Standard"}, rg="rg-in"),
            zone_t.row("Microsoft.Compute/virtualMachines", "vm-out", rg="rg-out"),
            zone_t.row("Microsoft.Network/publicIPAddresses", "pip-out", zones=["1"], rg="rg-out")]
    session = zone_t._Arm()
    monkeypatch.setattr("requests.Session", lambda: session)
    monkeypatch.setattr(zone, "resource_graph_client", lambda cred: object())
    monkeypatch.setattr(zone, "query_all", lambda client, sub, query: {
        "rows": [dict(r) for r in rows], "total_records": len(rows), "pages": 1})
    return zone.main(), _evidence(tmp_path, "zone_redundancy")


def test_zone_rg_out_takes_resources_out_of_every_count(monkeypatch, tmp_path):
    code, evidence = run_zone(monkeypatch, tmp_path, "rg:rg-out")
    assert code == 0
    assert sorted(e["id"] for e in evidence["results"]["excluded"]) == sorted(
        [ZONE_OUT, f"{OUT_RG}/providers/Microsoft.Network/publicIPAddresses/pip-out"])
    assert sorted(r["name"] for r in evidence["results"]["resources"]) == ["pip-zr", "vmss1"]
    assert (evidence["summary"]["resources_assessed"], evidence["summary"]["excluded_resources"]) == (2, 2)


@pytest.mark.parametrize("run", [run_aks, run_velero, run_flexible, run_zone])
def test_a_run_is_the_same_twice(run, monkeypatch, tmp_path):
    # metadata.datetime is the wall clock, so two runs either side of a second would differ.
    monkeypatch.setattr(azure_common, "current_timestamp", lambda: "2026-01-01T00:00:00Z")
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    assert run(monkeypatch, tmp_path / "a", "rg:rg-out") == run(monkeypatch, tmp_path / "b", "rg:rg-out")
