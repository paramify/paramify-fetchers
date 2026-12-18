"""resource_exclusions in the Defender vulnerability, service availability and service health advisories fetchers:
what rg:rg-out matches is listed under excluded and out of every count. Synthetic payloads, no network."""

from __future__ import annotations

import importlib.util
import json
import sys
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

REPO_ROOT = Path(__file__).resolve().parent.parent
AZURE = REPO_ROOT / "fetchers" / "azure"
sys.path.insert(0, str(REPO_ROOT / "fetchers" / "_lib"))
sys.path.insert(0, str(AZURE / "_shared"))

from resource_exclusions import ENV  # noqa: E402


def _load(name):
    path = Path(__file__).parent / f"test_azure_{name}.py"
    spec = importlib.util.spec_from_file_location(f"azure_{name}_for_health_exclusions", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


dvf_tests = _load("defender_vulnerability_findings")
sa_tests = _load("service_availability")
sh_tests = _load("service_health_advisories")
dvf, sa, sh = dvf_tests.dvf, sa_tests.sa, sh_tests.sh
azure_rest = sys.modules["azure_rest"]
azure_common = sys.modules["azure_common"]


def _env(monkeypatch, tmp_path, patterns, *clear):
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
    for name in clear:
        monkeypatch.delenv(name, raising=False)
    if patterns is None:
        monkeypatch.delenv(ENV, raising=False)
    else:
        monkeypatch.setenv(ENV, patterns)


def _arm(monkeypatch, tmp_path, client):
    monkeypatch.setattr(azure_rest, "AzureRestClient", lambda cred, session=None: client)
    monkeypatch.setattr(azure_rest, "pinned_credential", lambda sub: object())
    monkeypatch.setattr(azure_rest, "REPO_ROOT", tmp_path / "repo")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("AZURE_SUBSCRIPTION_ID", "s1")


def _read(tmp_path, fetcher, sub):
    [path] = tmp_path.glob(f"{fetcher}_{sub}.json")
    return json.loads(path.read_text())


def _out(evidence):
    return sorted((e["kind"], (e.get("id") or "").lower()) for e in evidence["results"]["excluded"]
                  if e.get("pattern") == "rg:rg-out")


# --- Defender vulnerability findings ---

SUB = dvf_tests.SUB
REG_OUT = f"/subscriptions/{SUB}/resourcegroups/rg-out/providers/microsoft.containerregistry/registries/acrout"
VM_OUT = f"/subscriptions/{SUB}/resourcegroups/rg-out/providers/microsoft.compute/virtualmachines/vm-out"


IMAGES = [*dvf_tests.IMAGES, {**dvf_tests.IMAGES[0], "id": "acrout.azurecr.io/app/api@" + dvf_tests.DIGEST_B,
                              "registry": "acrout.azurecr.io", "resources": [REG_OUT]}]
SERVERS = [*dvf_tests.SERVERS, {**dvf_tests.SERVERS[0], "id": "servervulnerability|" + VM_OUT, "parentId": VM_OUT}]
FINDINGS = [*dvf_tests.FINDINGS, {**dvf_tests.FINDINGS[3], "id": "f-server-out", "resourceId": VM_OUT,
                                  "parentId": VM_OUT}]


def run_defender(monkeypatch, tmp_path, patterns):
    monkeypatch.setattr(dvf_tests, "IMAGES", IMAGES)
    monkeypatch.setattr(dvf_tests, "SERVERS", SERVERS)
    monkeypatch.setattr(dvf_tests, "FINDINGS", FINDINGS)
    graph = dvf_tests.FakeGraph()

    class FrozenDatetime(datetime):
        @classmethod
        def now(cls, tz=None):
            return dvf_tests.NOW

    monkeypatch.setattr(dvf, "datetime", FrozenDatetime)
    monkeypatch.setattr(dvf, "resource_graph_client", lambda cred: object())
    monkeypatch.setattr(dvf, "query_all", lambda client, sub, query: graph.answer(query))
    monkeypatch.setattr(dvf, "resolve_subscription", lambda c: {"subscription_id": SUB, "subscription_source": "env"})
    monkeypatch.setattr(dvf, "credential", lambda: object())
    monkeypatch.setattr(dvf, "load_dotenv", lambda *a, **k: False)
    _env(monkeypatch, tmp_path, patterns, "AZURE_VULN_MAX_FINDINGS")
    code = dvf.main()
    return code, _read(tmp_path, "azure_defender_vulnerability_findings", SUB), graph


def test_rg_out_takes_out_defender_images_servers_and_findings(monkeypatch, tmp_path):
    code, evidence, _ = run_defender(monkeypatch, tmp_path, "rg:rg-out")
    assert code == 0
    assert _out(evidence) == [("finding", VM_OUT), ("image", REG_OUT), ("server", VM_OUT)]
    assert [i["resource_ids"] for i in evidence["results"]["images"]] == [[dvf_tests.REG_ID]] * 2
    assert {f["id"] for f in evidence["results"]["open_findings"]} == {
        "f-high-old", "f-critical", "f-high-new", "f-server"}


# --- Service availability ---

def run_availability(monkeypatch, tmp_path, patterns):
    client = sa_tests.FakeArm()
    _arm(monkeypatch, tmp_path, client)
    monkeypatch.setattr(sa, "utc_now", lambda: sa_tests.NOW)
    _env(monkeypatch, tmp_path, patterns, sa.LOOKBACK_ENV, sa.RTO_ENV, "AZURE_AUTHORITY_HOST", "AZURE_TENANT_ID")
    code = sa.main()
    return code, _read(tmp_path, "azure_service_availability", "s1"), client


def test_rg_out_takes_out_an_app_and_reads_nothing_of_it(monkeypatch, tmp_path):
    code, evidence, client = run_availability(monkeypatch, tmp_path, "rg:rg-out")
    assert code == 0
    assert _out(evidence) == [("app", sa_tests.WEB_OUT.lower())]
    assert sa_tests.WEB_OUT not in {r["id"] for r in evidence["results"]["resources"]}
    assert not any(c.startswith(sa_tests.WEB_OUT) for c in client.calls)


# --- Service health advisories ---

APP_OUT = "/subscriptions/s1/resourceGroups/rg-out/providers/Microsoft.Web/sites/app-out"


def run_advisories(monkeypatch, tmp_path, patterns):
    health = sh_tests._Health([sh_tests.raw_event("HA-1"), sh_tests.raw_event("HA-2")])
    impacted = [sh_tests.graph_resource("HA-1"), sh_tests.graph_resource("HA-1", APP_OUT),
                sh_tests.graph_resource("HA-2", APP_OUT)]
    monkeypatch.setattr(sh, "graph_rows", lambda cred, sub, query: [] if query == sh.EVENTS_QUERY else impacted)
    monkeypatch.setattr(sh, "provider_registration_status", lambda *a: azure_common.REGISTERED)
    monkeypatch.setattr(sh, "datetime", SimpleNamespace(now=lambda tz=None: sh_tests.NOW))
    _arm(monkeypatch, tmp_path, health)
    _env(monkeypatch, tmp_path, patterns, sh.LOOKBACK_ENV, "AZURE_AUTHORITY_HOST", "AZURE_TENANT_ID")
    code = sh.main()
    return code, _read(tmp_path, "azure_service_health_advisories", "s1")


def test_rg_out_takes_out_the_impacted_resources_in_it(monkeypatch, tmp_path):
    code, evidence = run_advisories(monkeypatch, tmp_path, "rg:rg-out")
    assert code == 0
    assert _out(evidence) == [("impacted_resource", APP_OUT.lower())] * 2
    assert evidence["summary"]["excluded_impacted_resources"] == 1
