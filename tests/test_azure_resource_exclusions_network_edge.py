"""resource_exclusions in the Bastion, firewall and endpoint availability fetchers, through each one's real main() against fake ARM."""

from __future__ import annotations

import importlib.util
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

REPO_ROOT = Path(__file__).resolve().parent.parent
AZURE = REPO_ROOT / "fetchers" / "azure"
TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(REPO_ROOT / "fetchers" / "_lib"))
sys.path.insert(0, str(AZURE / "_shared"))

from resource_exclusions import ENV  # noqa: E402


def _load(path, name):
    spec = importlib.util.spec_from_file_location(f"{name}_network_edge_under_test", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


bs_tests = _load(TESTS / "test_azure_bastion_configuration.py", "bastion_tests")
fw_tests = _load(TESTS / "test_azure_firewall_configuration.py", "firewall_tests")
ea_tests = _load(TESTS / "test_azure_endpoint_availability.py", "endpoint_tests")
bs, fw, ea = bs_tests.bs, fw_tests.fw, ea_tests.ea
azure_rest = sys.modules["azure_rest"]

SUB = "/subscriptions/s1"
OUT = f"{SUB}/resourceGroups/rg-out"
IN = f"{SUB}/resourceGroups/rg-in"


def _serve(monkeypatch, tmp_path, patterns, session):
    monkeypatch.setattr("requests.Session", lambda: session)
    monkeypatch.setattr(azure_rest, "pinned_credential", lambda sub: bs_tests._Cred())
    monkeypatch.setattr(azure_rest, "REPO_ROOT", tmp_path / "repo")
    monkeypatch.chdir(tmp_path)
    for env, value in (("AZURE_SUBSCRIPTION_ID", "s1"), ("EVIDENCE_DIR", str(tmp_path)),
                       ("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))):
        monkeypatch.setenv(env, value)
    for env in ("AZURE_AUTHORITY_HOST", "AZURE_TENANT_ID", "AZURE_ENVIRONMENT", "AZURE_TARGET_SUBSCRIPTION_ONLY"):
        monkeypatch.delenv(env, raising=False)
    if patterns is None:
        monkeypatch.delenv(ENV, raising=False)
    else:
        monkeypatch.setenv(ENV, patterns)


def _evidence(tmp_path, name):
    [path] = tmp_path.glob(f"azure_{name}_s1.json")
    return json.loads(path.read_text())


def _excluded(evidence):
    return sorted((e["kind"], e["id"].rsplit("/", 1)[-1]) for e in evidence["results"]["excluded"])


# --- Bastion ---

class _BastionArm(bs_tests._Arm):
    """The Bastion fake with a host and a machine in rg-out as well as in rg-in."""

    def get(self, url, params=None, headers=None, timeout=None):
        response = super().get(url, params, headers, timeout)
        path = urlparse(url).path
        if path.endswith("/providers/Microsoft.Network/bastionHosts") and f"/{bs_tests.HUB_SUB}/" not in path:
            return bs_tests._Resp(200, {"value": [
                bs_tests.raw_host(f"{IN}/providers/Microsoft.Network/bastionHosts/bas-in"),
                bs_tests.raw_host(f"{OUT}/providers/Microsoft.Network/bastionHosts/bas-out", bs_tests.VNET_B)]})
        if path.endswith("/providers/Microsoft.Compute/virtualMachines"):
            vms = [bs_tests.raw_vm("vm-in", [f"{bs_tests.NET}/networkInterfaces/n1"]),
                   bs_tests.raw_vm("vm-out", [f"{bs_tests.NET}/networkInterfaces/n2"])]
            vms[0]["id"] = f"{IN}/providers/Microsoft.Compute/virtualMachines/vm-in"
            vms[1]["id"] = f"{OUT}/providers/Microsoft.Compute/virtualMachines/vm-out"
            return bs_tests._Resp(200, {"value": vms})
        return response


def run_bastion(monkeypatch, tmp_path, patterns):
    _serve(monkeypatch, tmp_path, patterns, _BastionArm())
    code = bs.main()
    return code, _evidence(tmp_path, "bastion_configuration")


def test_rg_out_takes_out_a_bastion_host_and_a_machine(monkeypatch, tmp_path):
    code, evidence = run_bastion(monkeypatch, tmp_path, "rg:rg-out")
    assert code == 0
    assert _excluded(evidence) == [("bastion_host", "bas-out"), ("virtual_machine", "vm-out")]
    assert [h["name"] for h in evidence["results"]["bastion_hosts"]] == ["bas-in"]
    assert [v["name"] for v in evidence["results"]["virtual_machines"]] == ["vm-in"]


# --- Firewall ---

def _firewall_arm():
    net = "providers/Microsoft.Network"
    pol_in, pol_out = f"{IN}/{net}/firewallPolicies/pol-in", f"{OUT}/{net}/firewallPolicies/pol-out"
    fw_in, fw_out = f"{IN}/{net}/azureFirewalls/fw-in", f"{OUT}/{net}/azureFirewalls/fw-out"
    return fw_tests._Arm(firewalls=[fw_tests.raw_firewall(fw_in, policy=pol_in), fw_tests.raw_firewall(fw_out, policy=pol_out)],
                         policies=[fw_tests.raw_policy(pol_in, firewalls=[fw_in]), fw_tests.raw_policy(pol_out, firewalls=[fw_out])])


def run_firewall(monkeypatch, tmp_path, patterns):
    _serve(monkeypatch, tmp_path, patterns, _firewall_arm())
    code = fw.main()
    return code, _evidence(tmp_path, "firewall_configuration")


def test_rg_out_takes_out_a_firewall_and_a_policy(monkeypatch, tmp_path):
    code, evidence = run_firewall(monkeypatch, tmp_path, "rg:rg-out")
    assert code == 0
    assert _excluded(evidence) == [("firewall", "fw-out"), ("firewall_policy", "pol-out")]
    assert [f["name"] for f in evidence["results"]["firewalls"]] == ["fw-in"]
    assert [p["name"] for p in evidence["results"]["firewall_policies"]] == ["pol-in"]


# --- Endpoint availability ---

class _FrozenDatetime(datetime):
    @classmethod
    def now(cls, tz=None):
        return datetime(2026, 11, 24, 12, 30, tzinfo=timezone.utc)


def _endpoint_arm():
    arm = ea_tests._Arm(tests=[ea_tests.raw_test("home"), ea_tests.raw_test("away")])
    arm.tests[0]["id"] = f"{IN}/providers/Microsoft.Insights/webtests/home-appi1"
    arm.tests[1]["id"] = f"{OUT}/providers/Microsoft.Insights/webtests/away-appi1"
    arm.lbs = [ea_tests.raw_lb("lb-in"), ea_tests.raw_lb("lb-out")]
    arm.lbs[0]["id"] = f"{IN}/providers/Microsoft.Network/loadBalancers/lb-in"
    arm.lbs[1]["id"] = f"{OUT}/providers/Microsoft.Network/loadBalancers/lb-out"
    return arm


def run_endpoints(monkeypatch, tmp_path, patterns):
    _serve(monkeypatch, tmp_path, patterns, _endpoint_arm())
    monkeypatch.setattr(ea, "datetime", _FrozenDatetime)
    for env in (ea.TARGET_ENV, ea.EXPECTED_ENV):
        monkeypatch.delenv(env, raising=False)
    monkeypatch.setenv(ea.LOOKBACK_ENV, "1")
    code = ea.main()
    return code, _evidence(tmp_path, "endpoint_availability")


def test_rg_out_takes_out_an_availability_test_and_a_load_balancer(monkeypatch, tmp_path):
    code, evidence = run_endpoints(monkeypatch, tmp_path, "rg:rg-out")
    assert code == 0
    assert _excluded(evidence) == [("availability_test", "away-appi1"), ("load_balancer", "lb-out")]
    assert [t["name"] for t in evidence["results"]["availability_tests"]] == ["home-appi1"]
    assert [b["name"] for b in evidence["results"]["load_balancers"]] == ["lb-in"]
