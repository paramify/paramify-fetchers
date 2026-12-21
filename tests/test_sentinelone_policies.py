"""sentinelone_policies against a faked API. Every value here is synthetic."""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path

import pytest
import requests

FETCHER = Path(__file__).resolve().parent.parent / "fetchers" / "sentinelone" / "policies" / "fetcher.py"
_spec = importlib.util.spec_from_file_location("sentinelone_policies_under_test", FETCHER)
s1 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(s1)

URL = "https://console.example.invalid"
TOKEN = "fake-api-token"
SECRET = "fake-registration-token"

POLICY = {
    "mitigationMode": "protect", "mitigationModeSuspicious": "protect",
    "autoMitigationAction": "mitigation.quarantineThreat", "antiTamperingOn": True, "ioc": True,
    "engines": {e: "on" for e in ("preExecution", "preExecutionSuspicious", "executables", "dataFiles", "exploits", "lateralMovement")},
    "dvAttributesPerEventType": {"file": {
        "dvEventTypeFileCreation": True, "dvEventTypeFileModification": True,
        "dvEventTypeFileDeletion": True, "dvEventTypeFileRename": True}},
    "agentUi": {"contactEmail": "support@example.invalid"},
}
UPGRADE = {"id": "u1", "name": "Auto", "isActive": True, "allEndpoints": True, "package": {"build": "1.2.3"}, "tags": []}


def listing(records, wrap=False):
    return {"data": {"sites": records} if wrap else records, "pagination": {"totalItems": len(records), "nextCursor": None}}


class Console:
    """One account, one site, groups g1 and g2, and a linux and a windows agent in each group."""

    def __init__(self):
        self.policies = {p: copy.deepcopy(POLICY) for p in ("accounts/a1", "sites/s1", "groups/g1", "groups/g2")}
        self.upgrades = {("account", "a1", "linux"): [UPGRADE], ("account", "a1", "windows"): [UPGRADE]}
        self.not_inheriting = set()
        self.agents = [
            {"id": f"{g}-{o}", "computerName": f"{g}-{o}", "groupId": g, "osType": o, "agentVersion": "1.2.3",
             "mitigationMode": "protect", "mitigationModeSuspicious": "protect"}
            for g in ("g1", "g2") for o in ("linux", "windows")
        ]
        self.replies = {}

    def body(self, path, params):
        if path == "sites":
            return listing([{"id": "s1", "name": "Site", "accountId": "a1", "accountName": "Acct", "registrationToken": SECRET}], wrap=True)
        if path == "groups":
            return listing([{"id": g, "name": g, "siteId": "s1", "inherits": True, "registrationToken": SECRET} for g in ("g1", "g2")])
        if path == "agents":
            return listing(self.agents)
        if path.endswith("/policy"):
            return {"data": self.policies[path[: -len("/policy")]]}
        key = (params["scopeLevel"], params["scopeId"], params["osType"])
        policies = self.upgrades.get(key, [])
        return {"data": {"policies": policies, "isInherited": key not in self.not_inheriting}, "pagination": {"totalItems": len(policies)}}

    def get(self, url, headers, params, timeout):
        assert headers["Authorization"] == f"ApiToken {TOKEN}"
        path = url.split("/web/api/v2.1/", 1)[1]
        status, body = self.replies.get(path) or (200, self.body(path, params))
        if isinstance(body, Exception):
            raise body
        response = requests.Response()
        response.status_code, response._content = status, json.dumps(body).encode()
        return response


@pytest.fixture
def console():
    return Console()


@pytest.fixture
def run(console, monkeypatch, tmp_path):
    def _run():
        status = tmp_path / "status.json"
        monkeypatch.setattr(s1, "load_dotenv", lambda: None)
        monkeypatch.setattr(s1.requests, "get", console.get)
        for name, value in {"SENTINELONE_API_URL": URL + "/", "SENTINELONE_API_TOKEN": TOKEN,
                            "EVIDENCE_DIR": str(tmp_path), "FETCHER_STATUS_FILE": str(status)}.items():
            monkeypatch.setenv(name, value)
        code = s1.main()
        evidence = json.loads((tmp_path / "sentinelone_policies.json").read_text())
        return code, evidence, json.loads(status.read_text()) if status.exists() else None
    return _run


def test_a_protected_console(run, assert_summary_documented):
    code, evidence, status = run()
    assert (code, status) == (0, None)
    assert evidence["summary"] == {
        "total_groups": 2, "total_agents": 4, "groups_blocking_malicious": 2, "groups_blocking_suspicious": 2,
        "groups_quarantining": 2, "agents_detect_only": 0, "groups_static_ai_on": 2, "groups_behavioral_ai_on": 2,
        "groups_tamper_protection_on": 2, "groups_recording_file_changes": 2, "groups_missing_a_protection": 0,
        "agents_missing_a_protection": 0, "agents_with_automatic_upgrade": 4, "agents_without_automatic_upgrade": 0,
    }
    assert_summary_documented("sentinelone/policies", evidence["summary"])


@pytest.mark.parametrize("change, failed", [
    ({"mitigationMode": "detect"}, "blocking_malicious"),
    ({"mitigationModeSuspicious": "detect"}, "blocking_suspicious"),
    ({"autoMitigationAction": "mitigation.none"}, "quarantining"),
    ({"autoMitigationAction": None}, "quarantining"),
    ({"engines": {**POLICY["engines"], "preExecution": "off"}}, "static_ai_on"),
    ({"engines": {**POLICY["engines"], "executables": "off"}}, "behavioral_ai_on"),
    ({"antiTamperingOn": False}, "tamper_protection_on"),
    ({"ioc": False}, "recording_file_changes"),
    ({"dvAttributesPerEventType": None}, "recording_file_changes"),
])
def test_one_weak_group_is_named(console, run, change, failed):
    console.policies["groups/g2"].update(change)
    code, evidence, _ = run()
    assert code == 0
    assert [g["missing_protections"] for g in evidence["groups"]] == [[], [failed]]
    summary = evidence["summary"]
    assert (summary[f"groups_{failed}"], summary["groups_missing_a_protection"], summary["agents_missing_a_protection"]) == (1, 1, 2)


def test_an_agent_that_only_detects_is_counted_whatever_its_policy_says(console, run):
    console.agents[0]["mitigationMode"] = "detect"
    assert run()[1]["summary"]["agents_detect_only"] == 1


@pytest.mark.parametrize("policy", [None, {**UPGRADE, "isActive": False}, {**UPGRADE, "allEndpoints": False, "tags": ["x"]}])
def test_agents_without_an_active_upgrade_policy_for_all_endpoints(console, run, policy):
    console.upgrades["account", "a1", "linux"] = [policy] if policy else []
    summary = run()[1]["summary"]
    assert (summary["agents_with_automatic_upgrade"], summary["agents_without_automatic_upgrade"]) == (2, 2)


def test_a_group_that_does_not_inherit_upgrades_needs_its_own(console, run):
    console.not_inheriting.add(("group", "g1", "linux"))
    assert run()[1]["summary"]["agents_without_automatic_upgrade"] == 1
    console.upgrades["group", "g1", "linux"] = [UPGRADE]
    assert run()[1]["summary"]["agents_without_automatic_upgrade"] == 0


def test_secrets_and_contacts_never_reach_the_evidence(run):
    text = json.dumps(run()[1])
    for value in (SECRET, TOKEN, "registrationToken", "support@example.invalid"):
        assert value not in text


@pytest.mark.parametrize("path, reply, expected", [
    ("sites", (401, {}), "auth_failed"),
    ("sites", (200, listing([], wrap=True)), "not_authorized"),
    ("groups", (429, {}), "rate_limited"),
    ("agents", (200, {"data": [], "pagination": {"totalItems": 9, "nextCursor": None}}), "internal_error"),
    ("agents", (200, listing([{"id": "x", "groupId": "gone"}])), "internal_error"),
    ("accounts/a1/policy", (403, {}), "not_authorized"),
    ("groups/g2/policy", (200, {"data": {}}), "internal_error"),
    ("groups/g2/policy", (200, requests.exceptions.InvalidHeader(f"bad: ApiToken {TOKEN}")), "target_unreachable"),
    ("upgrade-policy/policies", (500, {}), "target_unreachable"),
    ("upgrade-policy/policies", (200, {"data": {"policies": []}, "pagination": {"totalItems": 3}}), "internal_error"),
])
def test_any_failed_read_fails_the_run_and_nulls_the_summary(console, run, path, reply, expected):
    console.replies[path] = reply
    code, evidence, status = run()
    assert (code, status["code"]) == (1, expected)
    assert evidence["metadata"]["partial_failure"] is True and len(evidence["metadata"]["api_failures"]) == 1
    assert set(evidence["summary"].values()) == {None}
    assert TOKEN not in json.dumps([evidence, status])


def test_missing_credentials(monkeypatch, tmp_path):
    monkeypatch.setattr(s1, "load_dotenv", lambda: None)
    monkeypatch.delenv("SENTINELONE_API_URL", raising=False)
    monkeypatch.delenv("SENTINELONE_API_TOKEN", raising=False)
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
    assert s1.main() == 1
    assert json.loads((tmp_path / "status.json").read_text())["code"] == "bad_config"
