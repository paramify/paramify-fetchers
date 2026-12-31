"""wiz_stig_compliance_report: read-only STIG checklist CSV from Wiz GraphQL.

Mocks only the HTTP boundary (requests.post in the shared Wiz client), so the
real client, its read-only guard, paging and failure tracking all run.
"""

from __future__ import annotations

import csv
import importlib.util
import io
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
FETCHER = REPO_ROOT / "fetchers" / "wiz" / "stig_compliance_report" / "fetcher.py"
AUTH = "https://auth.app.wiz.us/oauth/token"
API = "https://api.us2.app.wiz.us/graphql"
FW = {"id": "wf-id-305", "name": "Okta IDaaS STIG (Ver 1, Rel 2)", "enabled": True}
OTHER_FW = {"id": "wf-id-1", "name": "Wiz for Risk Assessment", "enabled": True}


def load():
    sys.path.insert(0, str(FETCHER.parent.parent / "_shared"))
    spec = importlib.util.spec_from_file_location("wiz_stig_under_test", FETCHER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fetcher = load()
wiz_client = sys.modules["wiz_client"]


class Resp:
    def __init__(self, status, body):
        self.status_code = status
        self._body = body
        self.headers = {}
        self.text = json.dumps(body)

    def json(self):
        return self._body


def sub(control, title, fw_id):
    return {"externalId": control, "title": title, "category": {"framework": {"id": fw_id}}}


def cloud(i, result, controls, fw_id="wf-id-305"):
    return {
        "id": f"cf-{i}", "result": result, "severity": "MEDIUM", "status": "OPEN" if result == "FAIL" else "RESOLVED",
        "firstSeenAt": "2026-09-01T00:00:00Z", "analyzedAt": "2026-09-23T00:00:00Z",
        "rule": {"id": f"r{i}", "shortId": f"OKTA-{i:03}", "name": f"Okta rule {i}",
                 "remediationInstructions": f"Fix rule {i} in the Okta admin console.",
                 "securitySubCategories": [sub(c, t, fw_id) for c, t in controls]},
        "resource": {"id": "okta-1", "name": "paramify.okta.com", "type": "TENANT", "nativeType": "oktaOrg",
                     "region": None, "cloudPlatform": "Okta",
                     "subscription": {"name": "Okta", "externalId": "00o1"}},
    }


_SUB = {"subscription": "CloudAccount", "projects": "Project", "tags": "Tag"}
SCHEMA = {
    "ConfigurationFinding": {"rule": "CloudRule", "evidence": "CloudEvidence", "resource": "CloudResource"},
    "CloudRule": {"description": "String"},
    "CloudEvidence": {"currentValue": "String", "expectedValue": "String"},
    "CloudResource": {**_SUB, "isAccessibleFromInternet": "Boolean", "providerId": "String",
                      "resourceGroupId": "String", "status": "Status"},
    "HostConfigurationRuleAssessment": {"evidence": "HostEvidence", "resource": "HostResource"},
    "HostConfigurationRule": {"description": "String"},
    "HostEvidence": {"ovalAssessment": "Oval"},
    "Oval": {"result": "R", "comment": "String", "current": "String", "expected": "String",
             "subAssessments": "Oval"},
    "HostResource": {**_SUB, "cloudPlatform": "String", "region": "String", "isAccessibleFromInternet": "Boolean",
                     "providerUniqueId": "String", "resourceGroup": "Group", "status": "Status",
                     "nativeType": "String"},
    "CloudAccount": {"name": "String", "externalId": "String"},
    "Group": {"externalId": "String"},
    "Tag": {"key": "String", "value": "String"},
    "Project": {"name": "String", "riskProfile": "Risk"},
    "Risk": {"businessImpact": "BusinessImpact"},
}


class FakeWiz:
    def __init__(self):
        self.schema: Any = {k: dict(v) for k, v in SCHEMA.items()}
        self.refuse: List[str] = []  # fields this service account may not read
        self.refuse_after_probe = ""  # one that only fails on real pages
        self.refuse_on_rows = ""  # one Wiz leaves out of some rows, answering with data and errors
        self.frameworks = [FW, OTHER_FW]
        self.cloud_pages: List[List[Dict[str, Any]]] = [[]]
        self.host: List[Dict[str, Any]] = []
        self.host_rules: Dict[str, List[Dict[str, Any]]] = {}
        self.errors: Dict[str, str] = {}
        self.fail_subcats = False
        self.reject_remediation = False
        self.calls: List[Dict[str, Any]] = []

    def __call__(self, url, data=None, json=None, headers=None, timeout=None, allow_redirects=True):
        if url == AUTH:
            return Resp(200, {"access_token": "tok", "expires_in": 900})
        assert url == API
        q = json["query"]
        assert "mutation" not in q.split("{", 1)[0]
        self.calls.append(json)
        v = json.get("variables") or {}
        if "__type" in q:
            if self.schema is None:
                return Resp(200, {"data": None, "errors": [{"message": "introspection is disabled"}]})
            fields = self.schema.get(q.split('"')[1])
            return Resp(200, {"data": {"__type": fields and {"fields": [
                {"name": n, "type": {"kind": "OBJECT", "name": t}} for n, t in fields.items()]}}})
        if any(field in q for field in self.refuse) or (
                self.refuse_after_probe and self.refuse_after_probe in q and v.get("first") != 1):
            return Resp(200, {"data": None, "errors": [{"message": "Resource access denied"}]})
        if self.refuse_on_rows and self.refuse_on_rows in q and v.get("first") != 1:
            self.refuse_on_rows, field = "", self.refuse_on_rows
            resp = self(url, json=json)
            self.refuse_on_rows = field
            resp._body["errors"] = [{"message": "Resource access denied"}]
            return resp
        root = next(r for r in ("securityFrameworks", "configurationFindings", "hostConfigurationRuleAssessments",
                                "hostConfigurationRules") if r + "(" in q)
        if root in self.errors:
            return Resp(200, {"data": None, "errors": [{"message": self.errors[root]}]})
        if self.reject_remediation and "remediationInstructions" in q:
            return Resp(200, {"data": None, "errors": [{"message":
                    'Cannot query field "remediationInstructions" on type "CloudConfigurationRule".'}]})
        if root == "securityFrameworks":
            return page(root, [self.frameworks], v)
        if root == "configurationFindings":
            # Every result: no result filter, so a FAIL that becomes ERROR stays in the file.
            assert v["filterBy"] == {"securityFramework": "wf-id-305"}
            if self.fail_subcats and "securitySubCategories" in q:
                return Resp(200, {"data": None, "errors": [{"message": "An internal error has occurred"}]})
            pages = self.cloud_pages
            if "evidence {" not in q:
                pages = [[{k: x for k, x in n.items() if k != "evidence"} for n in p] for p in pages]
            if "securitySubCategories" not in q:  # Wiz returns only what was asked for
                pages = [[{**n, "rule": {k: x for k, x in n["rule"].items() if k != "securitySubCategories"}}
                          for n in p] for p in pages]
            return page(root, pages, v)
        if root == "hostConfigurationRuleAssessments":
            want = v["filterBy"]["result"]
            assert isinstance(want, str)
            nodes = [{**n, "resource": dict(n["resource"])} for n in self.host if n["result"] == want]
            for n in nodes:  # Wiz returns only what was asked for
                if "projects {" not in q:
                    n["resource"].pop("projects", None)
                if "ovalAssessment" not in q:
                    n.pop("evidence", None)
            return page(root, [nodes], v)
        ids = v["filterBy"]["id"]
        nodes = [{"id": i, "securitySubCategories": self.host_rules[i], "remediationInstructions": f"Fix {i}",
                  "description": f"About {i}"}
                 for i in ids if i in self.host_rules]
        if "remediationInstructions" not in q:
            for n in nodes:
                n.pop("remediationInstructions")
        if "description" not in q:
            for n in nodes:
                n.pop("description")
        return page(root, [nodes], v)


def page(root, pages, v):
    idx = int(v.get("after") or 0)
    has_next = idx + 1 < len(pages)
    return Resp(200, {"data": {root: {"nodes": pages[idx],
                                      "pageInfo": {"hasNextPage": has_next,
                                                   "endCursor": str(idx + 1) if has_next else None}}}})


@pytest.fixture
def fake(monkeypatch, tmp_path):
    f = FakeWiz()
    monkeypatch.setattr(wiz_client.requests, "post", f)
    monkeypatch.setattr(wiz_client.time, "sleep", lambda s: None)
    monkeypatch.setattr(wiz_client, "load_dotenv", lambda *a, **k: False)
    for k, val in {"WIZ_CLIENT_ID": "id", "WIZ_CLIENT_SECRET": "s3cret", "WIZ_API_ENDPOINT_URL": API,
                   "WIZ_AUTH_URL": AUTH, "WIZ_MIN_REQUEST_INTERVAL": "0", "EVIDENCE_DIR": str(tmp_path),
                   "FETCHER_STATUS_FILE": str(tmp_path / "status.json"), "WIZ_STIG_FRAMEWORK": "wf-id-305"}.items():
        monkeypatch.setenv(k, val)
    return f


def out(tmp_path):
    return tmp_path / "wiz_stig_compliance_report_wf-id-305.csv"


def rows(tmp_path):
    return list(csv.DictReader(io.StringIO(out(tmp_path).read_text())))


def status(tmp_path):
    return json.loads((tmp_path / "status.json").read_text())


def test_one_row_per_control_with_fixed_columns(fake, tmp_path):
    fake.cloud_pages = [[cloud(1, "PASS", [("V-273186", "SRG-APP-000003")])],
                        [cloud(2, "FAIL", [("V-273188", "SRG-APP-000025"), ("V-273189", "SRG-APP-000065")])]]
    assert fetcher.main() == 0
    got = rows(tmp_path)
    assert list(got[0].keys()) == fetcher.COLUMNS
    assert [(r["Control ID"], r["Result"]) for r in got] == [
        ("V-273186", "PASS"), ("V-273188", "FAIL"), ("V-273189", "FAIL")]
    assert got[1]["Record ID"] == "cf-2:V-273188" and got[1]["Framework"] == FW["name"]
    assert got[1]["Rule Type"] == "Cloud Configuration" and got[1]["Resource Type"] == "oktaOrg"


def test_controls_from_other_frameworks_are_not_rows(fake, tmp_path):
    f = cloud(1, "FAIL", [("V-1", "SRG-1")])
    f["rule"]["securitySubCategories"].append(sub("AC-2", "Account Management", "wf-id-1"))
    fake.cloud_pages = [[f]]
    assert fetcher.main() == 0
    assert [r["Control ID"] for r in rows(tmp_path)] == ["V-1"]


def test_output_is_deterministic(fake, tmp_path):
    fake.cloud_pages = [[cloud(2, "FAIL", [("V-2", "b")]), cloud(1, "PASS", [("V-1", "a")])]]
    fetcher.main()
    first = out(tmp_path).read_bytes()
    fake.cloud_pages = [[cloud(1, "PASS", [("V-1", "a")]), cloud(2, "FAIL", [("V-2", "b")])]]
    fetcher.main()
    assert out(tmp_path).read_bytes() == first


def test_host_rows_kept_only_when_rule_maps_to_framework(fake, tmp_path):
    fake.cloud_pages = [[cloud(1, "PASS", [("V-1", "a")])]]
    fake.host = [
        {"id": "h1", "result": "FAIL", "severity": "HIGH", "status": "OPEN", "firstSeen": None, "analyzedAt": None,
         "rule": {"id": "hr1", "name": "SSH root login disabled", "shortName": "RHEL8.DISA.STIG/1", "externalId": "RHEL-08-010550"},
         "resource": {"id": "i-1", "name": "node-a", "type": "VIRTUAL_MACHINE"}},
        {"id": "h2", "result": "PASS", "severity": "LOW", "status": "RESOLVED", "firstSeen": None, "analyzedAt": None,
         "rule": {"id": "hr2", "name": "Kubelet anon auth off", "shortName": "K8S/1", "externalId": "hcr-kub-id-1"},
         "resource": {"id": "i-2", "name": "node-b", "type": "VIRTUAL_MACHINE"}},
    ]
    fake.host_rules = {"hr1": [sub("V-230296", "SRG-OS-000109", "wf-id-305")], "hr2": [sub("x", "y", "wf-id-1")]}
    assert fetcher.main() == 0
    host = [r for r in rows(tmp_path) if r["Rule Type"] == "Host Configuration"]
    assert [(r["Control ID"], r["Resource Name"], r["Rule ID"]) for r in host] == [("V-230296", "node-a", "RHEL-08-010550")]


def test_host_can_be_skipped(fake, tmp_path, monkeypatch):
    monkeypatch.setenv("WIZ_STIG_INCLUDE_HOST", "false")
    fake.cloud_pages = [[cloud(1, "PASS", [("V-1", "a")])]]
    assert fetcher.main() == 0
    assert not any("hostConfiguration" in c["query"] for c in fake.calls)


def test_framework_by_exact_name(fake, tmp_path, monkeypatch):
    monkeypatch.setenv("WIZ_STIG_FRAMEWORK", "okta idaas stig (ver 1, rel 2)")
    fake.cloud_pages = [[cloud(1, "PASS", [("V-1", "a")])]]
    assert fetcher.main() == 0
    assert (tmp_path / "wiz_stig_compliance_report_okta_idaas_stig_ver_1_rel_2.csv").exists()


def test_unknown_framework_is_bad_config_and_lists_stigs(fake, tmp_path, monkeypatch):
    monkeypatch.setenv("WIZ_STIG_FRAMEWORK", "Okta")
    assert fetcher.main() == 1
    s = status(tmp_path)
    assert s["code"] == "bad_config" and "Okta IDaaS STIG" in s["error"]


def test_disabled_framework_is_refused(fake, tmp_path):
    fake.frameworks = [{**FW, "enabled": False}]
    assert fetcher.main() == 1
    assert "not enabled" in status(tmp_path)["error"]


def test_empty_report_is_never_written(fake, tmp_path):
    assert fetcher.main() == 1
    assert not out(tmp_path).exists()
    assert status(tmp_path)["code"] == "partial_failure"


def test_any_wiz_error_fails_without_writing(fake, tmp_path):
    fake.cloud_pages = [[cloud(1, "PASS", [("V-1", "a")])]]
    fake.errors["hostConfigurationRuleAssessments"] = "You are not authorized to perform this action"
    assert fetcher.main() == 1
    assert not out(tmp_path).exists()
    assert status(tmp_path)["code"] == "not_authorized"


def test_rows_without_control_mapping_are_refused(fake, tmp_path, monkeypatch):
    monkeypatch.setenv("WIZ_PAGE_SIZE", "10")
    fake.fail_subcats = True
    fake.cloud_pages = [[cloud(1, "PASS", [("V-1", "a")])]]
    assert fetcher.main() == 1
    assert "control" in status(tmp_path)["error"].lower()
    assert not out(tmp_path).exists()


def test_row_cap_is_a_failure(fake, tmp_path, monkeypatch):
    monkeypatch.setattr(fetcher, "WIZ_ROW_CAP", 2)
    fake.cloud_pages = [[cloud(1, "PASS", [("V-1", "a")]), cloud(2, "PASS", [("V-2", "a")])]]
    assert fetcher.main() == 1
    assert "10,000" in status(tmp_path)["error"]


def test_missing_framework_setting(fake, tmp_path, monkeypatch):
    monkeypatch.delenv("WIZ_STIG_FRAMEWORK")
    assert fetcher.main() == 1
    assert status(tmp_path)["code"] == "bad_config"


def test_every_query_is_read_only():
    for q in [fetcher.FRAMEWORKS_QUERY, fetcher.CLOUD_QUERY, fetcher.HOST_QUERY, fetcher.HOST_RULES_QUERY,
              fetcher.CLOUD_QUERY_WITH_REMEDIATION, fetcher.HOST_RULES_QUERY_WITH_REMEDIATION,
              *fetcher.CLOUD_FALLBACKS, *fetcher.HOST_FALLBACKS]:
        wiz_client.WizClient._assert_read_only(q)  # raises on a mutation


def test_remediation_column_is_filled(fake, tmp_path):
    fake.cloud_pages = [[cloud(1, "FAIL", [("V-1", "a")])]]
    assert fetcher.main() == 0
    r = rows(tmp_path)[0]
    assert r["Remediation"] == "Fix rule 1 in the Okta admin console."
    assert fetcher.COLUMNS.index("Remediation") == fetcher.COLUMNS.index("Rule Name") + 1


def test_rejected_remediation_field_leaves_column_blank_not_failed(fake, tmp_path):
    fake.reject_remediation = True
    f = cloud(1, "FAIL", [("V-1", "a")])
    del f["rule"]["remediationInstructions"]
    fake.cloud_pages = [[f]]
    assert fetcher.main() == 0
    assert rows(tmp_path)[0]["Remediation"] == ""
    assert not (tmp_path / "status.json").exists() or "error" not in status(tmp_path)


def test_host_rows_carry_remediation(fake, tmp_path):
    fake.cloud_pages = [[cloud(1, "PASS", [("V-1", "a")])]]
    fake.host = [{"id": "h1", "result": "FAIL", "severity": "HIGH", "status": "OPEN", "firstSeen": None,
                  "analyzedAt": None, "rule": {"id": "hr1", "name": "SSH root login", "shortName": "x",
                                               "externalId": "RHEL-08-010550"},
                  "resource": {"id": "i-1", "name": "node-a", "type": "VIRTUAL_MACHINE"}}]
    fake.host_rules = {"hr1": [sub("V-230296", "SRG-OS-000109", "wf-id-305")]}
    assert fetcher.main() == 0
    host = [r for r in rows(tmp_path) if r["Rule Type"] == "Host Configuration"]
    assert host[0]["Remediation"] == "Fix hr1"


def _host_node(i, result, analyzed="2026-09-23T00:00:00Z"):
    return {"id": f"h{i}", "result": result, "severity": "HIGH", "status": "OPEN", "firstSeen": None,
            "analyzedAt": analyzed,
            "rule": {"id": f"hr{i}", "name": f"rule {i}", "shortName": "RHEL8.DISA.STIG/1", "externalId": f"RHEL-{i}"},
            "resource": {"id": "i-1", "name": "node-a", "type": "VIRTUAL_MACHINE"}}


def test_cloud_finding_without_a_control_fails_without_writing(fake, tmp_path):
    # Wiz filtered it to the framework, so a missing mapping is missing data; leaving
    # the row out would read as resolved.
    unmapped = cloud(2, "FAIL", [("V-2", "b")])
    unmapped["rule"]["securitySubCategories"][0]["category"]["framework"] = None
    fake.cloud_pages = [[cloud(1, "FAIL", [("V-1", "a")]), unmapped]]
    assert fetcher.main() == 1
    assert not out(tmp_path).exists()
    assert "without a control" in status(tmp_path)["error"]


def test_host_rule_missing_from_lookup_fails(fake, tmp_path):
    fake.cloud_pages = [[cloud(1, "PASS", [("V-1", "a")])]]
    fake.host = [_host_node(1, "FAIL"), _host_node(2, "FAIL")]
    fake.host_rules = {"hr1": [sub("V-9", "SRG", "wf-id-305")]}   # hr2 never comes back
    assert fetcher.main() == 1
    assert not out(tmp_path).exists()
    assert "did not return 1 of 2" in status(tmp_path)["error"]


def test_host_assessment_read_in_two_passes_is_one_row(fake, tmp_path):
    # Its result flipped between the FAIL pass and the PASS pass: keep the newer read.
    fake.cloud_pages = [[cloud(1, "PASS", [("V-1", "a")])]]
    fake.host = [_host_node(1, "PASS", "2026-09-23T00:00:00Z"), _host_node(1, "FAIL", "2026-09-24T00:00:00Z")]
    fake.host_rules = {"hr1": [sub("V-9", "SRG", "wf-id-305")]}
    assert fetcher.main() == 0
    host = [r for r in rows(tmp_path) if r["Rule Type"] == "Host Configuration"]
    assert [(r["Record ID"], r["Result"]) for r in host] == [("h1:V-9", "FAIL")]


def test_control_under_two_titles_is_one_row(fake, tmp_path):
    fake.cloud_pages = [[cloud(1, "FAIL", [("V-1", "SRG-B"), ("V-1", "SRG-A")])]]
    assert fetcher.main() == 0
    got = rows(tmp_path)
    assert [(r["Record ID"], r["Control Title"]) for r in got] == [("cf-1:V-1", "SRG-A; SRG-B")]


def test_host_error_and_not_assessed_results_stay_in_the_file(fake, tmp_path):
    fake.cloud_pages = [[cloud(1, "PASS", [("V-1", "a")])]]
    fake.host = [_host_node(1, "ERROR"), _host_node(2, "NOT_ASSESSED")]
    fake.host_rules = {"hr1": [sub("V-9", "SRG", "wf-id-305")], "hr2": [sub("V-8", "SRG", "wf-id-305")]}
    assert fetcher.main() == 0
    host = {r["Record ID"]: r["Result"] for r in rows(tmp_path) if r["Rule Type"] == "Host Configuration"}
    assert host == {"h1:V-9": "ERROR", "h2:V-8": "NOT_ASSESSED"}


def test_failed_write_leaves_no_file(fake, tmp_path, monkeypatch):
    fake.cloud_pages = [[cloud(1, "PASS", [("V-1", "a")])]]

    def boom(src, dst):
        raise OSError("disk full")

    monkeypatch.setattr(fetcher.os, "replace", boom)
    assert fetcher.main() == 1
    assert list(tmp_path.glob("*.csv*")) == [] and not list(tmp_path.glob(".*.part"))


ORIGINAL_COLUMNS = [
    "Record ID", "Framework", "Control ID", "Control Title", "Rule Type", "Rule ID", "Rule Name", "Remediation",
    "Result", "Status", "Severity", "Resource ID", "Resource Name", "Resource Type", "Cloud Platform", "Region",
    "Subscription", "Subscription ID", "First Seen", "Last Analyzed", "Finding ID"]
NEW_COLUMNS = ["Rule Description", "Evidence", "Internet Accessible", "Business Impact", "Wiz Projects",
               "Provider ID", "Resource Group", "Resource Status", "Native Type"]


@pytest.fixture
def evidence_on(monkeypatch):
    monkeypatch.setenv("WIZ_STIG_INCLUDE_EVIDENCE", "true")


def detailed_host(fake):
    fake.cloud_pages = [[cloud(1, "PASS", [("V-1", "a")])]]
    n = _host_node(1, "FAIL")
    n["evidence"] = {"ovalAssessment": {
        "result": "FAIL", "comment": "", "current": None, "expected": None,
        "subAssessments": [
            {"result": "FAIL", "comment": "Guest is off", "current": "Key x missing\n\nKey x missing",
             "expected": "0", "subAssessments": None},
            {"result": "PASS", "comment": "Second", "current": "", "expected": None, "subAssessments": []}]}}
    n["resource"].update({
        "cloudPlatform": "Azure", "region": "eastus", "subscription": {"name": "Prod", "externalId": "sub-1"},
        "isAccessibleFromInternet": False, "providerUniqueId": "vm-uid", "resourceGroup": {"externalId": "rg-1"},
        "status": "Active", "nativeType": "virtualMachine",
        "tags": [{"key": "Tier ", "value": "N5"}, {"key": "OwnerEmail", "value": "someone@example.com"}],
        "projects": [{"name": "B", "riskProfile": {"businessImpact": "LBI"}},
                     {"name": "A", "riskProfile": {"businessImpact": "HBI"}}, {"name": "C", "riskProfile": None}]})
    fake.host = [n]
    fake.host_rules = {"hr1": [sub("V-9", "SRG", "wf-id-305")]}


def host_row(tmp_path):
    return next(r for r in rows(tmp_path) if r["Rule Type"] == "Host Configuration")


def test_new_columns_come_after_the_original_ones():
    assert fetcher.COLUMNS == ORIGINAL_COLUMNS + NEW_COLUMNS


def test_host_descriptive_columns(fake, tmp_path, evidence_on):
    detailed_host(fake)
    assert fetcher.main() == 0
    r = host_row(tmp_path)
    assert {c: r[c] for c in NEW_COLUMNS} == {
        "Rule Description": "About hr1",
        "Evidence": "[FAIL] Guest is off | Found: Key x missing | Expected: 0\n[PASS] Second",
        "Internet Accessible": "False", "Business Impact": "HBI", "Wiz Projects": "A; B; C",
        "Provider ID": "vm-uid", "Resource Group": "rg-1", "Resource Status": "Active",
        "Native Type": "virtualMachine"}
    assert (r["Cloud Platform"], r["Region"], r["Subscription"], r["Subscription ID"]) == (
        "Azure", "eastus", "Prod", "sub-1")


def test_cloud_descriptive_columns(fake, tmp_path, evidence_on):
    f = cloud(1, "FAIL", [("V-1", "a")])
    f["rule"]["description"] = "About r1"
    f["evidence"] = {"currentValue": "off", "expectedValue": "on"}
    f["resource"].update({"isAccessibleFromInternet": True, "providerId": "p-1", "resourceGroupId": "rg-2",
                          "status": "Active"})
    fake.cloud_pages = [[f]]
    assert fetcher.main() == 0
    r = rows(tmp_path)[0]
    assert (r["Rule Description"], r["Evidence"], r["Internet Accessible"], r["Provider ID"], r["Resource Group"]) == (
        "About r1", "Found: off | Expected: on", "True", "p-1", "rg-2")
    assert r["Business Impact"] == ""


def test_only_the_named_tags_become_columns(fake, tmp_path, monkeypatch):
    monkeypatch.setenv("WIZ_STIG_TAG_COLUMNS", "tier, Environment, Tier,")
    detailed_host(fake)
    assert fetcher.main() == 0
    r = host_row(tmp_path)
    assert list(r)[len(fetcher.COLUMNS):] == ["Tag: tier", "Tag: Environment"]
    assert (r["Tag: tier"], r["Tag: Environment"]) == ("N5", "")
    assert "someone@example.com" not in out(tmp_path).read_text()


def test_long_evidence_is_cut_and_says_so():
    text = fetcher.evidence_text({"currentValue": "x" * 9000})
    assert text.endswith("... (truncated)") and len(text) < fetcher.EVIDENCE_LIMIT + 50


def test_field_missing_from_the_schema_is_blank_and_never_asked_for(fake, tmp_path):
    detailed_host(fake)
    del fake.host[0]["resource"]["isAccessibleFromInternet"]
    del fake.schema["HostResource"]["isAccessibleFromInternet"]
    assert fetcher.main() == 0
    r = host_row(tmp_path)
    assert r["Internet Accessible"] == "" and r["Provider ID"] == "vm-uid"
    assert not any("isAccessibleFromInternet" in c["query"] for c in fake.calls
                   if "hostConfigurationRuleAssessments" in c["query"])


@pytest.mark.parametrize("breakage", ["no_schema", "refused", "refused_on_pages", "refused_on_rows"])
def test_descriptive_fields_never_cost_the_results(fake, tmp_path, evidence_on, breakage):
    detailed_host(fake)
    if breakage == "no_schema":
        fake.schema = None
    elif breakage == "refused":
        fake.refuse = ["isAccessibleFromInternet"]
    elif breakage == "refused_on_pages":
        fake.refuse_after_probe = "isAccessibleFromInternet"
    else:
        fake.refuse_on_rows = "isAccessibleFromInternet"
    assert fetcher.main() == 0
    assert {(r["Record ID"], r["Result"]) for r in rows(tmp_path)} == {("cf-1:V-1", "PASS"), ("h1:V-9", "FAIL")}


@pytest.mark.parametrize("how, field", [("refuse", ["description"]), ("refuse_on_rows", "description")])
def test_unreadable_rule_description_is_blank(fake, tmp_path, how, field):
    detailed_host(fake)
    fake.schema["CloudRule"] = {}
    setattr(fake, how, field)
    assert fetcher.main() == 0
    r = host_row(tmp_path)
    assert (r["Rule Description"], r["Remediation"], r["Provider ID"]) == ("", "Fix hr1", "vm-uid")


def test_refused_rows_in_the_plain_read_still_fail_the_run(fake, tmp_path):
    # Without the descriptive fields, a partial answer is about the results: never written.
    detailed_host(fake)
    fake.refuse_on_rows = "shortName"
    assert fetcher.main() == 1
    assert not out(tmp_path).exists()


@pytest.mark.parametrize("refused, blank", [
    (["projects {"], {"Business Impact", "Wiz Projects"}),
    (["ovalAssessment"], {"Evidence"}),
    (["projects {", "ovalAssessment"], {"Business Impact", "Wiz Projects", "Evidence"}),
])
def test_a_refused_object_costs_only_its_own_columns(fake, tmp_path, evidence_on, refused, blank):
    detailed_host(fake)
    fake.refuse = refused
    assert fetcher.main() == 0
    r = host_row(tmp_path)
    assert {c for c in NEW_COLUMNS if not r[c]} == blank
    # The probe settles it: no page is asked for the refused fields.
    real = [c for c in fake.calls if "hostConfigurationRuleAssessments" in c["query"] and c["variables"]["first"] != 1]
    assert real and not any(field in c["query"] for c in real for field in refused)


def test_null_entries_in_lists_are_skipped(fake, tmp_path, evidence_on, monkeypatch):
    monkeypatch.setenv("WIZ_STIG_TAG_COLUMNS", "Tier")
    detailed_host(fake)
    resource = fake.host[0]["resource"]
    resource["tags"].insert(0, None)
    resource["projects"].insert(0, None)
    fake.host[0]["evidence"]["ovalAssessment"]["subAssessments"].insert(0, None)
    assert fetcher.main() == 0
    r = host_row(tmp_path)
    assert (r["Tag: Tier"], r["Business Impact"]) == ("N5", "HBI") and "Guest is off" in r["Evidence"]


def test_evidence_is_neither_read_nor_written_unless_asked_for(fake, tmp_path):
    detailed_host(fake)
    fake.host[0]["evidence"]["ovalAssessment"]["current"] = "root:$6$made$up:1"
    assert fetcher.main() == 0
    r = host_row(tmp_path)
    assert r["Evidence"] == "" and r["Provider ID"] == "vm-uid"
    assert "root:$6$" not in out(tmp_path).read_text()
    assert not any("evidence" in c["query"] for c in fake.calls)


def test_checks_that_did_not_pass_survive_the_cut():
    passing = [{"result": "PASS", "comment": f"check {i} " + "y" * 80} for i in range(60)]
    text = fetcher.evidence_text({"ovalAssessment": {
        "result": "FAIL", "subAssessments": passing + [{"result": "FAIL", "comment": "the reason"}]}})
    assert text.startswith("[FAIL] the reason") and text.endswith("... (truncated)")


def test_a_field_refused_on_real_pages_is_retried_once_not_on_every_page(fake, tmp_path):
    # Retrying each page at every smaller size took a large tenant past the timeout.
    fake.cloud_pages = [[cloud(i, "PASS", [(f"V-{i}", "a")])] for i in range(30)]
    fake.host = [_host_node(i, result) for i, result in enumerate(fetcher.HOST_RESULTS)]
    fake.host_rules = {f"hr{i}": [sub("V-9", "SRG", "wf-id-305")] for i in range(4)}
    fake.refuse_after_probe = "isAccessibleFromInternet"
    assert fetcher.main() == 0
    assert len(rows(tmp_path)) == 34
    for root in ("configurationFindings(", "hostConfigurationRuleAssessments("):
        refused = [c["variables"]["first"] for c in fake.calls
                   if root in c["query"] and fake.refuse_after_probe in c["query"]]
        assert refused == [1, 100, 50, 25, 12, 10]
