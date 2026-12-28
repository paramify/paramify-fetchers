"""Cover for wiz_inventory against an in-process fake Wiz GraphQL API.

No network and no credentials. The fake answers the token URL and
``cloudResourcesV2`` with node shapes taken from the live Wiz for Gov schema
(introspected 2026-10-06; values are synthetic).

What this proves: the filters sent to Wiz, the record shape a Paramify
inventory pipeline maps from (keyed by the Wiz resource id, id_scheme
wiz-resource-id, with a non-empty asset_type on every record),
de-duplication, tolerance of off-schema fields, and the exit-code contract (a
failed run ships no records). Run: ``pytest tests/test_wiz_inventory.py``
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

import pytest

from framework import inventory
from framework.config_loader import discover_fetchers

REPO_ROOT = Path(__file__).resolve().parent.parent
WIZ = REPO_ROOT / "fetchers" / "wiz"
sys.path.insert(0, str(WIZ / "_shared"))

import wiz_client  # noqa: E402

API = "https://api.us2.app.wiz.us/graphql"
AUTH = "https://auth.app.wiz.us/oauth/token"
SECRET = "s3cr3t-value-that-must-never-appear-91ab"


class FakeResponse:
    def __init__(self, status: int, body: Any):
        self.status_code = status
        self._body = body
        self.headers: Dict[str, str] = {}
        self.text = json.dumps(body)

    def json(self) -> Any:
        return self._body


class FakeWiz:
    def __init__(self) -> None:
        self.pages: List[List[Dict[str, Any]]] = [[]]
        self.error: str | None = None
        self.calls: List[Dict[str, Any]] = []

    def __call__(self, url, data=None, json=None, headers=None, timeout=None, allow_redirects=True):
        assert allow_redirects is False
        if url == AUTH:
            return FakeResponse(200, {"access_token": "tok1", "expires_in": 900})
        assert url == API and headers["Authorization"] == "Bearer tok1"
        query, variables = json["query"], json.get("variables") or {}
        self.calls.append({"query": query, "variables": variables})
        if self.error:
            return FakeResponse(200, {"data": None, "errors": [{"message": self.error}]})
        idx = int(variables.get("after") or 0)
        nodes = self.pages[idx]
        has_next = idx + 1 < len(self.pages)
        return FakeResponse(200, {"data": {"cloudResourcesV2": {
            "nodes": nodes, "pageInfo": {"hasNextPage": has_next, "endCursor": str(idx + 1) if has_next else None}}}})


@pytest.fixture
def fake(monkeypatch, tmp_path) -> FakeWiz:
    f = FakeWiz()
    monkeypatch.setattr(wiz_client.requests, "post", f)
    monkeypatch.setattr(wiz_client.time, "sleep", lambda s: None)
    monkeypatch.setattr(wiz_client, "load_dotenv", lambda *a, **k: False)
    for k in ("WIZ_INVENTORY_RESOURCE_TYPES", "WIZ_INVENTORY_CLOUD_ACCOUNT_IDS", "WIZ_INVENTORY_PROJECT_IDS",
              "WIZ_ENVIRONMENT_TAG_KEYS", "WIZ_OWNER_TAG_KEYS", "WIZ_MAX_RECORDS", "WIZ_PAGE_SIZE",
              "WIZ_INVENTORY_INCLUDE_TAGS", "WIZ_RESOURCE_INCLUSIONS", "WIZ_RESOURCE_EXCLUSIONS"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("WIZ_CLIENT_ID", "id")
    monkeypatch.setenv("WIZ_CLIENT_SECRET", SECRET)
    monkeypatch.setenv("WIZ_API_ENDPOINT_URL", API)
    monkeypatch.setenv("WIZ_AUTH_URL", AUTH)
    monkeypatch.setenv("WIZ_MIN_REQUEST_INTERVAL", "0")
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
    return f


def load() -> Any:
    spec = importlib.util.spec_from_file_location("wiz_inventory_under_test", WIZ / "inventory" / "fetcher.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run(tmp_path: Path) -> tuple[int, Dict[str, Any]]:
    module = load()
    code = wiz_client.run_fetcher(module.collect, "wiz_inventory.json", module.logger)
    return code, json.loads((tmp_path / "wiz_inventory.json").read_text())


def vm(rid: str, *, tags=None, ips=None, owners=None, public=False) -> Dict[str, Any]:
    return {
        "id": rid, "name": f"vm-{rid}", "externalId": f"arn:aws:ec2:us-gov-west-1:111111111111:instance/i-{rid}",
        "providerUniqueId": f"i-{rid}", "type": "VIRTUAL_MACHINE", "nativeType": "virtualMachine",
        "cloudPlatform": "AWS", "status": "Active", "region": "us-gov-west-1",
        "firstSeen": "2026-09-01T00:00:00Z", "lastSeen": "2026-10-06T00:00:00Z",
        "isAccessibleFromInternet": public, "hasSensitiveData": False,
        "tags": tags or [],
        "cloudAccount": {"externalId": "111111111111", "name": "gov-prod"},
        "resourceGroup": None,
        "technology": {"name": "AWS EC2 Instance"},
        "owners": owners or [],
        "typeFields": {"__typename": "CloudResourceV2VirtualMachine", "instanceType": "m6i.large",
                       "operatingSystem": "LINUX", "ipAddresses": ips if ips is not None else ["10.0.0.5"],
                       "image": {"name": "ami-hardened"}, "kubernetesCluster": None},
    }


def image(rid: str) -> Dict[str, Any]:
    n = vm(rid)
    n.update({"type": "CONTAINER_IMAGE", "externalId": f"sha256:{rid}", "providerUniqueId": None,
              "technology": None,
              "typeFields": {"__typename": "CloudResourceV2ContainerImage",
                             "operatingSystemDistribution": {"name": "Alpine Linux"}}})
    return n


def test_records_shaped_for_the_inventory_pipeline(fake, tmp_path):
    fake.pages = [
        [vm("1", tags=[{"key": "environment", "value": "prod"}, {"key": "OWNER", "value": "platform-team"}],
            ips=["10.0.0.5", "10.0.0.6"], public=True)],
        [vm("2", owners=[{"graphEntity": {"name": "jane.doe"}}]), image("3")],
    ]
    code, ev = run(tmp_path)
    assert code == 0 and ev["status"] == "success" and ev["record_count"] == 3
    recs = {r["unique_asset_identifier"]: r for r in ev["data"]}

    one = recs["1"]   # keyed by the Wiz resource id; the cloud's own ID is external_id
    assert one["external_id"] == "arn:aws:ec2:us-gov-west-1:111111111111:instance/i-1"
    assert one["provider_unique_id"] == "i-1" and one["asset_type"] == "VIRTUAL_MACHINE"
    assert one["environment"] == "prod" and one["owner"] == "platform-team"   # tag keys case-insensitive
    assert one["tags"] == []   # tags are opt-in; environment and owner are still read from them
    assert one["ip_addresses"] == ["10.0.0.5", "10.0.0.6"] and one["primary_ip_address"] == "10.0.0.5"
    assert one["public"] is True and one["operating_system"] == "LINUX" and one["image"] == "ami-hardened"
    assert one["cloud_account_id"] == "111111111111"

    assert recs["2"]["owner"] == "jane.doe" and recs["2"]["environment"] is None   # Wiz's own owner as fallback
    assert recs["3"]["operating_system"] == "Alpine Linux" and recs["3"]["primary_ip_address"] is None

    a = ev["analysis"]
    assert a["resource_count"] == 3 and a["by_asset_type"] == {"VIRTUAL_MACHINE": 2, "CONTAINER_IMAGE": 1}
    assert a["internet_accessible_count"] == 1 and a["missing_environment_count"] == 2
    assert SECRET not in json.dumps(ev)


def test_every_record_has_the_same_keys(fake, tmp_path):
    fake.pages = [[vm("1"), image("2")]]
    _, ev = run(tmp_path)
    assert len({tuple(r) for r in ev["data"]}) == 1


def test_default_filter_is_the_type_list(fake, tmp_path):
    fake.pages = [[vm("1")]]
    run(tmp_path)
    assert fake.calls[0]["variables"]["filterBy"] == {"type": {"equals": load().DEFAULT_RESOURCE_TYPES}}


def test_account_and_project_filters(fake, tmp_path, monkeypatch):
    monkeypatch.setenv("WIZ_INVENTORY_RESOURCE_TYPES", "virtual_machine, db_server")
    monkeypatch.setenv("WIZ_INVENTORY_CLOUD_ACCOUNT_IDS", "111111111111,222222222222")
    monkeypatch.setenv("WIZ_INVENTORY_PROJECT_IDS", "proj-a")
    fake.pages = [[vm("1")]]
    code, ev = run(tmp_path)
    assert code == 0
    assert fake.calls[0]["variables"]["filterBy"] == {
        "type": {"equals": ["VIRTUAL_MACHINE", "DB_SERVER"]},
        "cloudAccountV2": {"externalId": {"equals": ["111111111111", "222222222222"]}},
        "project": {"idV2": {"equals": ["proj-a"]}},
    }
    assert ev["scope"]["project_ids"] == ["proj-a"]


def test_all_types_sends_no_type_filter(fake, tmp_path, monkeypatch):
    monkeypatch.setenv("WIZ_INVENTORY_RESOURCE_TYPES", "ALL")
    fake.pages = [[vm("1")]]
    code, _ = run(tmp_path)
    assert code == 0 and fake.calls[0]["variables"]["filterBy"] == {}


def test_wiz_error_fails_the_run_and_says_why(fake, tmp_path):
    fake.error = "access denied, at least one of the following is required: [read:resources]"
    code, ev = run(tmp_path)
    assert code == 1 and ev["api_failures"]
    assert "access denied" in json.loads((tmp_path / "status.json").read_text())["error"]


def test_record_cap_is_a_failure(fake, tmp_path, monkeypatch):
    monkeypatch.setenv("WIZ_MAX_RECORDS", "2")
    fake.pages = [[vm("1"), vm("2")], [vm("3")]]
    code, ev = run(tmp_path)
    assert code == 1 and ev["api_failures"][0]["type"] == "RecordCapReached"


def test_duplicates_keep_the_newest_copy_and_are_counted(fake, tmp_path):
    fake.pages = [[vm("1"), vm("2")], [vm("2", public=True)]]
    code, ev = run(tmp_path)
    assert code == 0 and ev["record_count"] == 2 and ev["analysis"]["duplicates_collapsed"] == 1
    assert {r["unique_asset_identifier"]: r for r in ev["data"]}["2"]["public"] is True


def test_tags_are_copied_only_when_asked(fake, tmp_path, monkeypatch):
    monkeypatch.setenv("WIZ_INVENTORY_INCLUDE_TAGS", "true")
    fake.pages = [[vm("1", tags=[{"key": "Owner", "value": "x"}, {"key": "team", "value": ""}])]]
    _, ev = run(tmp_path)
    assert ev["data"][0]["tags"] == ["Owner=x", "team"] and ev["scope"]["tags_included"] is True


def _tagged_estate():
    return [[
        vm("1", tags=[{"key": "Boundary", "value": "FedRAMP"}]),
        vm("2", tags=[{"key": "boundary", "value": "fedramp"}, {"key": "Environment", "value": "dev"}]),
        vm("3", tags=[{"key": "Boundary", "value": "Corporate"}]),
        vm("4", tags=[{"key": "Cost Center", "value": "Shared, East"}]),
        vm("5"),
    ]]


def _ids(ev):
    return [r["unique_asset_identifier"] for r in ev["data"]]


def test_inclusions_keep_only_matching_resources(fake, tmp_path, monkeypatch):
    monkeypatch.setenv("WIZ_RESOURCE_INCLUSIONS", "tag:Boundary=FedRAMP")
    fake.pages = _tagged_estate()
    code, ev = run(tmp_path)
    assert code == 0 and _ids(ev) == ["1", "2"]
    a = ev["analysis"]
    assert a["not_included_resources"] == 3 and a["excluded_resources"] == 0
    assert a["resource_inclusion_patterns"] == ["tag:Boundary=FedRAMP"]
    assert a["resource_inclusion_patterns_unmatched"] == []
    # The Wiz query itself is unchanged: scoping runs on returned tags.
    assert fake.calls[0]["variables"]["filterBy"] == {"type": {"equals": load().DEFAULT_RESOURCE_TYPES}}


def test_exclusions_win_over_inclusions(fake, tmp_path, monkeypatch):
    monkeypatch.setenv("WIZ_RESOURCE_INCLUSIONS", "tag:Boundary=FedRAMP")
    monkeypatch.setenv("WIZ_RESOURCE_EXCLUSIONS", "tag:environment=DEV")
    fake.pages = _tagged_estate()
    _, ev = run(tmp_path)
    assert _ids(ev) == ["1"]
    assert ev["analysis"]["excluded_resources"] == 1 and ev["analysis"]["not_included_resources"] == 3


def test_exclusions_alone_and_bare_name_matches_any_value(fake, tmp_path, monkeypatch):
    monkeypatch.setenv("WIZ_RESOURCE_EXCLUSIONS", "tag:Environment")
    fake.pages = _tagged_estate()
    _, ev = run(tmp_path)
    assert _ids(ev) == ["1", "3", "4", "5"]


def test_value_globs_and_quoted_names(fake, tmp_path, monkeypatch):
    monkeypatch.setenv("WIZ_RESOURCE_INCLUSIONS", 'tag:Boundary=Fed*, tag:"Cost Center"="Shared, East"')
    fake.pages = _tagged_estate()
    _, ev = run(tmp_path)
    assert _ids(ev) == ["1", "2", "4"]
    assert ev["analysis"]["resource_inclusion_patterns"] == ["tag:Boundary=Fed*", 'tag:"Cost Center"="Shared, East"']


def test_a_glob_in_a_name_is_literal(fake, tmp_path, monkeypatch):
    monkeypatch.setenv("WIZ_RESOURCE_INCLUSIONS", "tag:Bound*")
    fake.pages = _tagged_estate()
    _, ev = run(tmp_path)
    assert _ids(ev) == [] and ev["analysis"]["resource_inclusion_patterns_unmatched"] == ["tag:Bound*"]


def test_unmatched_patterns_are_listed(fake, tmp_path, monkeypatch):
    monkeypatch.setenv("WIZ_RESOURCE_INCLUSIONS", "tag:Boundary=FedRAMP,tag:Boundry=FedRAMP")
    monkeypatch.setenv("WIZ_RESOURCE_EXCLUSIONS", "tag:Scope=Out")
    fake.pages = _tagged_estate()
    _, ev = run(tmp_path)
    assert ev["analysis"]["resource_inclusion_patterns_unmatched"] == ["tag:Boundry=FedRAMP"]
    assert ev["analysis"]["resource_exclusion_patterns_unmatched"] == ["tag:Scope=Out"]


def test_an_inclusion_matching_only_excluded_resources_is_not_unmatched(fake, tmp_path, monkeypatch):
    monkeypatch.setenv("WIZ_RESOURCE_INCLUSIONS", "tag:Environment, tag:Boundary=FedRAMP")
    monkeypatch.setenv("WIZ_RESOURCE_EXCLUSIONS", "tag:Environment")
    fake.pages = _tagged_estate()
    _, ev = run(tmp_path)
    assert _ids(ev) == ["1"]
    assert ev["analysis"]["resource_inclusion_patterns_unmatched"] == []
    assert ev["analysis"]["resource_exclusion_patterns_unmatched"] == []


def test_no_patterns_keep_everything(fake, tmp_path):
    fake.pages = _tagged_estate()
    _, ev = run(tmp_path)
    a = ev["analysis"]
    assert ev["record_count"] == 5 and a["excluded_resources"] == 0 and a["not_included_resources"] == 0
    assert a["resource_inclusion_patterns"] == [] and a["resource_exclusion_patterns"] == []


def test_scoping_that_leaves_nothing_is_empty_not_a_failure(fake, tmp_path, monkeypatch):
    monkeypatch.setenv("WIZ_RESOURCE_INCLUSIONS", "tag:NoSuchTag")
    fake.pages = _tagged_estate()
    code, ev = run(tmp_path)
    assert code == 0 and ev["record_count"] == 0 and ev["status"] == "partial_or_empty"
    assert "left out every one" in ev["message"]


@pytest.mark.parametrize("setting", ["Boundary=FedRAMP", "rg:prod", "tag:=x", "tag:", 'tag:"Boundary=x',
                                     "tag:Boundary=FedRAMP,Environment"])
@pytest.mark.parametrize("var", ["WIZ_RESOURCE_INCLUSIONS", "WIZ_RESOURCE_EXCLUSIONS"])
def test_a_malformed_pattern_fails_before_any_query(fake, tmp_path, monkeypatch, var, setting):
    monkeypatch.setenv(var, setting)
    fake.pages = _tagged_estate()
    code, ev = run(tmp_path)
    assert code != 0 and not ev.get("data")
    assert fake.calls == []  # no GraphQL query was sent


def test_none_and_odd_tag_shapes_do_not_crash_scoping(fake, tmp_path, monkeypatch):
    monkeypatch.setenv("WIZ_RESOURCE_INCLUSIONS", "tag:Boundary, tag:Empty=")
    odd = vm("2")
    odd["tags"] = [None, "x", {"key": None, "value": None}, {"key": "Boundary", "value": 1}]
    no_tags = vm("3")
    no_tags["tags"] = None
    empty_value = vm("4", tags=[{"key": "Empty", "value": None}])
    fake.pages = [[vm("1", tags=[{"key": "Boundary", "value": "x"}]), odd, no_tags, empty_value]]
    code, ev = run(tmp_path)
    assert code == 0 and _ids(ev) == ["1", "2", "4"]


def test_scoping_does_not_copy_tags_into_records(fake, tmp_path, monkeypatch):
    monkeypatch.setenv("WIZ_RESOURCE_INCLUSIONS", "tag:Boundary")
    fake.pages = _tagged_estate()
    _, ev = run(tmp_path)
    assert all(r["tags"] == [] for r in ev["data"])


def test_a_failed_collection_with_scoping_still_ships_no_records(fake, tmp_path, monkeypatch):
    monkeypatch.setenv("WIZ_RESOURCE_INCLUSIONS", "tag:Boundary")
    no_id = vm("x")
    no_id["id"] = None
    fake.pages = [[vm("1", tags=[{"key": "Boundary", "value": "FedRAMP"}]), no_id]]
    code, ev = run(tmp_path)
    assert code == 1 and ev["data"] == [] and ev["records_included"] is False


def test_resource_without_id_fails_the_run_and_ships_no_records(fake, tmp_path):
    no_id = vm("x")
    no_id["id"] = None
    fake.pages = [[vm("1"), no_id, "not-a-node"]]
    code, ev = run(tmp_path)
    assert code == 1 and ev["api_failures"][0]["type"] == "MalformedResource"
    assert "2 resource(s)" in ev["api_failures"][0]["message"]
    assert ev["data"] == [] and ev["records_included"] is False and ev["record_count"] == 1


def test_off_schema_fields_do_not_lose_the_inventory(fake, tmp_path):
    odd = vm("2")
    odd["typeFields"] = ["not", "a", "dict"]
    odd["owners"] = ["not-a-dict"]
    weird_ips = vm("3")
    weird_ips["typeFields"]["ipAddresses"] = "8.8.8.8"
    fake.pages = [[vm("1"), odd, weird_ips]]
    code, ev = run(tmp_path)
    assert code == 0 and ev["record_count"] == 3
    recs = {r["unique_asset_identifier"]: r for r in ev["data"]}
    assert recs["2"]["operating_system"] is None and recs["2"]["owner"] is None
    assert recs["3"]["ip_addresses"] == [] and recs["3"]["primary_ip_address"] is None


def test_a_failed_collection_ships_counts_but_no_records(fake, tmp_path, monkeypatch):
    monkeypatch.setenv("WIZ_MAX_RECORDS", "2")
    fake.pages = [[vm("1"), vm("2")], [vm("3")]]
    code, ev = run(tmp_path)
    assert code == 1 and ev["data"] == [] and ev["analysis"]["resource_count"] == 2
    assert ev["status"] == "error" and "records withheld" in ev["message"]


def test_mass_duplicate_ids_fail_the_run(fake, tmp_path):
    fake.pages = [[vm("same") for _ in range(50)]]
    code, ev = run(tmp_path)
    assert code == 1 and ev["api_failures"][0]["type"] == "DuplicateIds" and ev["data"] == []


def test_odd_types_in_summary_fields_do_not_crash(fake, tmp_path):
    odd = vm("1")
    odd["type"], odd["region"] = {"x": 1}, ["us"]
    fake.pages = [[odd, vm("2")]]
    code, ev = run(tmp_path)
    assert code == 0 and ev["analysis"]["by_region"] == {"us-gov-west-1": 1, "unknown": 1}
    # An off-schema type still leaves a non-empty asset_type, so the inventory stays sendable.
    assert ev["analysis"]["by_asset_type"] == {"CLOUD_RESOURCE": 1, "VIRTUAL_MACHINE": 1}
    assert inventory.check(ev, code)["complete"] is True


@pytest.mark.parametrize("value", [None, ""])
def test_asset_type_is_never_empty(fake, tmp_path, value):
    untyped = vm("1")
    untyped["type"] = value
    fake.pages = [[untyped]]
    code, ev = run(tmp_path)
    assert code == 0 and ev["data"][0]["asset_type"] == load().FALLBACK_ASSET_TYPE
    assert inventory.payload_problems(ev) == []


def test_the_unique_id_is_unique_even_when_the_cloud_id_repeats(fake, tmp_path):
    """Two Wiz resources can share a cloud ID (an image in two registries); their Wiz ids differ."""
    a, b = image("a"), image("b")
    b["externalId"] = a["externalId"]
    fake.pages = [[a, b]]
    code, ev = run(tmp_path)
    assert code == 0 and sorted(r["unique_asset_identifier"] for r in ev["data"]) == ["a", "b"]
    assert inventory.check(ev, code)["complete"] is True


def test_empty_inventory_is_not_a_failure(fake, tmp_path):
    code, ev = run(tmp_path)
    assert code == 0 and ev["status"] == "partial_or_empty" and "read:resources" in ev["message"]
    # ...but it is not sent: a pipeline would read it as an empty estate.
    assert inventory.check(ev, code)["incomplete_because"] == ["it holds no records"]


def test_a_clean_run_meets_the_inventory_contract(fake, tmp_path):
    """kind: inventory — the verdict the uploader acts on (framework/inventory.py)."""
    fake.pages = [[vm("1"), vm("2")], [image("3")]]
    code, ev = run(tmp_path)
    assert inventory.check(ev, code) == {"records": 3, "records_included": True, "complete": True,
                                         "by_asset_type": {"VIRTUAL_MACHINE": 2, "CONTAINER_IMAGE": 1}}


def test_a_failed_run_is_not_sent(fake, tmp_path):
    fake.error = "access denied, at least one of the following is required: [read:resources]"
    code, ev = run(tmp_path)
    assert inventory.check(ev, code)["complete"] is False


def test_the_fetcher_is_a_pipeline_inventory():
    fetcher = discover_fetchers(REPO_ROOT)["wiz_inventory"]
    assert fetcher.is_inventory and fetcher.is_pipeline
    assert (fetcher.pipeline.type, fetcher.pipeline.id_scheme) == ("inventory", "wiz-resource-id")


def test_the_unique_id_joins_the_vulnerability_report():
    """wiz-resource-id: the inventory's unique ID is the value wiz_vulnerability_findings writes as Asset ID.

    Both are the Wiz id of the resource (cloudResourcesV2 id, vulnerabilityFindings vulnerableAsset.id), so
    a vulnerability preset can link findings to this inventory on the Asset ID column.
    """
    spec = importlib.util.spec_from_file_location("wiz_vuln_under_test", WIZ / "vulnerability_findings" / "fetcher.py")
    vuln = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(vuln)
    resource = vm("res-1")
    record = load().shape(resource, [], [], False)
    row = vuln.flatten_vulnerability({"vulnerableAsset": {"id": resource["id"],
                                                          "providerUniqueId": resource["providerUniqueId"]}})
    assert row["Asset ID"] == record["unique_asset_identifier"]


def test_queries_are_read_only():
    m = load()
    wiz_client.WizClient._assert_read_only(m.RESOURCES_QUERY)
    assert m.RESOURCES_QUERY.count("{") == m.RESOURCES_QUERY.count("}")
