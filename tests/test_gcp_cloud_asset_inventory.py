"""gcp_cloud_asset_inventory: the inventory records and their contract, and main() against a fake Cloud Asset API."""

from __future__ import annotations

import pytest
import yaml

from framework import inventory
from tests.gcp_fake import (
    GCP,
    ApiError,
    gcp_fake_fixture,  # noqa: F401
    load_fetcher,
    permission_denied,
    service_disabled,
    unknown_fields,
)

fetcher = load_fetcher("cloud_asset_inventory")

NUMBER = "projects/123456789012"
PROJECT_PARENT = "//cloudresourcemanager.googleapis.com/projects/123456789012"
ANCESTORS = [NUMBER, "folders/5432", "organizations/1234"]
SECRET = "hunter2-secret-value"

RUN = "//run.googleapis.com/projects/proj-a/locations/us-east4/services/api"
BUCKET = "//storage.googleapis.com/proj-a-uploads"
PROJECT = "//cloudresourcemanager.googleapis.com/projects/proj-a"
BUILD = "//cloudbuild.googleapis.com/projects/123456789012/locations/us-east4/builds/b-1"
GONE = "//pubsub.googleapis.com/projects/proj-a/topics/deleted-yesterday"


def asset(name: str, asset_type: str, location: str | None = "us-east4", **data) -> dict:
    """An Asset as assets.list returns it with contentType=RESOURCE."""
    resource = {"version": "v1", "discoveryName": asset_type.rsplit("/", 1)[-1], "parent": PROJECT_PARENT, "data": data}
    if location:
        resource["location"] = location
    return {"name": name, "assetType": asset_type, "resource": resource, "ancestors": list(ANCESTORS),
            "updateTime": "2026-12-01T08:30:00.123456Z"}


RUN_ASSET = asset(RUN, "run.googleapis.com/Service", spec={"template": {"spec": {"containers": [
    {"image": "us-docker.pkg.dev/proj-a/app/api", "env": [{"name": "DB_PASSWORD", "value": SECRET}]}]}}})
BUCKET_ASSET = asset(BUCKET, "storage.googleapis.com/Bucket", "US", labels={"owner": "from-resource-data"})
PROJECT_ASSET = {**asset(PROJECT, "cloudresourcemanager.googleapis.com/Project", None),
                 "resource": {"version": "v3", "discoveryName": "Project", "parent": "//cloudresourcemanager.googleapis.com/folders/5432",
                              "data": {"projectId": "proj-a"}}}
BUILD_ASSET = asset(BUILD, "cloudbuild.googleapis.com/Build", substitutions={"_DEPLOY_TOKEN": SECRET})

RUN_FOUND = {
    "name": RUN, "assetType": "run.googleapis.com/Service", "project": NUMBER, "folders": ["folders/5432"],
    "organization": "organizations/1234", "displayName": "api", "location": "us-east4",
    "description": f"internal notes {SECRET}", "additionalAttributes": {"note": SECRET},
    "labels": {"owner": "platform-team", "criticality": "high"}, "createTime": "2026-05-01T10:00:00Z",
    "updateTime": "2026-12-01T08:30:00Z", "state": "ACTIVE", "parentFullResourceName": PROJECT_PARENT,
    "parentAssetType": "cloudresourcemanager.googleapis.com/Project",
}
BUCKET_FOUND = {"name": BUCKET, "assetType": "storage.googleapis.com/Bucket", "project": NUMBER, "location": "us",
                "labels": {"owner": "data-team"}, "createTime": "2026-04-01T00:00:00Z",
                "parentAssetType": "cloudresourcemanager.googleapis.com/Project"}
PROJECT_FOUND = {"name": PROJECT, "assetType": "cloudresourcemanager.googleapis.com/Project", "displayName": "Proj A",
                 "state": "ACTIVE", "createTime": "2026-01-15T00:00:00Z"}
GONE_FOUND = {"name": GONE, "assetType": "pubsub.googleapis.com/Topic", "project": NUMBER}

PROJECT_FEED = {
    "name": f"{NUMBER}/feeds/new-resources", "assetTypes": ["run.googleapis.com.*", ".*Instance"],
    "contentType": "RESOURCE", "condition": {"expression": "!temporal_asset.deleted", "title": "created or changed"},
    "feedOutputConfig": {"pubsubDestination": {"topic": "projects/proj-a/topics/asset-changes"}},
}
ORG_FEED = {"name": "organizations/1234/feeds/org-wide", "assetNames": [PROJECT],
            "feedOutputConfig": {"pubsubDestination": {"topic": "projects/sec-ops/topics/org-assets"}}}

ASSETS = [RUN_ASSET, BUCKET_ASSET, PROJECT_ASSET, BUILD_ASSET]
FOUND = [RUN_FOUND, BUCKET_FOUND, PROJECT_FOUND, GONE_FOUND]


def route_api(fake, *, assets=None, search=None, feeds=None, folder_feeds=None, org_feeds=None):
    """Every route a full run needs. Each read is two pages unless a test gives its own responses."""
    fake.on(r"/v1/projects/proj-a/assets\?", *(assets or (
        {"assets": [RUN_ASSET, BUCKET_ASSET], "nextPageToken": "page2", "readTime": "2026-12-28T12:00:00Z"},
        {"assets": [PROJECT_ASSET, BUILD_ASSET], "readTime": "2026-12-28T12:00:00Z"})))
    fake.on(r"/v1/projects/proj-a:searchAllResources", *(search or (
        {"results": [RUN_FOUND, GONE_FOUND], "nextPageToken": "next"}, {"results": [BUCKET_FOUND, PROJECT_FOUND]})))
    fake.on(r"/v1/projects/proj-a/feeds", feeds or {"feeds": [PROJECT_FEED]})
    fake.on(r"/v1/folders/5432/feeds", folder_feeds or {})
    fake.on(r"/v1/organizations/1234/feeds", org_feeds or {"feeds": [ORG_FEED]})
    return fake


def assert_withheld(code, payload, status):
    assert code == 1
    assert payload["records_included"] is False and payload["data"] == [] and payload["record_count"] == 0
    assert payload["metadata"]["partial_failure"] is True
    assert payload["summary"]["inventory_complete"] is False and payload["summary"]["total_resources"] is None
    assert payload["results"]["feeds"] == [] and payload["results"]["excluded"] == []
    assert inventory.check(payload, code)["complete"] is False
    assert status["error"].startswith("inventory incomplete, records withheld: ")


# --- pure transforms (no SDK) ---

def test_a_record_carries_what_the_capabilities_read():
    assert fetcher.record(RUN_ASSET, RUN_FOUND, owner_key="owner", criticality_key="criticality") == {
        "unique_asset_identifier": RUN,
        "asset_type": "run.googleapis.com/Service",
        "name": "api",
        "display_name": "api",
        "service": "run.googleapis.com",
        "location": "us-east4",
        "project": NUMBER,
        "folders": ["folders/5432"],
        "organization": "organizations/1234",
        "parent_full_resource_name": PROJECT_PARENT,
        "parent_asset_type": "cloudresourcemanager.googleapis.com/Project",
        "create_time": "2026-05-01T10:00:00Z",
        "update_time": "2026-12-01T08:30:00.123456Z",
        "state": "ACTIVE",
        "in_search_results": True,
        "labels": {"owner": "platform-team", "criticality": "high"},
        "owner_label": "platform-team",
        "criticality_label": "high",
    }


def test_a_resource_search_did_not_return_keeps_its_record_with_unknown_labels():
    record = fetcher.record(BUILD_ASSET, None, owner_key="owner")
    assert record["unique_asset_identifier"] == BUILD and record["asset_type"] == "cloudbuild.googleapis.com/Build"
    assert (record["location"], record["project"], record["parent_full_resource_name"]) == (
        "us-east4", NUMBER, PROJECT_PARENT)
    assert record["in_search_results"] is False
    assert (record["labels"], record["owner_label"], record["create_time"], record["state"]) == (None, None, None, None)


def test_labels_come_from_search_and_an_empty_label_is_not_an_owner():
    # resource.data is never read, even where it holds a labels map.
    assert fetcher.record(BUCKET_ASSET, None)["labels"] is None
    assert fetcher.record(BUCKET_ASSET, BUCKET_FOUND, owner_key="owner")["labels"] == {"owner": "data-team"}
    assert fetcher.record(PROJECT_ASSET, PROJECT_FOUND)["labels"] == {}
    blank = fetcher.record(BUCKET_ASSET, {**BUCKET_FOUND, "labels": {"owner": ""}}, owner_key="owner")
    assert blank["owner_label"] is None
    no_key = fetcher.record(RUN_ASSET, RUN_FOUND)
    assert (no_key["owner_label"], no_key["criticality_label"]) == (None, None)


def test_every_record_has_the_same_keys_and_no_configuration_value():
    records = fetcher.records_from(ASSETS, FOUND, owner_key="owner", criticality_key="criticality")
    assert len({frozenset(r) for r in records}) == 1
    assert [r["unique_asset_identifier"] for r in records] == sorted(a["name"] for a in ASSETS)
    assert SECRET not in repr(records) and "from-resource-data" not in repr(records)
    assert all(isinstance(r["asset_type"], str) and r["asset_type"] for r in records)


def test_an_asset_without_a_name_or_a_repeated_name_withholds_the_inventory():
    with pytest.raises(fetcher.Incomplete, match="without a name"):
        fetcher.records_from([{"assetType": "run.googleapis.com/Service"}], [])
    with pytest.raises(fetcher.Incomplete, match="1 asset name"):
        fetcher.records_from([RUN_ASSET, BUCKET_ASSET, RUN_ASSET], [])


def test_an_asset_without_a_type_still_gets_one():
    record = fetcher.record({"name": "//example.googleapis.com/things/x"}, None)
    assert (record["asset_type"], record["service"], record["name"]) == ("gcp_resource", None, "x")
    assert (record["project"], record["folders"], record["organization"]) == (None, [], None)


def test_the_hierarchy_is_read_from_the_ancestors_then_from_search():
    assert fetcher.hierarchy(ANCESTORS) == {
        "project": NUMBER, "folders": ["folders/5432"], "organization": "organizations/1234"}
    assert fetcher.hierarchy(None, RUN_FOUND) == {
        "project": NUMBER, "folders": ["folders/5432"], "organization": "organizations/1234"}
    assert fetcher.project_ancestors(ASSETS) == ["folders/5432", "organizations/1234"]
    assert fetcher.project_ancestors([{"name": "x", "ancestors": [NUMBER]}]) == []
    assert fetcher.project_ancestors([{"name": "x"}]) is None


def test_exclusion_patterns_match_asset_types_without_case():
    patterns = fetcher.exclusion_patterns(" cloudbuild.googleapis.com/Build, SERVICEUSAGE.googleapis.com/* k8s.io/Pod ")
    assert patterns == ["cloudbuild.googleapis.com/Build", "SERVICEUSAGE.googleapis.com/*", "k8s.io/Pod"]
    assert fetcher.excluded_by("serviceusage.googleapis.com/Service", patterns) == "SERVICEUSAGE.googleapis.com/*"
    assert fetcher.excluded_by("run.googleapis.com/Service", patterns) is None
    assert fetcher.exclusion_patterns(None) == []
    in_scope, excluded, unmatched = fetcher.split_scope(fetcher.records_from(ASSETS, FOUND), patterns)
    assert [r["unique_asset_identifier"] for r in in_scope] == [PROJECT, RUN, BUCKET]
    assert excluded == [{"asset_type": "cloudbuild.googleapis.com/Build", "pattern": "cloudbuild.googleapis.com/Build",
                         "resources": 1}]
    assert unmatched == ["SERVICEUSAGE.googleapis.com/*", "k8s.io/Pod"]


def test_a_feed_record_names_what_it_watches_and_where_it_publishes():
    assert fetcher.feed_record(PROJECT_FEED) == {
        "name": f"{NUMBER}/feeds/new-resources", "feed_id": "new-resources", "scope": "project",
        "asset_types": [".*Instance", "run.googleapis.com.*"], "asset_names": [], "content_type": "RESOURCE",
        "pubsub_topic": "projects/proj-a/topics/asset-changes", "condition": "!temporal_asset.deleted"}
    org = fetcher.feed_record(ORG_FEED, "organizations/1234")
    assert (org["scope"], org["content_type"], org["condition"], org["asset_names"]) == (
        "organizations/1234", None, None, [PROJECT])


def full_summary(**overrides):
    records = fetcher.records_from(ASSETS, FOUND, owner_key="owner", criticality_key="criticality")
    in_scope, excluded, unmatched = fetcher.split_scope(records, ["cloudbuild.googleapis.com/*", "k8s.io/*"])
    feeds = [fetcher.feed_record(PROJECT_FEED), fetcher.feed_record(ORG_FEED, "organizations/1234")]
    args = dict(patterns=["cloudbuild.googleapis.com/*", "k8s.io/*"], unmatched=unmatched, search_only=1,
                owner_key="owner", criticality_key="criticality", ancestor_feeds_readable=True)
    return fetcher.summarize(in_scope, excluded, feeds, **{**args, **overrides})


def test_summary_counts_and_is_documented(assert_summary_documented):
    summary = full_summary()
    assert summary == {
        "inventory_complete": True,
        "total_resources": 4,
        "in_scope_resources": 3,
        "excluded_resources": 1,
        "asset_type_exclusion_patterns": ["cloudbuild.googleapis.com/*", "k8s.io/*"],
        "asset_type_exclusion_patterns_unmatched": ["k8s.io/*"],
        "asset_types": 3,
        "resources_by_asset_type": {"cloudresourcemanager.googleapis.com/Project": 1, "run.googleapis.com/Service": 1,
                                    "storage.googleapis.com/Bucket": 1},
        "resource_locations": ["US", "us-east4"],
        "resources_without_location": 1,
        "resources_not_in_search_results": 0,
        "asset_types_not_in_search_results": [],
        "search_results_not_listed": 1,
        "labeled_resources": 2,
        "unlabeled_resources": 1,
        "label_keys_in_use": ["criticality", "owner"],
        "owner_label_key": "owner",
        "resources_with_owner_label": 2,
        "resources_without_owner_label": 1,
        "asset_types_without_owner_label": ["cloudresourcemanager.googleapis.com/Project"],
        "criticality_label_key": "criticality",
        "resources_with_criticality_label": 1,
        "resources_by_criticality_label": {"high": 1},
        "total_feeds": 2,
        "project_feeds": 1,
        "ancestor_feeds": 1,
        "ancestor_feeds_readable": True,
        "feeds_with_resource_content": 1,
        "feed_pubsub_topics": ["projects/proj-a/topics/asset-changes", "projects/sec-ops/topics/org-assets"],
    }
    assert_summary_documented("gcp/cloud_asset_inventory", summary)


def test_summary_without_label_keys_makes_no_owner_claim():
    summary = full_summary(owner_key=None, criticality_key=None)
    for field in ("owner_label_key", "resources_with_owner_label", "resources_without_owner_label",
                  "asset_types_without_owner_label", "criticality_label_key", "resources_with_criticality_label",
                  "resources_by_criticality_label"):
        assert summary[field] is None, field
    assert summary["labeled_resources"] == 2 and summary["label_keys_in_use"] == ["criticality", "owner"]


def test_summary_counts_a_resource_with_unknown_labels_as_without_an_owner():
    records = fetcher.records_from(ASSETS, FOUND, owner_key="owner")
    summary = fetcher.summarize(records, owner_key="owner")
    assert summary["resources_not_in_search_results"] == 1
    assert summary["asset_types_not_in_search_results"] == ["cloudbuild.googleapis.com/Build"]
    assert (summary["resources_with_owner_label"], summary["resources_without_owner_label"]) == (2, 2)
    assert summary["unlabeled_resources"] == 1, "unknown labels are not counted as no labels"


def test_an_incomplete_summary_holds_the_same_fields_and_no_count():
    incomplete = fetcher.summarize(None, patterns=["k8s.io/*"], owner_key="owner")
    assert set(incomplete) == set(full_summary())
    assert incomplete["inventory_complete"] is False
    assert incomplete["asset_type_exclusion_patterns"] == ["k8s.io/*"] and incomplete["owner_label_key"] == "owner"
    kept = {"inventory_complete", "asset_type_exclusion_patterns", "owner_label_key", "criticality_label_key"}
    assert all(value is None for field, value in incomplete.items() if field not in kept)


def test_the_fetcher_declares_the_inventory_pipeline():
    spec = yaml.safe_load((GCP / "cloud_asset_inventory" / "fetcher.yaml").read_text())
    assert spec["kind"] == "inventory"
    assert spec["pipeline"] == {"type": "inventory", "id_scheme": "gcp-full-resource-name"}
    assert spec["evidence_set"]["reference_id"] == "EVD-GCP-CLOUD-ASSET-INVENTORY"
    assert {f["env"] for f in spec["config_schema"].values()} == {
        "GCP_ASSET_TYPE_EXCLUSIONS", "GCP_ASSET_OWNER_LABEL_KEY", "GCP_ASSET_CRITICALITY_LABEL_KEY"}


# --- main() through the discovery client (needs the gcp extra) ---

def test_fixtures_use_fields_the_api_defines(gcp_fake):
    for item in ASSETS:
        assert unknown_fields("cloudasset", "v1", "Asset", item) == []
    for item in FOUND:
        assert unknown_fields("cloudasset", "v1", "ResourceSearchResult", item) == []
    for item in (PROJECT_FEED, ORG_FEED):
        assert unknown_fields("cloudasset", "v1", "Feed", item) == []
    assert unknown_fields("cloudasset", "v1", "ListAssetsResponse",
                          {"assets": ASSETS, "nextPageToken": "t", "readTime": "2026-12-28T12:00:00Z"}) == []
    assert unknown_fields("cloudasset", "v1", "SearchAllResourcesResponse", {"results": FOUND, "nextPageToken": "t"}) == []
    assert unknown_fields("cloudasset", "v1", "ListFeedsResponse", {"feeds": [PROJECT_FEED]}) == []


def test_main_reads_every_page_and_writes_a_complete_inventory(gcp_fake, monkeypatch, tmp_path):
    route_api(gcp_fake)
    monkeypatch.setenv("GCP_ASSET_OWNER_LABEL_KEY", "owner")
    monkeypatch.setenv("GCP_ASSET_CRITICALITY_LABEL_KEY", "criticality")
    code, payload, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path, environment="prod")
    assert (code, status) == (0, None)

    listing = [c for c in gcp_fake.calls if "/assets?" in c]
    assert len(listing) == 2 and "pageToken=page2" in listing[1]
    assert all("contentType=RESOURCE" in c and "pageSize=1000" in c for c in listing)
    searching = [c for c in gcp_fake.calls if ":searchAllResources" in c]
    assert len(searching) == 2 and "pageToken=next" in searching[1] and "pageSize=500" in searching[0]
    assert [c.split("/v1/")[1].split("?")[0] for c in gcp_fake.calls if "/feeds" in c] == [
        "projects/proj-a/feeds", "folders/5432/feeds", "organizations/1234/feeds"]

    verdict = inventory.check(payload, code)
    assert verdict["complete"] is True, verdict
    assert verdict["by_asset_type"]["run.googleapis.com/Service"] == 1
    data = payload["data"]
    assert [r["unique_asset_identifier"] for r in data] == [BUILD, PROJECT, RUN, BUCKET]
    assert payload["record_count"] == 4 and payload["records_included"] is True
    assert len({frozenset(r) for r in data}) == 1, "every record must have the same keys"
    run = next(r for r in data if r["unique_asset_identifier"] == RUN)
    assert (run["labels"], run["owner_label"], run["criticality_label"], run["state"]) == (
        {"owner": "platform-team", "criticality": "high"}, "platform-team", "high", "ACTIVE")
    build = next(r for r in data if r["unique_asset_identifier"] == BUILD)
    assert (build["in_search_results"], build["labels"]) == (False, None)

    results = payload["results"]
    assert results["parent"] == "projects/proj-a" and results["inventory_source"] == "cloud_asset_inventory"
    assert (results["snapshot_read_time"], results["snapshot_read_time_last_page"]) == (
        "2026-12-28T12:00:00Z", "2026-12-28T12:00:00Z")
    assert (results["list_pages_read"], results["search_pages_read"], results["excluded"]) == (2, 2, [])
    assert [(f["scope"], f["feed_id"]) for f in results["feeds"]] == [
        ("organizations/1234", "org-wide"), ("project", "new-resources")]
    summary = payload["summary"]
    assert summary["inventory_complete"] is True and summary["in_scope_resources"] == 4
    assert summary["search_results_not_listed"] == 1 and summary["resources_not_in_search_results"] == 1
    assert (summary["resources_with_owner_label"], summary["resources_without_owner_label"]) == (2, 2)
    assert (summary["total_feeds"], summary["ancestor_feeds_readable"]) == (2, True)
    metadata = payload["metadata"]
    assert (metadata["project"], metadata["environment"]) == ("proj-a", "prod")
    assert metadata["partial_failure"] is False and metadata["api_failures"] == []
    assert "skipped_calls" not in metadata

    written = tmp_path / "evidence" / "gcp_cloud_asset_inventory_proj-a.json"
    assert written.exists()
    text = written.read_text()
    assert SECRET not in text and "from-resource-data" not in text and "DB_PASSWORD" not in text
    gcp_fake.assert_clean()
    assert gcp_fake.scopes_asked == [["https://www.googleapis.com/auth/cloud-platform"]]


def test_excluded_asset_types_get_no_record_and_are_counted(gcp_fake, monkeypatch, tmp_path):
    route_api(gcp_fake)
    monkeypatch.setenv("GCP_ASSET_TYPE_EXCLUSIONS", "cloudbuild.googleapis.com/*, k8s.io/*")
    code, payload, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 0 and inventory.check(payload, code)["complete"] is True
    assert BUILD not in [r["unique_asset_identifier"] for r in payload["data"]] and payload["record_count"] == 3
    assert payload["results"]["excluded"] == [
        {"asset_type": "cloudbuild.googleapis.com/Build", "pattern": "cloudbuild.googleapis.com/*", "resources": 1}]
    summary = payload["summary"]
    assert (summary["total_resources"], summary["in_scope_resources"], summary["excluded_resources"]) == (4, 3, 1)
    assert summary["asset_type_exclusion_patterns_unmatched"] == ["k8s.io/*"]
    assert summary["owner_label_key"] is None and summary["resources_without_owner_label"] is None


def test_an_api_that_is_not_enabled_fails_the_inventory(gcp_fake, monkeypatch, tmp_path):
    """Unlike an evidence fetcher: the project has resources whether or not this API is on, so nothing is tolerated."""
    gcp_fake.on(r"/assets", service_disabled("cloudasset.googleapis.com"))
    code, payload, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert_withheld(code, payload, status)
    assert status["code"] == "not_authorized" and "cloudasset.googleapis.com" in status["error"]
    assert "skipped_calls" not in payload["metadata"]
    assert len(gcp_fake.calls) == 1


def test_a_denied_list_fails_the_run_and_says_why(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/assets", permission_denied("cloudasset.assets.listResource"))
    code, payload, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert_withheld(code, payload, status)
    assert status["code"] == "not_authorized" and "cloudasset.assets.list" in status["error"]
    assert [f["operation"] for f in payload["metadata"]["api_failures"]] == ["cloudasset.assets.list"]


def test_a_list_page_that_fails_part_way_withholds_every_record(gcp_fake, monkeypatch, tmp_path):
    route_api(gcp_fake, assets=({"assets": [RUN_ASSET, BUCKET_ASSET], "nextPageToken": "page2"},
                                permission_denied("cloudasset.assets.listResource")))
    code, payload, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert_withheld(code, payload, status)
    assert not any(":searchAllResources" in c for c in gcp_fake.calls)


def test_a_search_page_that_fails_part_way_withholds_every_record(gcp_fake, monkeypatch, tmp_path):
    route_api(gcp_fake, search=({"results": [RUN_FOUND], "nextPageToken": "next"},
                                permission_denied("cloudasset.assets.searchAllResources")))
    code, payload, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert_withheld(code, payload, status)
    assert [f["operation"] for f in payload["metadata"]["api_failures"]] == ["cloudasset.searchAllResources"]


def test_a_repeated_asset_name_withholds_every_record(gcp_fake, monkeypatch, tmp_path):
    route_api(gcp_fake, assets=({"assets": [RUN_ASSET, BUCKET_ASSET], "nextPageToken": "page2"},
                                {"assets": [RUN_ASSET]}))
    code, payload, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert_withheld(code, payload, status)
    assert [f["operation"] for f in payload["metadata"]["api_failures"]] == ["inventory records"]


def test_a_read_that_does_not_end_fails_and_is_never_cut_short(gcp_fake, monkeypatch, tmp_path):
    monkeypatch.setattr(fetcher, "MAX_PAGES", 1)
    route_api(gcp_fake)
    code, payload, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert_withheld(code, payload, status)
    assert "did not end within 1 pages" in status["error"]


def test_denied_project_feeds_fail_the_run(gcp_fake, monkeypatch, tmp_path):
    route_api(gcp_fake, feeds=permission_denied("cloudasset.feeds.list"))
    code, payload, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert_withheld(code, payload, status)
    assert status["code"] == "not_authorized" and "cloudasset.feeds.list" in status["error"]


def test_denied_feeds_above_the_project_are_recorded_and_do_not_fail(gcp_fake, monkeypatch, tmp_path):
    route_api(gcp_fake, org_feeds=permission_denied("cloudasset.feeds.list", "organizations/1234"))
    code, payload, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    assert inventory.check(payload, code)["complete"] is True
    assert [s["operation"] for s in payload["metadata"]["skipped_calls"]] == [
        "cloudasset.feeds.list (organizations/1234)"]
    summary = payload["summary"]
    assert (summary["ancestor_feeds_readable"], summary["ancestor_feeds"], summary["project_feeds"]) == (False, 0, 1)


def test_only_a_denial_is_tolerated_above_the_project(gcp_fake, monkeypatch, tmp_path):
    """A server error on folders/5403 is a failure; its number holding 403 must not make it read as a denial."""
    busy = ApiError(500, "backend error on folders/5403")
    assert fetcher._denied_above_project(RuntimeError("HttpError 500 for folders/5403")) is False
    route_api(gcp_fake, org_feeds=busy)
    code, payload, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert_withheld(code, payload, status)
    assert "cloudasset.feeds.list (organizations/1234)" in status["error"]


# --- review r2: the join, shadowed patterns, and input that broke the run ---

def test_a_search_result_of_another_asset_type_does_not_lend_its_labels():
    # Same full resource name, another type: not the same resource, so its labels are not this record's.
    other = {"name": RUN, "assetType": "run.googleapis.com/Revision", "displayName": "other",
             "labels": {"owner": "someone-else"}, "state": "ACTIVE", "createTime": "2026-01-01T00:00:00Z"}
    record = fetcher.records_from([RUN_ASSET], [other], owner_key="owner")[0]
    assert (record["asset_type"], record["in_search_results"]) == ("run.googleapis.com/Service", False)
    assert (record["labels"], record["owner_label"], record["state"], record["display_name"]) == (None, None, None, None)
    # When search returns the name once for each type, the row of the asset's own type is the one used.
    record = fetcher.records_from([RUN_ASSET], [other, RUN_FOUND], owner_key="owner")[0]
    assert (record["in_search_results"], record["owner_label"]) == (True, "platform-team")
    record = fetcher.records_from([RUN_ASSET], [RUN_FOUND, other], owner_key="owner")[0]
    assert (record["in_search_results"], record["owner_label"]) == (True, "platform-team")
    # A search row that names no type is still matched by name.
    untyped = {"name": RUN, "labels": {"owner": "platform-team"}}
    assert fetcher.records_from([RUN_ASSET], [untyped], owner_key="owner")[0]["owner_label"] == "platform-team"


def test_a_pattern_that_an_earlier_pattern_shadows_is_not_reported_as_matching_nothing():
    patterns = ["cloudbuild.googleapis.com/*", "cloudbuild.googleapis.com/Build", "k8s.io/Pod"]
    _in_scope, excluded, unmatched = fetcher.split_scope(fetcher.records_from(ASSETS, FOUND), patterns)
    assert [e["pattern"] for e in excluded] == ["cloudbuild.googleapis.com/*"]
    assert unmatched == ["k8s.io/Pod"]


@pytest.mark.parametrize("broken", [
    {"name": 7, "assetType": "run.googleapis.com/Service"},
    {"name": RUN, "assetType": ["run.googleapis.com/Service"]},
    "not-an-asset",
])
def test_an_asset_in_an_unexpected_shape_withholds_the_inventory_and_still_writes_the_file(
        gcp_fake, monkeypatch, tmp_path, broken):
    route_api(gcp_fake, assets=({"assets": [BUCKET_ASSET, broken]},))
    code, payload, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert_withheld(code, payload, status)


def test_search_labels_in_an_unexpected_shape_withhold_the_inventory(gcp_fake, monkeypatch, tmp_path):
    route_api(gcp_fake, search=({"results": [{**RUN_FOUND, "labels": ["owner=platform-team"]}]},))
    code, payload, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert_withheld(code, payload, status)


def test_a_project_with_no_listed_asset_is_complete_but_never_sent(gcp_fake, monkeypatch, tmp_path):
    # An empty answer is not an error, so the fetcher exits 0; the framework's check is what keeps it from Paramify.
    route_api(gcp_fake, assets=({"readTime": "2026-12-28T12:00:00Z"},), search=({},))
    code, payload, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 0 and payload["records_included"] is True and payload["data"] == []
    verdict = inventory.check(payload, code)
    assert verdict["complete"] is False and verdict["incomplete_because"] == ["it holds no records"]
