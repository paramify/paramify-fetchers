"""gcp_cloud_run_services: invoker, ingress, egress and image verdicts, and main() against a fake Cloud Run Admin API."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from tests.gcp_fake import (
    gcp_fake_fixture,  # noqa: F401
    load_fetcher,
    permission_denied,
    service_disabled,
    unknown_fields,
)

fetcher = load_fetcher("cloud_run_services")

NOW = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)
DIGEST = "sha256:" + "a" * 64
OLD_DIGEST = "sha256:" + "b" * 64
KEY = "projects/keys-proj/locations/us-east4/keyRings/app/cryptoKeys/run"
API = "projects/proj-a/locations/us-east4/services/api"
WEB = "projects/proj-a/locations/us-central1/services/web"
SECRET_VALUE = "postgres://app:hunter2@10.0.0.5/app"
BUILD_SECRET_VALUE = "npm_token_do_not_leak"

HARDENED = {
    "name": API,
    "uri": "https://api-123456789012.us-east4.run.app",
    "urls": ["https://api-123456789012.us-east4.run.app", "https://api-abcdefghij-uk.a.run.app"],
    "ingress": "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER",
    "defaultUriDisabled": True,
    "binaryAuthorization": {"useDefault": True},
    "createTime": "2026-01-10T08:00:00.123456Z",
    "updateTime": "2026-12-01T09:30:00.654321Z",
    "creator": "deploy@proj-a.iam.gserviceaccount.com",
    "lastModifier": "deploy@proj-a.iam.gserviceaccount.com",
    "labels": {"team": "payments"},
    "latestReadyRevision": f"{API}/revisions/api-00007-xyz",
    "latestCreatedRevision": f"{API}/revisions/api-00007-xyz",
    "traffic": [{"type": "TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST", "percent": 100}],
    "trafficStatuses": [{"type": "TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST", "percent": 100}],
    "buildConfig": {"environmentVariables": {"NPM_TOKEN": BUILD_SECRET_VALUE}},
    "template": {
        "serviceAccount": "api-runtime@proj-a.iam.gserviceaccount.com",
        "encryptionKey": KEY,
        "vpcAccess": {
            "egress": "ALL_TRAFFIC",
            "networkInterfaces": [{"network": "prod-vpc", "subnetwork": "run-east4", "tags": ["run-api"]}],
        },
        "containers": [{
            "name": "api",
            "image": f"us-east4-docker.pkg.dev/proj-a/app/api@{DIGEST}",
            "command": ["/server", "--token", SECRET_VALUE],
            "args": ["--dsn", SECRET_VALUE],
            "ports": [{"name": "http1", "containerPort": 8080}],
            "env": [
                {"name": "LOG_LEVEL", "value": "info"},
                {"name": "DATABASE_URL", "value": SECRET_VALUE},
                {"name": "API_KEY", "valueSource": {"secretKeyRef": {"secret": "api-key", "version": "3"}}},
            ],
        }],
    },
}
HARDENED_POLICY = {
    "version": 1,
    "etag": "BwYabc=",
    "bindings": [
        {"role": "roles/run.invoker", "members": ["serviceAccount:web@proj-a.iam.gserviceaccount.com",
                                                  "serviceAccount:lb@proj-a.iam.gserviceaccount.com"]},
        {"role": "roles/run.developer", "members": ["serviceAccount:deploy@proj-a.iam.gserviceaccount.com"]},
    ],
}
HARDENED_REVISION = {
    "name": f"{API}/revisions/api-00007-xyz",
    "service": API,
    "createTime": "2026-12-01T09:30:00.111111Z",
    "creator": "deploy@proj-a.iam.gserviceaccount.com",
    "serviceAccount": "api-runtime@proj-a.iam.gserviceaccount.com",
    "vpcAccess": {"egress": "ALL_TRAFFIC", "networkInterfaces": [{"network": "prod-vpc"}]},
    "containers": [{
        "name": "api",
        "image": f"us-east4-docker.pkg.dev/proj-a/app/api@{DIGEST}",
        "env": [{"name": "DATABASE_URL", "value": SECRET_VALUE}],
    }],
    "containerStatuses": [{"name": "api", "imageDigest": f"us-east4-docker.pkg.dev/proj-a/app/api@{DIGEST}"}],
}

DEFAULT = {
    "name": WEB,
    "uri": "https://web-123456789012.us-central1.run.app",
    "ingress": "INGRESS_TRAFFIC_ALL",
    "latestReadyRevision": f"{WEB}/revisions/web-00002-new",
    "latestCreatedRevision": f"{WEB}/revisions/web-00002-new",
    "trafficStatuses": [
        {"type": "TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION", "revision": "web-00001-old", "percent": 90},
        {"type": "TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION", "revision": "web-00002-new", "percent": 10},
        {"type": "TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION", "revision": "web-00000-tag", "tag": "canary"},
    ],
    "template": {"containers": [{"image": "us-docker.pkg.dev/proj-a/app/web:latest"}]},
}
PUBLIC_POLICY = {"bindings": [{"role": "roles/run.invoker", "members": ["allUsers"]}]}
OLD_REVISION = {
    "name": f"{WEB}/revisions/web-00001-old",
    "createTime": "2026-06-01T00:00:00Z",
    "containers": [{"image": "us-docker.pkg.dev/proj-a/app/web:latest"}],
    "containerStatuses": [{"imageDigest": f"us-docker.pkg.dev/proj-a/app/web@{OLD_DIGEST}"}],
}
NEW_REVISION = {
    "name": f"{WEB}/revisions/web-00002-new",
    "createTime": "2026-12-20T00:00:00Z",
    "containers": [{"image": "us-docker.pkg.dev/proj-a/app/web:latest"}],
    "containerStatuses": [{"imageDigest": f"us-docker.pkg.dev/proj-a/app/web@{DIGEST}"}],
}


def hardened_record():
    return fetcher.service_record(HARDENED, HARDENED_POLICY, {"api-00007-xyz": HARDENED_REVISION}, NOW)


def default_record():
    return fetcher.service_record(
        DEFAULT, PUBLIC_POLICY, {"web-00001-old": OLD_REVISION, "web-00002-new": NEW_REVISION}, NOW
    )


# --- pure transforms (no SDK) ---

def test_a_hardened_service_reads_as_private_pinned_and_routed_through_the_vpc():
    record = hardened_record()
    assert (record["name"], record["region"], record["resource_name"]) == ("api", "us-east4", API)
    assert record["urls"] == sorted(HARDENED["urls"]) and record["default_url_disabled"] is True
    assert record["ingress"] == "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER" and record["ingress_open_to_all"] is False
    assert record["allows_unauthenticated"] is False and record["public_grants"] == []
    assert record["invoker_iam_check_disabled"] is False and record["iam_policy_readable"] is True
    assert record["invoker_members"] == [
        "serviceAccount:lb@proj-a.iam.gserviceaccount.com", "serviceAccount:web@proj-a.iam.gserviceaccount.com"]
    assert [b["role"] for b in record["iam_bindings"]] == ["roles/run.developer", "roles/run.invoker"]
    assert record["non_service_account_invokers"] == []
    assert record["service_account"] == "api-runtime@proj-a.iam.gserviceaccount.com"
    assert record["uses_default_compute_service_account"] is False
    assert record["vpc_access_configured"] is True and record["vpc_egress"] == "ALL_TRAFFIC"
    assert record["routes_all_egress_through_vpc"] is True
    assert (record["vpc_networks"], record["vpc_subnetworks"], record["vpc_network_tags"]) == (
        ["prod-vpc"], ["run-east4"], ["run-api"])
    assert record["all_images_pinned_by_digest"] is True and record["container_ports"] == [8080]
    assert record["binary_authorization_mode"] == "project_policy" and record["binary_authorization_enabled"] is True
    assert record["binary_authorization_breakglass"] is False
    assert (record["cmek"], record["kms_key_name"]) == (True, KEY)
    assert record["latest_ready_revision"] == "api-00007-xyz"
    assert record["serving_revision_names"] == ["api-00007-xyz"] and record["serves_only_latest_created_revision"] is True
    assert record["last_modifier"] == "deploy@proj-a.iam.gserviceaccount.com"


def test_a_default_service_reads_as_public_unpinned_and_outside_the_vpc():
    record = default_record()
    assert record["ingress_open_to_all"] is True and record["default_url_disabled"] is False
    assert record["allows_unauthenticated"] is True
    assert record["public_grants"] == [{"member": "allUsers", "role": "roles/run.invoker", "conditional": False}]
    assert record["non_service_account_invokers"] == ["allUsers"]
    people = {"bindings": [{"role": "roles/run.servicesInvoker", "members": [
        "user:dev@example.com", "group:eng@example.com", "serviceAccount:a@proj-a.iam.gserviceaccount.com"]}]}
    assert fetcher.service_record(DEFAULT, people, {}, NOW)["non_service_account_invokers"] == [
        "group:eng@example.com", "user:dev@example.com"]
    assert record["service_account"] is None and record["uses_default_compute_service_account"] is True
    assert record["vpc_access_configured"] is False and record["vpc_egress"] is None
    assert record["routes_all_egress_through_vpc"] is False
    assert record["all_images_pinned_by_digest"] is False
    assert record["images"] == ["us-docker.pkg.dev/proj-a/app/web:latest"]
    assert record["binary_authorization_mode"] == "disabled" and record["binary_authorization_enabled"] is False
    assert record["cmek"] is False and record["urls"] == [] and record["container_ports"] == []


def test_environment_values_commands_and_build_variables_never_reach_the_evidence():
    text = json.dumps([hardened_record(), fetcher.revision_record("r", HARDENED_REVISION, 100, True, NOW)])
    assert SECRET_VALUE not in text and "hunter2" not in text and BUILD_SECRET_VALUE not in text
    assert '"info"' not in text
    container = hardened_record()["containers"][0]
    assert container["env_var_names"] == ["API_KEY", "DATABASE_URL", "LOG_LEVEL"]
    assert container["secret_env_vars"] == [{"name": "API_KEY", "secret": "api-key", "version": "3"}]
    assert set(container) == {"name", "image", "image_pinned_by_digest", "ports", "env_var_names", "secret_env_vars",
                              "base_image_uri", "automatic_base_image_updates"}


def test_the_default_compute_service_account_is_named_as_the_default():
    named = {**DEFAULT, "template": {"serviceAccount": "123456789012-compute@developer.gserviceaccount.com"}}
    assert fetcher.service_record(named, PUBLIC_POLICY, {}, NOW)["uses_default_compute_service_account"] is True


def test_an_unreadable_policy_is_unknown_not_private():
    record = fetcher.service_record(HARDENED, None, {}, NOW)
    assert record["iam_policy_readable"] is False and record["allows_unauthenticated"] is None
    assert fetcher.summarize([record])["services_allowing_unauthenticated"] == 0
    assert fetcher.summarize([record])["services_with_unreadable_iam_policy"] == 1


def test_a_disabled_invoker_check_is_public_whatever_the_policy_says():
    service = {**HARDENED, "invokerIamDisabled": True}
    assert fetcher.service_record(service, HARDENED_POLICY, {}, NOW)["allows_unauthenticated"] is True
    assert fetcher.service_record(service, None, {}, NOW)["allows_unauthenticated"] is True


def test_any_role_for_all_authenticated_users_counts_and_a_condition_is_kept():
    policy = {"bindings": [{"role": "roles/run.viewer", "members": ["allAuthenticatedUsers", "user:a@example.com"],
                            "condition": {"title": "until", "expression": "request.time < timestamp('2027-01-01T00:00:00Z')"}}]}
    record = fetcher.service_record(HARDENED, policy, {}, NOW)
    assert record["allows_unauthenticated"] is True and record["invoker_members"] == []
    assert record["public_grants"] == [{"member": "allAuthenticatedUsers", "role": "roles/run.viewer", "conditional": True}]
    assert record["iam_bindings"][0]["condition"].startswith("request.time")


def test_an_unspecified_ingress_is_unknown():
    record = fetcher.service_record({"name": WEB}, {}, {}, NOW)
    assert record["ingress"] == "INGRESS_TRAFFIC_UNSPECIFIED" and record["ingress_open_to_all"] is None
    assert record["all_images_pinned_by_digest"] is False and record["revisions"] == []
    assert record["allows_unauthenticated"] is False


def test_vpc_egress_defaults_to_private_ranges_and_is_none_without_a_vpc():
    connector = fetcher.vpc_fields({"connector": "projects/proj-a/locations/us-east4/connectors/c1"})
    assert connector["vpc_egress"] == "PRIVATE_RANGES_ONLY" and connector["routes_all_egress_through_vpc"] is False
    assert connector["vpc_connector"].endswith("/connectors/c1") and connector["vpc_access_configured"] is True
    # an egress setting with nothing to send traffic through routes nothing through a VPC
    orphan = fetcher.vpc_fields({"egress": "ALL_TRAFFIC"})
    assert orphan["vpc_access_configured"] is False and orphan["routes_all_egress_through_vpc"] is False
    assert fetcher.vpc_fields(None)["vpc_egress"] is None


def test_image_digest_reads_only_a_full_sha256():
    assert fetcher.image_digest(f"gcr.io/p/i@{DIGEST}") == DIGEST
    assert fetcher.image_digest(f"gcr.io/p/i:v1@{DIGEST}") == DIGEST
    assert fetcher.image_digest(DIGEST) == DIGEST
    assert fetcher.image_digest("gcr.io/p/i:v1") is None and fetcher.image_digest("gcr.io/p/i@sha256:abc") is None
    assert fetcher.image_digest(None) is None


def test_traffic_of_the_latest_type_resolves_to_the_latest_ready_revision():
    assert fetcher.traffic_records(HARDENED) == [
        {"type": "TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST", "revision": "api-00007-xyz", "percent": 100, "tag": None}]
    assert fetcher.revisions_to_read(HARDENED) == ["api-00007-xyz"]


def test_a_split_reads_every_serving_revision_and_skips_a_tag_with_no_traffic():
    assert fetcher.revisions_to_read(DEFAULT) == ["web-00001-old", "web-00002-new"]
    record = default_record()
    assert [(t["revision"], t["percent"], t["tag"]) for t in record["traffic"]] == [
        ("web-00000-tag", 0, "canary"), ("web-00001-old", 90, None), ("web-00002-new", 10, None)]
    assert record["serving_revision_names"] == ["web-00001-old", "web-00002-new"]
    assert record["serves_only_latest_created_revision"] is False
    old, new = record["revisions"]
    assert (old["name"], old["traffic_percent"], old["is_latest_ready"], old["age_days"]) == ("web-00001-old", 90, False, 210)
    assert (new["name"], new["traffic_percent"], new["is_latest_ready"], new["age_days"]) == ("web-00002-new", 10, True, 8)
    assert record["oldest_serving_revision_age_days"] == 210


def test_a_revision_keeps_the_configured_image_beside_the_digest_it_resolved_to():
    old = default_record()["revisions"][0]
    assert old["containers"] == [{
        "name": None,
        "image": "us-docker.pkg.dev/proj-a/app/web:latest",
        "image_pinned_by_digest": False,
        "resolved_image_digest": f"us-docker.pkg.dev/proj-a/app/web@{OLD_DIGEST}",
        "image_sha256": OLD_DIGEST,
        "base_image_uri": None,
    }]
    pinned = hardened_record()["revisions"][0]
    assert pinned["containers"][0]["image_sha256"] == DIGEST and pinned["vpc_egress"] == "ALL_TRAFFIC"
    assert pinned["creator"] == "deploy@proj-a.iam.gserviceaccount.com" and pinned["create_time"].startswith("2026-12-01")


def test_container_statuses_pair_by_name_and_a_bare_digest_is_accepted():
    revision = {
        "containers": [{"name": "app", "image": "a:1"}, {"name": "proxy", "image": "p:1"}],
        "containerStatuses": [{"name": "proxy", "imageDigest": OLD_DIGEST}, {"name": "app", "imageDigest": DIGEST}],
    }
    containers = fetcher.revision_record("r", revision, 100, True, NOW)["containers"]
    assert [(c["name"], c["image_sha256"]) for c in containers] == [("app", DIGEST), ("proxy", OLD_DIGEST)]
    unmatched = {"containers": [{"name": "app", "image": "a:1"}, {"name": "proxy", "image": "p:1"}],
                 "containerStatuses": [{"imageDigest": DIGEST}]}
    assert [c["image_sha256"] for c in fetcher.revision_record("r", unmatched, 100, True, NOW)["containers"]] == [None, None]


def test_a_revision_that_could_not_be_read_is_marked_and_dated_as_unknown():
    record = fetcher.revision_record("web-00001-old", None, 90, False, NOW)
    assert record["readable"] is False and record["serves_traffic"] is True
    assert record["create_time"] is None and record["age_days"] is None and record["containers"] == []
    service = fetcher.service_record(DEFAULT, PUBLIC_POLICY, {"web-00001-old": None, "web-00002-new": NEW_REVISION}, NOW)
    summary = fetcher.summarize([service])
    assert summary["unreadable_revisions"] == 1 and summary["serving_revisions"] == 2
    # the unread revision may be the oldest, so the age of the oldest is not known
    assert summary["oldest_serving_revision_age_days"] is None
    assert summary["serving_revisions_without_image_digest"] == 1


def test_a_tagged_image_with_no_resolved_digest_reported_is_counted_as_unknown():
    silent = {k: v for k, v in NEW_REVISION.items() if k != "containerStatuses"}
    service = fetcher.service_record(DEFAULT, PUBLIC_POLICY, {"web-00001-old": OLD_REVISION, "web-00002-new": silent}, NOW)
    assert service["revisions"][1]["containers"][0]["image_sha256"] is None
    assert service["revisions"][1]["containers"][0]["resolved_image_digest"] is None
    assert fetcher.summarize([service])["serving_revisions_without_image_digest"] == 1
    # a pinned reference is its own digest even when Cloud Run reports none
    pinned = {k: v for k, v in HARDENED_REVISION.items() if k != "containerStatuses"}
    record = fetcher.service_record(HARDENED, HARDENED_POLICY, {"api-00007-xyz": pinned}, NOW)
    assert record["revisions"][0]["containers"][0]["image_sha256"] == DIGEST
    assert fetcher.summarize([record])["serving_revisions_without_image_digest"] == 0


def test_automatic_base_image_updates_and_breakglass_are_reported():
    service = {
        **HARDENED,
        "binaryAuthorization": {"policy": "projects/proj-a/platforms/cloudRun/policies/strict",
                                "breakglassJustification": "INC-1 hotfix"},
        "template": {"containers": [{"image": "scratch-app:1",
                                     "baseImageUri": "us-central1-docker.pkg.dev/serverless-runtimes/google-22/runtimes/nodejs22"}]},
    }
    record = fetcher.service_record(service, HARDENED_POLICY, {}, NOW)
    assert record["automatic_base_image_updates"] is True
    assert record["binary_authorization_mode"] == "named_policy" and record["binary_authorization_breakglass"] is True
    assert record["binary_authorization_breakglass_justification"] == "INC-1 hotfix"
    built = fetcher.service_record({**DEFAULT, "buildConfig": {"enableAutomaticUpdates": True, "functionTarget": "handler",
                                                             "baseImage": "nodejs22"}}, PUBLIC_POLICY, {}, NOW)
    assert built["automatic_base_image_updates"] is True
    assert (built["function_target"], built["build_base_image"]) == ("handler", "nodejs22")


def test_summary_counts_and_is_documented(assert_summary_documented):
    summary = fetcher.summarize([hardened_record(), default_record()], locations_checked=2)
    assert summary == {
        "cloud_run_api_readable": True,
        "locations_checked": 2,
        "total_services": 2,
        "regions_in_use": ["us-central1", "us-east4"],
        "services_allowing_unauthenticated": 1,
        "unauthenticated_services": ["us-central1/web"],
        "services_with_invoker_iam_check_disabled": 0,
        "services_with_public_iam_grant": 1,
        "services_with_unreadable_iam_policy": 0,
        "services_with_non_service_account_invokers": 1,
        "services_by_ingress": {
            "INGRESS_TRAFFIC_ALL": 1,
            "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER": 1,
            "INGRESS_TRAFFIC_INTERNAL_ONLY": 0,
            "INGRESS_TRAFFIC_NONE": 0,
            "INGRESS_TRAFFIC_UNSPECIFIED": 0,
        },
        "services_with_ingress_all": 1,
        "ingress_all_services": ["us-central1/web"],
        "services_with_default_url_enabled": 1,
        "services_routing_all_egress_through_vpc": 1,
        "services_not_routing_all_egress_through_vpc": 1,
        "egress_not_through_vpc_services": ["us-central1/web"],
        "services_without_vpc_access": 1,
        "services_using_default_compute_service_account": 1,
        "service_accounts_in_use": ["api-runtime@proj-a.iam.gserviceaccount.com"],
        "services_with_all_images_pinned_by_digest": 1,
        "services_with_image_not_pinned_by_digest": 1,
        "unpinned_image_services": ["us-central1/web"],
        "digest_pinned_percentage": 50,
        "services_with_binary_authorization": 1,
        "services_with_binary_authorization_breakglass": 0,
        "cmek_services": 1,
        "services_with_automatic_base_image_updates": 0,
        "serving_revisions": 3,
        "unreadable_revisions": 0,
        "serving_revisions_without_image_digest": 0,
        "services_serving_older_revisions": 1,
        "oldest_serving_revision_create_time": "2026-06-01T00:00:00Z",
        "oldest_serving_revision_age_days": 210,
        "services_without_serving_revision": 0,
        "revisions_reachable_only_by_tag": 1,
    }
    empty = fetcher.summarize([], api_readable=False)
    assert empty["digest_pinned_percentage"] == 0 and empty["oldest_serving_revision_age_days"] is None
    assert empty["cloud_run_api_readable"] is False
    assert_summary_documented("gcp/cloud_run_services", summary)


# --- main() through the discovery client (needs the gcp extra) ---

LOCATIONS = r"/v1/projects/proj-a/locations\?"
CENTRAL = r"/v2/projects/proj-a/locations/us-central1/services\?"
EAST = r"/v2/projects/proj-a/locations/us-east4/services\?"


def two_regions(fake):
    return fake.on(
        LOCATIONS,
        {"locations": [{"name": "projects/proj-a/locations/us-east4", "locationId": "us-east4"}], "nextPageToken": "more"},
        {"locations": [{"name": "projects/proj-a/locations/us-central1", "locationId": "us-central1"}]},
    )


def test_fixtures_use_fields_the_api_defines(gcp_fake):
    for service in (HARDENED, DEFAULT):
        assert unknown_fields("run", "v2", "GoogleCloudRunV2Service", service) == []
    for revision in (HARDENED_REVISION, OLD_REVISION, NEW_REVISION, ROLLED_BACK_OLD, ROLLED_BACK_NEW):
        assert unknown_fields("run", "v2", "GoogleCloudRunV2Revision", revision) == []
    assert unknown_fields("run", "v2", "GoogleCloudRunV2Service", ROLLED_BACK) == []
    for policy in (HARDENED_POLICY, PUBLIC_POLICY):
        assert unknown_fields("run", "v2", "GoogleIamV1Policy", policy) == []
    extras = {
        "invokerIamDisabled": True, "iapEnabled": True, "sshEnabled": True,
        "multiRegionSettings": {"regions": ["us-east4"]},
        "binaryAuthorization": {"policy": "p", "breakglassJustification": "j"},
        "buildConfig": {"enableAutomaticUpdates": True, "functionTarget": "f", "baseImage": "b"},
        "template": {"vpcAccess": {"connector": "c"}, "containers": [{"baseImageUri": "u"}]},
    }
    assert unknown_fields("run", "v2", "GoogleCloudRunV2Service", extras) == []
    assert unknown_fields("run", "v2", "GoogleCloudRunV2ListServicesResponse", {"services": [], "unreachable": ["x"]}) == []
    assert unknown_fields("run", "v1", "Location", {"name": "n", "locationId": "us-east4"}) == []


def test_main_reads_every_region_and_page_and_writes_sorted_evidence(gcp_fake, monkeypatch, tmp_path):
    two_regions(gcp_fake)
    other = {**DEFAULT, "name": "projects/proj-a/locations/us-central1/services/jobs-ui", "trafficStatuses": [],
             "latestReadyRevision": "", "latestCreatedRevision": ""}
    gcp_fake.on(CENTRAL, {"services": [DEFAULT], "nextPageToken": "page2"}, {"services": [other]})
    gcp_fake.on(EAST, {"services": [HARDENED]})
    gcp_fake.on(r"/services/api:getIamPolicy", HARDENED_POLICY)
    gcp_fake.on(r"/services/web:getIamPolicy", PUBLIC_POLICY)
    gcp_fake.on(r"/services/jobs-ui:getIamPolicy", {"etag": "ACAB"})
    gcp_fake.on(r"/services/api/revisions/api-00007-xyz\?", HARDENED_REVISION)
    gcp_fake.on(r"/services/web/revisions/web-00001-old\?", OLD_REVISION)
    gcp_fake.on(r"/services/web/revisions/web-00002-new\?", NEW_REVISION)
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path, environment="prod")
    assert (code, status) == (0, None)
    assert any("pageToken=more" in c for c in gcp_fake.calls) and any("pageToken=page2" in c for c in gcp_fake.calls)
    assert all("requestedPolicyVersion=3" in c for c in gcp_fake.calls if "getIamPolicy" in c)
    services = evidence["results"]["services"]
    assert [(s["region"], s["name"]) for s in services] == [
        ("us-central1", "jobs-ui"), ("us-central1", "web"), ("us-east4", "api")]
    assert [s["allows_unauthenticated"] for s in services] == [False, True, False]
    assert [r["name"] for r in services[1]["revisions"]] == ["web-00001-old", "web-00002-new"]
    assert services[2]["revisions"][0]["containers"][0]["image_sha256"] == DIGEST
    assert isinstance(services[2]["revisions"][0]["age_days"], int)
    summary = evidence["summary"]
    assert summary["cloud_run_api_readable"] is True and summary["locations_checked"] == 2
    assert summary["total_services"] == 3 and summary["unauthenticated_services"] == ["us-central1/web"]
    assert summary["services_with_ingress_all"] == 2 and summary["serving_revisions"] == 3
    metadata = evidence["metadata"]
    assert (metadata["project"], metadata["environment"]) == ("proj-a", "prod")
    assert metadata["partial_failure"] is False and metadata["api_failures"] == []
    assert "skipped_calls" not in metadata
    assert (tmp_path / "evidence" / "gcp_cloud_run_services_proj-a.json").exists()
    text = (tmp_path / "evidence" / "gcp_cloud_run_services_proj-a.json").read_text()
    assert SECRET_VALUE not in text and BUILD_SECRET_VALUE not in text
    assert set(gcp_fake.method_ids) == {
        "run.projects.locations.list", "run.projects.locations.services.list",
        "run.projects.locations.services.getIamPolicy", "run.projects.locations.services.revisions.get"}
    assert gcp_fake.scopes_asked == [["https://www.googleapis.com/auth/run.readonly"]]
    gcp_fake.assert_clean()


def test_an_api_that_was_never_enabled_is_evidence_not_a_failure(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(LOCATIONS, service_disabled("run.googleapis.com"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    assert evidence["summary"]["cloud_run_api_readable"] is False and evidence["summary"]["total_services"] == 0
    assert evidence["metadata"]["partial_failure"] is False
    assert [s["operation"] for s in evidence["metadata"]["skipped_calls"]] == ["run.projects.locations.list"]


def test_an_api_reported_as_disabled_by_the_first_region_is_also_evidence(gcp_fake, monkeypatch, tmp_path):
    two_regions(gcp_fake).on(r"/services\?", service_disabled("run.googleapis.com"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    assert evidence["summary"]["cloud_run_api_readable"] is False
    assert [s["operation"] for s in evidence["metadata"]["skipped_calls"]] == [
        "run.projects.locations.services.list (us-central1)"]


def test_a_denied_list_fails_the_run_and_says_why(gcp_fake, monkeypatch, tmp_path):
    two_regions(gcp_fake).on(r"/services\?", permission_denied("run.services.list"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert status["code"] == "not_authorized" and "run.projects.locations.services.list" in status["error"]
    assert evidence["metadata"]["partial_failure"] is True
    # the first denied region ends the listing: one failure, not one per region
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == [
        "run.projects.locations.services.list (us-central1)"]
    assert evidence["summary"]["cloud_run_api_readable"] is False


def test_a_region_that_fails_after_another_was_read_keeps_no_partial_list(gcp_fake, monkeypatch, tmp_path):
    two_regions(gcp_fake)
    gcp_fake.on(CENTRAL, {"services": [DEFAULT]})
    gcp_fake.on(EAST, permission_denied("run.services.list"))
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert evidence["results"]["services"] == []
    assert evidence["summary"]["cloud_run_api_readable"] is False and evidence["summary"]["total_services"] == 0
    assert not any("getIamPolicy" in c for c in gcp_fake.calls)


def test_a_page_that_fails_part_way_keeps_no_partial_list(gcp_fake, monkeypatch, tmp_path):
    two_regions(gcp_fake)
    gcp_fake.on(CENTRAL, {"services": [DEFAULT], "nextPageToken": "page2"}, permission_denied("run.services.list"))
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and evidence["results"]["services"] == []
    assert evidence["summary"]["cloud_run_api_readable"] is False


def test_a_response_that_names_unreached_regions_is_a_failure(gcp_fake, monkeypatch, tmp_path):
    two_regions(gcp_fake)
    gcp_fake.on(CENTRAL, {"services": [DEFAULT], "unreachable": ["us-central1"]})
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "target_unreachable"
    assert evidence["results"]["services"] == [] and evidence["summary"]["cloud_run_api_readable"] is False


def test_an_unreadable_policy_or_revision_fails_the_run_and_leaves_the_verdict_unknown(gcp_fake, monkeypatch, tmp_path):
    two_regions(gcp_fake)
    gcp_fake.on(CENTRAL, {"services": [{**DEFAULT, "trafficStatuses": DEFAULT["trafficStatuses"][:2]}]})
    gcp_fake.on(EAST, {})
    gcp_fake.on(r"/services/web:getIamPolicy", permission_denied("run.services.getIamPolicy", WEB))
    gcp_fake.on(r"/revisions/web-00001-old\?", permission_denied("run.revisions.get", WEB))
    gcp_fake.on(r"/revisions/web-00002-new\?", NEW_REVISION)
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "not_authorized"
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == [
        f"run.projects.locations.services.getIamPolicy ({WEB})",
        f"run.projects.locations.services.revisions.get ({WEB}/revisions/web-00001-old)",
    ]
    service = evidence["results"]["services"][0]
    assert service["allows_unauthenticated"] is None and service["iam_policy_readable"] is False
    assert [r["readable"] for r in service["revisions"]] == [False, True]
    summary = evidence["summary"]
    assert summary["cloud_run_api_readable"] is True and summary["services_allowing_unauthenticated"] == 0
    assert summary["services_with_unreadable_iam_policy"] == 1 and summary["unreadable_revisions"] == 1


# --- what serves traffic is not always what the template says (review r1) ---

ROLLED_BACK = {
    "name": API,
    "ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY",
    "latestReadyRevision": f"{API}/revisions/api-00009-new",
    "latestCreatedRevision": f"{API}/revisions/api-00009-new",
    # traffic was rolled back to an older revision; the template describes the newer one
    "trafficStatuses": [{"type": "TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION", "revision": "api-00003-old", "percent": 100}],
    "template": {
        "serviceAccount": "api-runtime@proj-a.iam.gserviceaccount.com",
        "vpcAccess": {"connector": "projects/proj-a/locations/us-east4/connectors/c1", "egress": "ALL_TRAFFIC"},
        "containers": [{"image": f"us-east4-docker.pkg.dev/proj-a/app/api@{DIGEST}"}],
    },
}
ROLLED_BACK_OLD = {
    "createTime": "2025-11-01T00:00:00Z",
    "serviceAccount": "123456789012-compute@developer.gserviceaccount.com",
    "containers": [{"name": "api", "image": "us-east4-docker.pkg.dev/proj-a/app/api:v3"}],
    "containerStatuses": [{"name": "api", "imageDigest": f"us-east4-docker.pkg.dev/proj-a/app/api@{OLD_DIGEST}"}],
}
ROLLED_BACK_NEW = {
    "createTime": "2026-12-20T00:00:00Z",
    "serviceAccount": "api-runtime@proj-a.iam.gserviceaccount.com",
    "vpcAccess": {"connector": "projects/proj-a/locations/us-east4/connectors/c1", "egress": "ALL_TRAFFIC"},
    "containers": [{"name": "api", "image": f"us-east4-docker.pkg.dev/proj-a/app/api@{DIGEST}"}],
}


def test_a_service_rolled_back_to_an_older_revision_is_judged_by_the_revision_that_serves():
    record = fetcher.service_record(
        ROLLED_BACK, {}, {"api-00003-old": ROLLED_BACK_OLD, "api-00009-new": ROLLED_BACK_NEW}, NOW)
    # the template alone looks hardened
    assert record["all_images_pinned_by_digest"] is True and record["routes_all_egress_through_vpc"] is True
    assert record["uses_default_compute_service_account"] is False
    # the revision that receives the traffic is not
    old = record["revisions"][0]
    assert (old["name"], old["all_images_pinned_by_digest"], old["routes_all_egress_through_vpc"],
            old["uses_default_compute_service_account"]) == ("api-00003-old", False, False, True)
    assert record["serving_images_pinned_by_digest"] is False
    assert record["serving_routes_all_egress_through_vpc"] is False
    assert record["serving_uses_default_compute_service_account"] is True
    summary = fetcher.summarize([record])
    assert summary["services_with_all_images_pinned_by_digest"] == 0
    assert summary["services_with_image_not_pinned_by_digest"] == 1
    assert summary["unpinned_image_services"] == ["us-east4/api"] and summary["digest_pinned_percentage"] == 0
    assert summary["services_routing_all_egress_through_vpc"] == 0
    assert summary["services_not_routing_all_egress_through_vpc"] == 1
    assert summary["egress_not_through_vpc_services"] == ["us-east4/api"]
    assert summary["services_using_default_compute_service_account"] == 1
    assert summary["service_accounts_in_use"] == [
        "123456789012-compute@developer.gserviceaccount.com", "api-runtime@proj-a.iam.gserviceaccount.com"]


def test_a_serving_revision_that_could_not_be_read_is_not_counted_as_pinned_or_routed():
    record = fetcher.service_record(ROLLED_BACK, {}, {"api-00003-old": None, "api-00009-new": ROLLED_BACK_NEW}, NOW)
    assert record["serving_images_pinned_by_digest"] is None
    assert record["serving_routes_all_egress_through_vpc"] is None
    assert record["serving_uses_default_compute_service_account"] is None
    summary = fetcher.summarize([record])
    assert summary["services_with_all_images_pinned_by_digest"] == 0 and summary["unpinned_image_services"] == ["us-east4/api"]
    assert summary["services_routing_all_egress_through_vpc"] == 0
    # a service where nothing serves yet is judged by its template alone
    idle = fetcher.service_record({**ROLLED_BACK, "trafficStatuses": []}, {}, {"api-00009-new": ROLLED_BACK_NEW}, NOW)
    assert idle["serving_images_pinned_by_digest"] is None
    idle_summary = fetcher.summarize([idle])
    assert idle_summary["services_with_all_images_pinned_by_digest"] == 1
    assert idle_summary["services_routing_all_egress_through_vpc"] == 1
    assert idle_summary["services_without_serving_revision"] == 1 and summary["services_without_serving_revision"] == 0


def test_the_oldest_serving_age_is_unknown_when_a_serving_revision_has_no_readable_creation_time():
    split = {**DEFAULT, "trafficStatuses": DEFAULT["trafficStatuses"][:2]}
    unread = fetcher.service_record(split, PUBLIC_POLICY, {"web-00001-old": None, "web-00002-new": NEW_REVISION}, NOW)
    assert unread["oldest_serving_revision_age_days"] is None
    summary = fetcher.summarize([hardened_record(), unread])
    assert summary["oldest_serving_revision_age_days"] is None and summary["oldest_serving_revision_create_time"] is None
    undated = {**OLD_REVISION, "createTime": "not a time"}
    odd = fetcher.service_record(split, PUBLIC_POLICY, {"web-00001-old": undated, "web-00002-new": NEW_REVISION}, NOW)
    assert odd["oldest_serving_revision_age_days"] is None
    assert fetcher.summarize([odd])["oldest_serving_revision_age_days"] is None
    # nanosecond timestamps, which Google also sends, are read
    assert fetcher.age_days("2026-12-01T09:30:00.123456789Z", NOW) == 27


def test_a_revision_reachable_only_through_its_tag_is_counted():
    summary = fetcher.summarize([hardened_record(), default_record()])
    assert summary["revisions_reachable_only_by_tag"] == 1
    assert default_record()["tag_only_revision_names"] == ["web-00000-tag"]
    assert hardened_record()["tag_only_revision_names"] == []


def test_no_regions_listed_is_a_failure_not_an_empty_project(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(LOCATIONS, {})
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and "no Cloud Run region" in status["error"]
    assert evidence["summary"]["cloud_run_api_readable"] is False and evidence["summary"]["locations_checked"] == 0
    assert evidence["metadata"]["partial_failure"] is True


def test_a_service_the_code_cannot_normalize_fails_the_run_and_still_writes_evidence(gcp_fake, monkeypatch, tmp_path):
    two_regions(gcp_fake)
    gcp_fake.on(CENTRAL, {"services": [{**DEFAULT, "trafficStatuses": [], "latestReadyRevision": "", "urls": [None, "https://x"]}]})
    gcp_fake.on(EAST, {})
    gcp_fake.on(r":getIamPolicy", {})
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status is not None and evidence is not None
    assert evidence["metadata"]["api_failures"][0]["operation"] == f"normalize service ({WEB})"
    # a list with a service missing would look complete
    assert evidence["results"]["services"] == [] and evidence["summary"]["cloud_run_api_readable"] is False


def test_the_instructions_say_what_is_not_read():
    import yaml

    from tests.gcp_fake import GCP

    text = yaml.safe_load((GCP / "cloud_run_services" / "fetcher.yaml").read_text())["evidence_set"]["instructions"]
    assert "jobs and worker pools are not read" in text
    assert "whose IAM policy could not be read is not counted" in text
