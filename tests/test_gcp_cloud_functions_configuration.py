"""gcp_cloud_functions_configuration: patching, invoker, ingress and egress verdicts, and main() against fake Cloud Functions and Cloud Run APIs."""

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

fetcher = load_fetcher("cloud_functions_configuration")

NOW = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)
KEY = "projects/keys-proj/locations/us-east4/keyRings/app/cryptoKeys/functions"
GEN2 = "projects/proj-a/locations/us-east4/functions/ingest"
GEN2_SERVICE = "projects/proj-a/locations/us-east4/services/ingest"
GEN1 = "projects/proj-a/locations/us-central1/functions/legacy-hook"
SECRET_VALUE = "sk_live_do_not_leak"
BUILD_SECRET_VALUE = "npm_token_do_not_leak"

HARDENED = {
    "name": GEN2,
    "environment": "GEN_2",
    "state": "ACTIVE",
    "url": "https://us-east4-proj-a.cloudfunctions.net/ingest",
    "createTime": "2026-02-01T00:00:00Z",
    "updateTime": "2026-12-18T00:00:00.5Z",
    "kmsKeyName": KEY,
    "labels": {"team": "data"},
    "buildConfig": {
        "runtime": "python313",
        "entryPoint": "main",
        "automaticUpdatePolicy": {},
        "build": "projects/123456789012/locations/us-east4/builds/0f0f0f0f",
        "dockerRepository": "projects/proj-a/locations/us-east4/repositories/functions",
        "serviceAccount": "projects/proj-a/serviceAccounts/build@proj-a.iam.gserviceaccount.com",
        "environmentVariables": {"NPM_TOKEN": BUILD_SECRET_VALUE},
        "source": {"storageSource": {"bucket": "src", "object": "ingest.zip", "sourceUploadUrl": f"https://x/?sig={SECRET_VALUE}"}},
    },
    "serviceConfig": {
        "service": GEN2_SERVICE,
        "revision": "ingest-00004-abc",
        "uri": "https://ingest-abcdefghij-uk.a.run.app",
        "serviceAccountEmail": "ingest@proj-a.iam.gserviceaccount.com",
        "ingressSettings": "ALLOW_INTERNAL_ONLY",
        "vpcConnector": "projects/proj-a/locations/us-east4/connectors/main",
        "vpcConnectorEgressSettings": "ALL_TRAFFIC",
        "allTrafficOnLatestRevision": True,
        "environmentVariables": {"STRIPE_KEY": SECRET_VALUE, "LOG_LEVEL": "info"},
        "secretEnvironmentVariables": [{"key": "DB_PASSWORD", "secret": "db-password", "projectId": "proj-a", "version": "2"}],
    },
    "eventTrigger": {"eventType": "google.cloud.pubsub.topic.v1.messagePublished", "pubsubTopic": "projects/proj-a/topics/in"},
}
HARDENED_POLICY = {"bindings": [{"role": "roles/cloudfunctions.developer",
                                 "members": ["serviceAccount:deploy@proj-a.iam.gserviceaccount.com"]}]}
RUN_SERVICE = {"name": GEN2_SERVICE, "ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY"}
RUN_POLICY = {"bindings": [{"role": "roles/run.invoker", "members": ["serviceAccount:eventarc@proj-a.iam.gserviceaccount.com"]}]}

LEGACY = {
    "name": GEN1,
    "environment": "GEN_1",
    "state": "ACTIVE",
    "url": "https://us-central1-proj-a.cloudfunctions.net/legacy-hook",
    "updateTime": "2026-03-01T00:00:00Z",
    "buildConfig": {"runtime": "nodejs18", "onDeployUpdatePolicy": {"runtimeVersion": "nodejs18_20260201_18_20_6_RC00"}},
    "serviceConfig": {"serviceAccountEmail": "proj-a@appspot.gserviceaccount.com", "securityLevel": "SECURE_OPTIONAL"},
}
PUBLIC_POLICY = {"bindings": [{"role": "roles/cloudfunctions.invoker", "members": ["allUsers"]}]}


def hardened_record():
    return fetcher.function_record(HARDENED, HARDENED_POLICY, RUN_SERVICE, RUN_POLICY, NOW)


def legacy_record():
    return fetcher.function_record(LEGACY, PUBLIC_POLICY, None, None, NOW)


# --- pure transforms (no SDK) ---

def test_a_hardened_2nd_gen_function_is_private_patched_and_routed_through_the_vpc():
    record = hardened_record()
    assert (record["name"], record["region"], record["environment"]) == ("ingest", "us-east4", "GEN_2")
    assert (record["runtime"], record["update_policy"], record["automatic_base_image_updates"]) == (
        "python313", "automatic", True)
    assert record["update_time"] == "2026-12-18T00:00:00.5Z" and record["days_since_update"] == 10
    assert record["create_time"] == "2026-02-01T00:00:00Z" and record["build"].endswith("/builds/0f0f0f0f")
    assert record["ingress_settings"] == "ALLOW_INTERNAL_ONLY" and record["ingress_open_to_all"] is False
    assert record["vpc_access_configured"] is True and record["vpc_egress"] == "ALL_TRAFFIC"
    assert record["routes_all_egress_through_vpc"] is True
    assert record["service_account"] == "ingest@proj-a.iam.gserviceaccount.com"
    assert record["uses_default_service_account"] is False
    assert (record["cmek"], record["kms_key_name"]) == (True, KEY)
    assert (record["trigger"], record["event_type"]) == ("event", "google.cloud.pubsub.topic.v1.messagePublished")
    assert record["cloud_run_service"] == GEN2_SERVICE and record["cloud_run_revision"] == "ingest-00004-abc"
    assert record["invoker_policy_source"] == "cloud_run_service"
    assert record["invoker_members"] == ["serviceAccount:eventarc@proj-a.iam.gserviceaccount.com"]
    assert record["invoker_iam_check_disabled"] is False and record["allows_unauthenticated"] is False
    assert record["non_service_account_invokers"] == []
    assert record["iam_bindings"][0]["role"] == "roles/cloudfunctions.developer"
    assert record["cloud_run_iam_bindings"][0]["role"] == "roles/run.invoker"
    assert record["cloud_run_iam_policy_readable"] is True


def test_a_default_1st_gen_function_is_public_and_patched_only_on_deploy():
    record = legacy_record()
    assert record["environment"] == "GEN_1" and record["trigger"] == "http"
    assert (record["update_policy"], record["automatic_base_image_updates"]) == ("on_deploy", False)
    assert record["runtime_version"] == "nodejs18_20260201_18_20_6_RC00" and record["days_since_update"] == 302
    assert record["ingress_settings"] == "INGRESS_SETTINGS_UNSPECIFIED" and record["ingress_open_to_all"] is True
    assert record["vpc_access_configured"] is False and record["vpc_egress"] is None
    assert record["routes_all_egress_through_vpc"] is False
    assert record["uses_default_service_account"] is True and record["security_level"] == "SECURE_OPTIONAL"
    assert record["invoker_policy_source"] == "function" and record["invoker_members"] == ["allUsers"]
    assert record["public_grants"] == [{"member": "allUsers", "role": "roles/cloudfunctions.invoker", "conditional": False}]
    assert record["allows_unauthenticated"] is True and record["invoker_iam_check_disabled"] is None
    assert record["non_service_account_invokers"] == ["allUsers"]
    assert record["cloud_run_service"] is None and record["cloud_run_iam_policy_readable"] is None
    assert record["create_time"] is None and record["cmek"] is False


def test_environment_and_build_variable_values_and_upload_urls_never_reach_the_evidence():
    text = json.dumps(hardened_record())
    assert SECRET_VALUE not in text and BUILD_SECRET_VALUE not in text and '"info"' not in text
    record = hardened_record()
    assert record["env_var_names"] == ["LOG_LEVEL", "STRIPE_KEY"] and record["build_env_var_names"] == ["NPM_TOKEN"]
    assert record["secret_env_vars"] == [{"name": "DB_PASSWORD", "secret": "db-password", "project": "proj-a", "version": "2"}]


def test_a_2nd_gen_function_is_public_through_its_cloud_run_service_not_its_own_policy():
    public_service = fetcher.function_record(
        HARDENED, HARDENED_POLICY, RUN_SERVICE, {"bindings": [{"role": "roles/run.invoker", "members": ["allUsers"]}]}, NOW)
    assert public_service["allows_unauthenticated"] is True
    check_off = fetcher.function_record(HARDENED, HARDENED_POLICY, {**RUN_SERVICE, "invokerIamDisabled": True}, RUN_POLICY, NOW)
    assert check_off["allows_unauthenticated"] is True and check_off["invoker_iam_check_disabled"] is True
    # a grant on the function resource does not let anyone call a 2nd gen function; it is kept in iam_bindings
    function_grant = fetcher.function_record(HARDENED, PUBLIC_POLICY, RUN_SERVICE, RUN_POLICY, NOW)
    assert function_grant["allows_unauthenticated"] is False and function_grant["public_grants"] == []
    assert function_grant["iam_bindings"][0]["members"] == ["allUsers"]


def test_what_could_not_be_read_is_unknown_not_private():
    assert fetcher.function_record(LEGACY, None, None, None, NOW)["allows_unauthenticated"] is None
    assert fetcher.function_record(HARDENED, HARDENED_POLICY, RUN_SERVICE, None, NOW)["allows_unauthenticated"] is None
    assert fetcher.function_record(HARDENED, HARDENED_POLICY, None, RUN_POLICY, NOW)["allows_unauthenticated"] is None
    no_service = {**HARDENED, "serviceConfig": {}, "state": "FAILED"}
    record = fetcher.function_record(no_service, HARDENED_POLICY, None, None, NOW)
    assert record["allows_unauthenticated"] is None and record["invoker_policy_source"] is None
    # a disabled check is public even when the policy could not be read
    off = fetcher.function_record(HARDENED, None, {"invokerIamDisabled": True}, None, NOW)
    assert off["allows_unauthenticated"] is True and off["cloud_run_iam_policy_readable"] is False


def test_update_policy_is_read_from_which_object_is_present():
    assert fetcher.update_policy({"automaticUpdatePolicy": {}}) == "automatic"
    assert fetcher.update_policy({"onDeployUpdatePolicy": {}}) == "on_deploy"
    assert fetcher.update_policy({"runtime": "go122"}) == "not_reported"
    record = fetcher.function_record({"name": GEN1, "buildConfig": {"runtime": "go122"}}, {}, None, None, NOW)
    assert record["automatic_base_image_updates"] is None and record["environment"] == "ENVIRONMENT_UNSPECIFIED"
    assert record["days_since_update"] is None


def test_egress_through_a_connector_or_a_direct_network():
    private = fetcher.egress_fields({"vpcConnector": "projects/p/locations/r/connectors/c"})
    assert private["vpc_egress"] == "PRIVATE_RANGES_ONLY" and private["routes_all_egress_through_vpc"] is False
    direct = fetcher.egress_fields({"directVpcNetworkInterface": [{"network": "prod", "subnetwork": "fn"}],
                                    "directVpcEgress": "VPC_EGRESS_ALL_TRAFFIC"})
    assert direct["routes_all_egress_through_vpc"] is True and direct["vpc_egress"] == "ALL_TRAFFIC"
    assert (direct["direct_vpc_networks"], direct["direct_vpc_subnetworks"]) == (["prod"], ["fn"])
    direct_private = fetcher.egress_fields({"directVpcNetworkInterface": [{"network": "prod"}]})
    assert direct_private["vpc_egress"] == "PRIVATE_RANGES_ONLY"
    # an egress setting with nothing to send traffic through routes nothing through a VPC
    orphan = fetcher.egress_fields({"vpcConnectorEgressSettings": "ALL_TRAFFIC", "directVpcEgress": "VPC_EGRESS_ALL_TRAFFIC"})
    assert orphan["routes_all_egress_through_vpc"] is False and orphan["vpc_egress"] is None
    # with a connector, the connector's setting decides
    mixed = fetcher.egress_fields({"vpcConnector": "c", "directVpcEgress": "VPC_EGRESS_ALL_TRAFFIC"})
    assert mixed["routes_all_egress_through_vpc"] is False


def test_the_compute_default_service_account_is_a_default_too():
    named = {**LEGACY, "serviceConfig": {"serviceAccountEmail": "123456789012-compute@developer.gserviceaccount.com"}}
    assert fetcher.function_record(named, {}, None, None, NOW)["uses_default_service_account"] is True
    assert fetcher.function_record({**LEGACY, "serviceConfig": {}}, {}, None, None, NOW)["uses_default_service_account"] is True


def test_summary_counts_and_is_documented(assert_summary_documented):
    summary = fetcher.summarize([hardened_record(), legacy_record()])
    assert summary == {
        "cloud_functions_api_readable": True,
        "total_functions": 2,
        "functions_by_environment": {"ENVIRONMENT_UNSPECIFIED": 0, "GEN_1": 1, "GEN_2": 1},
        "regions_in_use": ["us-central1", "us-east4"],
        "cloud_run_services_of_functions": [GEN2_SERVICE],
        "functions_not_active": 0,
        "runtimes_in_use": ["nodejs18", "python313"],
        "functions_by_update_policy": {"automatic": 1, "not_reported": 0, "on_deploy": 1},
        "functions_without_automatic_updates": 1,
        "least_recent_update_time": "2026-03-01T00:00:00Z",
        "days_since_least_recent_update": 302,
        "max_days_since_update_without_automatic_updates": 302,
        "functions_without_update_time": 0,
        "functions_allowing_unauthenticated": 1,
        "unauthenticated_functions": ["us-central1/legacy-hook"],
        "functions_with_unknown_invoker_access": 0,
        "functions_with_non_service_account_invokers": 1,
        "functions_by_ingress": {"ALLOW_ALL": 0, "ALLOW_INTERNAL_AND_GCLB": 0, "ALLOW_INTERNAL_ONLY": 1,
                                 "INGRESS_SETTINGS_UNSPECIFIED": 1},
        "functions_with_ingress_all": 1,
        "ingress_all_functions": ["us-central1/legacy-hook"],
        "functions_routing_all_egress_through_vpc": 1,
        "functions_not_routing_all_egress_through_vpc": 1,
        "egress_not_through_vpc_functions": ["us-central1/legacy-hook"],
        "functions_without_vpc_access": 1,
        "functions_using_default_service_account": 1,
        "service_accounts_in_use": ["ingest@proj-a.iam.gserviceaccount.com", "proj-a@appspot.gserviceaccount.com"],
        "cmek_functions": 1,
    }
    only_automatic = fetcher.summarize([hardened_record()])
    assert only_automatic["max_days_since_update_without_automatic_updates"] is None
    assert only_automatic["days_since_least_recent_update"] == 10
    empty = fetcher.summarize([], api_readable=False)
    assert empty["cloud_functions_api_readable"] is False and empty["least_recent_update_time"] is None
    assert_summary_documented("gcp/cloud_functions_configuration", summary)


# --- main() through the discovery client (needs the gcp extra) ---

LIST = r"/v2/projects/proj-a/locations/-/functions\?"


def test_fixtures_use_fields_the_api_defines(gcp_fake):
    for function in (HARDENED, LEGACY):
        assert unknown_fields("cloudfunctions", "v2", "Function", function) == []
    extras = {"serviceConfig": {"directVpcNetworkInterface": [{"network": "n", "subnetwork": "s"}],
                                "directVpcEgress": "VPC_EGRESS_ALL_TRAFFIC", "binaryAuthorizationPolicy": "p"}}
    assert unknown_fields("cloudfunctions", "v2", "Function", extras) == []
    for policy in (HARDENED_POLICY, PUBLIC_POLICY):
        assert unknown_fields("cloudfunctions", "v2", "Policy", policy) == []
    assert unknown_fields("cloudfunctions", "v2", "ListFunctionsResponse", {"functions": [], "unreachable": ["x"]}) == []
    assert unknown_fields("run", "v2", "GoogleCloudRunV2Service", {**RUN_SERVICE, "invokerIamDisabled": True}) == []
    assert unknown_fields("run", "v2", "GoogleIamV1Policy", RUN_POLICY) == []


def test_main_reads_every_page_and_writes_sorted_evidence(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(LIST, {"functions": [HARDENED], "nextPageToken": "page2"}, {"functions": [LEGACY]})
    gcp_fake.on(r"/functions/ingest:getIamPolicy", HARDENED_POLICY)
    gcp_fake.on(r"/functions/legacy-hook:getIamPolicy", PUBLIC_POLICY)
    gcp_fake.on(r"/services/ingest:getIamPolicy", RUN_POLICY)
    gcp_fake.on(r"/v2/projects/proj-a/locations/us-east4/services/ingest\?", RUN_SERVICE)
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path, environment="prod")
    assert (code, status) == (0, None)
    assert len(gcp_fake.calls) == 6 and "pageToken=page2" in gcp_fake.calls[1]
    assert all("requestedPolicyVersion=3" in c for c in gcp_fake.calls if "getIamPolicy" in c)
    functions = evidence["results"]["functions"]
    assert [(f["region"], f["name"]) for f in functions] == [("us-central1", "legacy-hook"), ("us-east4", "ingest")]
    assert [f["allows_unauthenticated"] for f in functions] == [True, False]
    assert isinstance(functions[1]["days_since_update"], int)
    summary = evidence["summary"]
    assert summary["cloud_functions_api_readable"] is True and summary["total_functions"] == 2
    assert summary["unauthenticated_functions"] == ["us-central1/legacy-hook"]
    assert summary["cloud_run_services_of_functions"] == [GEN2_SERVICE]
    metadata = evidence["metadata"]
    assert (metadata["project"], metadata["environment"]) == ("proj-a", "prod")
    assert metadata["partial_failure"] is False and metadata["api_failures"] == []
    assert "skipped_calls" not in metadata
    path = tmp_path / "evidence" / "gcp_cloud_functions_configuration_proj-a.json"
    assert path.exists()
    assert SECRET_VALUE not in path.read_text() and BUILD_SECRET_VALUE not in path.read_text()
    assert set(gcp_fake.method_ids) == {
        "cloudfunctions.projects.locations.functions.list", "cloudfunctions.projects.locations.functions.getIamPolicy",
        "run.projects.locations.services.get", "run.projects.locations.services.getIamPolicy"}
    assert gcp_fake.scopes_asked == [["https://www.googleapis.com/auth/cloud-platform"]]
    gcp_fake.assert_clean()


def test_a_project_with_only_1st_gen_functions_never_calls_cloud_run(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(LIST, {"functions": [LEGACY]})
    gcp_fake.on(r"/functions/legacy-hook:getIamPolicy", {"etag": "ACAB"})
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 0 and not any("run.googleapis.com" in c for c in gcp_fake.calls)
    assert evidence["results"]["functions"][0]["allows_unauthenticated"] is False
    gcp_fake.assert_clean()


def test_an_api_that_was_never_enabled_is_evidence_not_a_failure(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(LIST, service_disabled("cloudfunctions.googleapis.com"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    assert evidence["summary"]["cloud_functions_api_readable"] is False and evidence["summary"]["total_functions"] == 0
    assert evidence["metadata"]["partial_failure"] is False
    assert [s["operation"] for s in evidence["metadata"]["skipped_calls"]] == [
        "cloudfunctions.projects.locations.functions.list"]


def test_a_denied_list_fails_the_run_and_says_why(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(LIST, permission_denied("cloudfunctions.functions.list"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert status["code"] == "not_authorized" and "cloudfunctions.projects.locations.functions.list" in status["error"]
    assert evidence["metadata"]["partial_failure"] is True
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == [
        "cloudfunctions.projects.locations.functions.list"]
    assert evidence["summary"]["cloud_functions_api_readable"] is False


def test_a_page_that_fails_part_way_keeps_no_partial_list(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(LIST, {"functions": [HARDENED], "nextPageToken": "page2"}, permission_denied("cloudfunctions.functions.list"))
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert evidence["results"]["functions"] == [] and evidence["summary"]["cloud_functions_api_readable"] is False
    assert not any("getIamPolicy" in c for c in gcp_fake.calls)


def test_a_location_the_api_could_not_reach_is_a_failure_not_a_shorter_list(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(LIST, {"functions": [LEGACY], "unreachable": ["projects/proj-a/locations/us-east4"]})
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "target_unreachable" and "us-east4" in status["error"]
    assert evidence["results"]["functions"] == [] and evidence["summary"]["cloud_functions_api_readable"] is False


def test_an_unreadable_cloud_run_policy_fails_the_run_and_leaves_the_verdict_unknown(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(LIST, {"functions": [HARDENED, LEGACY]})
    gcp_fake.on(r"/functions/ingest:getIamPolicy", HARDENED_POLICY)
    gcp_fake.on(r"/functions/legacy-hook:getIamPolicy", {})
    gcp_fake.on(r"/services/ingest:getIamPolicy", permission_denied("run.services.getIamPolicy", GEN2_SERVICE))
    gcp_fake.on(r"/services/ingest\?", RUN_SERVICE)
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "not_authorized"
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == [
        f"run.projects.locations.services.getIamPolicy ({GEN2_SERVICE})"]
    by_name = {f["name"]: f for f in evidence["results"]["functions"]}
    assert by_name["ingest"]["allows_unauthenticated"] is None
    assert by_name["ingest"]["cloud_run_iam_policy_readable"] is False
    assert by_name["legacy-hook"]["allows_unauthenticated"] is False
    summary = evidence["summary"]
    assert summary["cloud_functions_api_readable"] is True and summary["functions_with_unknown_invoker_access"] == 1
    assert summary["functions_allowing_unauthenticated"] == 0


# --- review r1 ---

def test_a_public_grant_counts_when_the_generation_is_not_reported():
    # with no generation the function's own policy may be the one that decides, as it is for 1st gen
    unknown = {k: v for k, v in LEGACY.items() if k != "environment"}
    record = fetcher.function_record(unknown, PUBLIC_POLICY, None, None, NOW)
    assert record["environment"] == "ENVIRONMENT_UNSPECIFIED" and record["allows_unauthenticated"] is True
    assert record["public_grants"] == [{"member": "allUsers", "role": "roles/cloudfunctions.invoker", "conditional": False}]
    # with no public grant it stays unknown, not private
    assert fetcher.function_record(unknown, HARDENED_POLICY, None, None, NOW)["allows_unauthenticated"] is None


def test_a_2nd_gen_function_is_open_when_its_cloud_run_service_says_so():
    # the Cloud Run service of a function can be changed directly, and it is what takes the traffic
    drifted = fetcher.function_record(HARDENED, HARDENED_POLICY, {**RUN_SERVICE, "ingress": "INGRESS_TRAFFIC_ALL"}, RUN_POLICY, NOW)
    assert drifted["ingress_settings"] == "ALLOW_INTERNAL_ONLY" and drifted["cloud_run_ingress"] == "INGRESS_TRAFFIC_ALL"
    assert drifted["ingress_open_to_all"] is True
    summary = fetcher.summarize([drifted])
    assert summary["functions_with_ingress_all"] == 1 and summary["ingress_all_functions"] == ["us-east4/ingest"]
    assert hardened_record()["cloud_run_ingress"] == "INGRESS_TRAFFIC_INTERNAL_ONLY"
    assert hardened_record()["ingress_open_to_all"] is False
    assert legacy_record()["cloud_run_ingress"] is None


def test_the_least_recent_update_is_unknown_when_a_function_has_no_readable_update_time():
    undated = fetcher.function_record({**LEGACY, "name": GEN1 + "-2", "updateTime": "not a time"}, {}, None, None, NOW)
    summary = fetcher.summarize([hardened_record(), legacy_record(), undated])
    assert summary["functions_without_update_time"] == 1
    assert summary["least_recent_update_time"] is None and summary["days_since_least_recent_update"] is None
    assert summary["max_days_since_update_without_automatic_updates"] is None
    # an undated function that Google patches itself leaves the on-deploy age known
    automatic = fetcher.function_record({**HARDENED, "updateTime": None}, HARDENED_POLICY, RUN_SERVICE, RUN_POLICY, NOW)
    summary = fetcher.summarize([automatic, legacy_record()])
    assert summary["days_since_least_recent_update"] is None
    assert summary["max_days_since_update_without_automatic_updates"] == 302


def test_a_function_the_code_cannot_normalize_fails_the_run_and_still_writes_evidence(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(LIST, {"functions": [{**LEGACY, "serviceConfig": {"directVpcNetworkInterface": [{"network": ["prod"]}]}}]})
    gcp_fake.on(r":getIamPolicy", {})
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status is not None and evidence is not None
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == [f"normalize function ({GEN1})"]
    assert evidence["results"]["functions"] == [] and evidence["summary"]["cloud_functions_api_readable"] is False
