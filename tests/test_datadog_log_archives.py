"""datadog_log_archives: archive protection, custom destinations and the Datadog site. No network, made-up data."""

from __future__ import annotations

import json
from typing import Any, Dict

import pytest

ARCHIVES = "GET /api/v2/logs/config/archives"
DESTINATIONS = "GET /api/v2/logs/config/custom-destinations"
DESTINATION_FIELDS = ("total_custom_destinations", "enabled_custom_destinations", "enabled_custom_destination_hosts")
KMS_KEY = "arn:aws:kms:us-east-1:000000000000:key/example"


def archive(name: str, destination: Any, **attrs: Any) -> Dict[str, Any]:
    return {"type": "archives", "id": name, "attributes": {
        "name": name, "query": "*", "state": "WORKING", "include_tags": True, "destination": destination, **attrs}}


def s3(integration: Dict[str, Any], **extra: Any) -> Dict[str, Any]:
    return {"type": "s3", "bucket": "example-logs", "path": "/dd", "integration": integration, **extra}


def forward(name: str, enabled: Any, **target: Any) -> Dict[str, Any]:
    return {"id": name, "type": "custom_destination", "attributes": {
        "name": name, "enabled": enabled, "query": "source:app", "forward_tags": False, "forwarder_destination": target}}


ROLE = {"account_id": "000000000000", "role_name": "DatadogArchive"}
BODY = {"data": [
    archive("role", s3(ROLE, encryption={"type": "SSE_KMS", "key": KMS_KEY}, storage_class="GLACIER_IR"),
            rehydration_max_scan_size_in_gb=100, rehydration_tags=["team:sec"]),
    archive("key", s3({"access_key_id": "ACCESS-KEY-TEXT"}, encryption={"type": "NO_OVERRIDE"}), rehydration_max_scan_size_in_gb=None),
    archive("bare", s3({}), rehydration_max_scan_size_in_gb=5),
    archive("azure", {"type": "azure", "container": "logs", "storage_account": "examplelogs", "region": "eastus",
                      "integration": {"client_id": "c", "tenant_id": "t"}}, rehydration_max_scan_size_in_gb=5),
    archive("gcs", {"type": "gcs", "bucket": "example-gcs", "integration": {"client_email": "a@example.com"}}, rehydration_max_scan_size_in_gb=5),
    archive("gone", None, rehydration_max_scan_size_in_gb=5),
]}
FORWARDS = {"data": [
    forward("web", True, type="http", endpoint="https://collector.example.com/receiver/TOKEN-TEXT?k=TOKEN-TEXT",
            auth={"type": "custom_header", "header_name": "x"}),
    forward("sentinel", True, type="microsoft_sentinel", data_collection_endpoint="https://dce.example.net/x"),
    forward("old", False, type="splunk_hec", endpoint="https://splunk.example.org:8088"),
]}


def test_protection_and_destinations_are_summarized(run_datadog, assert_summary_documented):
    code, evidence, status, _ = run_datadog("log_archives", {ARCHIVES: BODY, DESTINATIONS: FORWARDS})
    summary, records = evidence["summary"], {a["name"]: a for a in evidence["data"]}

    assert (code, status) == (0, None)
    assert summary["archives_by_encryption"] == {
        "SSE_KMS": 1, "SSE_S3": 0, "NO_OVERRIDE": 1, "not_stated": 2, "set_in_the_cloud_provider": 2}
    assert summary["archives_by_access_type"] == {
        "aws_role": 1, "aws_access_key": 1, "azure_app": 1, "gcp_service_account": 1, "unknown": 2}
    assert summary["archives_without_rehydration_limit"] == ["key"]
    assert [records[n]["rehydration_limit_set"] for n in ("role", "key")] == [True, False]
    assert (records["role"]["encryption_key"], records["role"]["storage_class"]) == (KMS_KEY, "GLACIER_IR")
    assert (records["azure"]["region"], records["role"]["rehydration_tags"]) == ("eastus", ["team:sec"])
    assert [summary[f] for f in DESTINATION_FIELDS] == [3, 2, ["collector.example.com", "dce.example.net"]]
    assert summary["custom_destinations_read"] == "read"
    assert evidence["custom_destinations"][0]["auth_type"] == "custom_header"
    assert_summary_documented("datadog/log_archives", summary)


@pytest.mark.parametrize("archives, destinations, found", [
    ([], [], "no log archives and no custom destinations"),
    (BODY["data"][:1], [], "1 log archive and no custom destinations"),
    (BODY["data"], FORWARDS["data"], "6 log archives and 3 custom destinations"),
], ids=["none", "one", "many"])
def test_what_datadog_listed_is_said_in_words(archives, destinations, found, run_datadog):
    code, evidence, status, _ = run_datadog("log_archives", {ARCHIVES: {"data": archives}, DESTINATIONS: {"data": destinations}})
    summary = evidence["summary"]
    assert (code, status) == (0, None)
    assert evidence["message"] == (  # a hidden archive is possible whatever the count
        f"Datadog answered both reads and listed {found}. "
        "It leaves out, without a sign, an archive restricted to roles this account doesn't have.")
    assert evidence["metadata"] == {"partial_failure": False, "api_failures": []}
    assert (summary["total_archives"], summary["total_custom_destinations"]) == (len(archives), len(destinations))
    if not archives:
        assert None not in [v for k, v in summary.items() if not k.startswith("datadog_site")]
        assert (evidence["custom_destinations"], summary["enabled_custom_destination_hosts"]) == ([], [])


def test_no_access_key_or_endpoint_path_is_written(run_datadog):
    _, evidence, _, _ = run_datadog("log_archives", {ARCHIVES: BODY, DESTINATIONS: FORWARDS})
    assert "-TEXT" not in json.dumps(evidence)


@pytest.mark.parametrize("address, host", [
    ("https://user:PRIVATE-TEXT@collector.example.com:8088/x", "collector.example.com"),
    ("https://PRIVATE\u2100TEXT@collector.example.com/", "unknown"),
    ("https://PRIVATE/TEXT@collector.example.com/", "unknown"),
    ("https://PRIVATE?TEXT@collector.example.com/", "unknown"),
    ("https://PRIVATE#TEXT@collector.example.com/", "unknown"),
    ("https://[PRIVATE-TEXT", "unknown"),
    ("PRIVATE-TEXT", "unknown"),
    (["PRIVATE-TEXT"], "unknown"),
    (None, "unknown"),
])
def test_a_malformed_address_gives_no_host_and_quotes_nothing(address, host, run_datadog, caplog):
    body = {"data": [forward("web", True, type="http", endpoint=address)]}
    code, evidence, status, _ = run_datadog("log_archives", {ARCHIVES: BODY, DESTINATIONS: body})
    assert (code, status) == (0, None)
    assert evidence["summary"]["enabled_custom_destination_hosts"] == [host]
    assert "private" not in (json.dumps(evidence) + caplog.text).lower()


@pytest.mark.parametrize("odd", [None, "PRIVATE-TEXT", {"id": "x", "attributes": ["PRIVATE-TEXT"]}], ids=["null", "text", "list"])
def test_one_odd_destination_fails_the_run_and_keeps_the_rest(odd, run_datadog):
    body = {"data": [*FORWARDS["data"], odd]}
    code, evidence, _, _ = run_datadog("log_archives", {ARCHIVES: BODY, DESTINATIONS: body})
    assert (code, evidence["status"]) == (1, "partial_failure")
    assert [d["name"] for d in evidence["custom_destinations"]] == ["web", "sentinel", "old"]
    assert [evidence["summary"][f] for f in DESTINATION_FIELDS] == [None] * 3
    assert evidence["summary"]["custom_destinations_read"] == "failed"
    assert (evidence["summary"]["total_archives"], evidence["summary"]["archives_by_encryption"]["SSE_KMS"]) == (6, 1)
    assert "PRIVATE-TEXT" not in json.dumps(evidence)


@pytest.mark.parametrize("bucket", [s3(["PRIVATE-TEXT"]), s3(ROLE, encryption={"type": ["PRIVATE-TEXT"]})], ids=["sign-in", "encryption"])
def test_an_odd_protection_setting_keeps_every_archive(bucket, run_datadog):
    body = {"data": [*BODY["data"], archive("odd", bucket, rehydration_max_scan_size_in_gb=1)]}
    code, evidence, _, _ = run_datadog("log_archives", {ARCHIVES: body, DESTINATIONS: FORWARDS})
    summary = evidence["summary"]
    assert (code, summary["total_archives"], evidence["data"][-1]["access_type"]) == (1, 7, None)
    assert [summary[f] for f in ("archives_by_encryption", "archives_by_access_type", "archives_without_rehydration_limit")] == [None] * 3
    assert summary["enabled_custom_destinations"] == 2
    assert "PRIVATE-TEXT" not in json.dumps(evidence)


@pytest.mark.parametrize("odd", [{"id": "null", "attributes": None}, archive("null", {"type": None}, state=None)],
                         ids=["attributes", "type-and-state"])
def test_a_null_in_one_archive_keeps_every_archive(odd, run_datadog):
    code, evidence, status, _ = run_datadog("log_archives", {ARCHIVES: {"data": [*BODY["data"], odd]}, DESTINATIONS: FORWARDS})
    summary = evidence["summary"]
    assert (code, status) == (0, None)
    assert (summary["total_archives"], summary["enabled_archives"], summary["archives_by_state"]["UNKNOWN"]) == (7, 6, 1)
    assert summary["archives_by_destination_type"] == {"s3": 3, "azure": 1, "gcs": 1, "unknown": 2}


def test_a_rehydration_setting_datadog_left_out_is_unknown_not_limited(run_datadog):
    body = {"data": [archive("bare", s3({}))]}
    code, evidence, _, _ = run_datadog("log_archives", {ARCHIVES: body, DESTINATIONS: FORWARDS})
    assert (code, evidence["data"][0]["rehydration_limit_set"], evidence["data"][0]["rehydration_tags"]) == (0, None, None)
    assert evidence["summary"]["archives_without_rehydration_limit"] is None


@pytest.mark.parametrize("reply, read", [
    ((403, {"errors": ["Forbidden"]}), "not_permitted"), ((401, {}), "failed"), ((500, {}), "failed"), ({"data": None}, "failed"),
], ids=["refused", "unauthorized", "server-error", "no-list"])
def test_unread_destinations_are_null_and_fail_but_keep_the_archives(reply, read, run_datadog):
    code, evidence, status, _ = run_datadog("log_archives", {ARCHIVES: BODY, DESTINATIONS: reply})

    assert (code, evidence["status"], status["code"]) == (1, "partial_failure", "partial_failure")
    assert [evidence["summary"][f] for f in DESTINATION_FIELDS] == [None] * 3
    assert evidence["custom_destinations"] is None
    assert evidence["message"].startswith("Incomplete collection: ")
    assert (evidence["summary"]["total_archives"], evidence["summary"]["enabled_archives"]) == (6, 6)
    [failure] = evidence["metadata"]["api_failures"]
    assert failure["operation"] == "Datadog list custom log destinations"
    assert evidence["summary"]["custom_destinations_read"] == read
    assert failure.get("permission") == ("logs_read_config or logs_read_data" if read == "not_permitted" else None)


@pytest.mark.parametrize("enabled", [None, "false"])
def test_a_destination_that_does_not_say_it_is_on_makes_the_enabled_figures_unknown(enabled, run_datadog):
    body = {"data": [*FORWARDS["data"], forward("odd", enabled, type="http", endpoint="https://x.example.com")]}
    _, evidence, _, _ = run_datadog("log_archives", {ARCHIVES: BODY, DESTINATIONS: body})
    assert [evidence["summary"][f] for f in DESTINATION_FIELDS] == [4, None, None]


@pytest.mark.parametrize("base_url, site, location, government", [
    ("https://api.datadoghq.com", "datadoghq.com", "US", False),
    ("https://api.datadoghq.eu/", "datadoghq.eu", "EU (Germany)", False),
    ("https://api.ddog-gov.com", "ddog-gov.com", "US", True),
    ("https://api.us2.ddog-gov.com", "us2.ddog-gov.com", "US", True),
    ("https://datadog-proxy.example.com", "datadog-proxy.example.com", None, None),
])
def test_the_site_comes_from_the_base_url(base_url, site, location, government, run_datadog):
    root = base_url.rstrip("/")
    routes = {f"GET {root}{r.split(' ')[1]}": body for r, body in ((ARCHIVES, BODY), (DESTINATIONS, FORWARDS))}
    _, evidence, _, _ = run_datadog("log_archives", routes, {"DATADOG_BASE_URL": base_url})
    summary = evidence["summary"]
    assert (summary["datadog_site"], summary["datadog_site_location"], summary["datadog_site_is_government"]) == (
        site, location, government)


def test_the_fields_that_were_there_did_not_change(run_datadog):
    _, evidence, _, _ = run_datadog("log_archives", {ARCHIVES: BODY, DESTINATIONS: FORWARDS})
    first = evidence["data"][0]
    before = {"id": "role", "name": "role", "state": "WORKING", "destination_type": "s3", "storage_location": "example-logs",
              "storage_account": None, "destination_path": "/dd", "includeTags": True, "query": "*"}
    assert {k: first[k] for k in before} == before
    assert evidence["summary"]["archives_summary"][0] == {
        "name": "role", "state": "WORKING", "destination_type": "s3", "bucket": "example-logs", "destination_path": "/dd"}
