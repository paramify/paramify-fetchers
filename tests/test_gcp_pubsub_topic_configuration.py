"""gcp_pubsub_topic_configuration: CMEK and storage-region verdicts, and main() against a fake Pub/Sub API."""

from __future__ import annotations

from tests.gcp_fake import (
    gcp_fake_fixture,  # noqa: F401
    load_fetcher,
    permission_denied,
    service_disabled,
    unknown_fields,
)

fetcher = load_fetcher("pubsub_topic_configuration")

KEY = "projects/keys-proj/locations/us-east4/keyRings/app/cryptoKeys/pubsub"
CMEK_TOPIC = {
    "name": "projects/proj-a/topics/orders",
    "kmsKeyName": KEY,
    "messageStoragePolicy": {"allowedPersistenceRegions": ["us-east4", "us-central1"], "enforceInTransit": True},
    "messageRetentionDuration": "86400s",
    "state": "ACTIVE",
    "labels": {"team": "payments"},
}
PLAIN_TOPIC = {"name": "projects/proj-a/topics/audit", "state": "ACTIVE"}


# --- pure transforms (no SDK) ---

def test_a_topic_with_a_key_is_cmek_and_names_the_keys_project_and_location():
    record = fetcher.topic_record(CMEK_TOPIC)
    assert record["name"] == "orders"
    assert record["resource_name"] == "projects/proj-a/topics/orders"
    assert record["cmek"] is True
    assert record["kms_key_name"] == KEY
    assert (record["kms_key_project"], record["kms_key_location"]) == ("keys-proj", "us-east4")
    assert record["allowed_persistence_regions"] == ["us-central1", "us-east4"]
    assert record["has_storage_policy"] is True and record["enforce_in_transit"] is True
    assert record["message_retention_duration"] == "86400s"
    assert record["labels"] == {"team": "payments"}


def test_a_topic_without_a_key_is_google_managed():
    record = fetcher.topic_record(PLAIN_TOPIC)
    assert record["cmek"] is False and record["kms_key_name"] is None
    assert (record["kms_key_project"], record["kms_key_location"]) == (None, None)
    assert record["has_storage_policy"] is False and record["allowed_persistence_regions"] == []
    assert record["enforce_in_transit"] is False and record["labels"] == {}


def test_a_malformed_key_name_is_kept_but_not_split():
    record = fetcher.topic_record({"name": "projects/p/topics/t", "kmsKeyName": "not/a/key"})
    assert record["cmek"] is True and record["kms_key_name"] == "not/a/key"
    assert (record["kms_key_project"], record["kms_key_location"]) == (None, None)


def test_an_empty_key_name_is_not_read_as_customer_managed():
    record = fetcher.topic_record({"name": "projects/p/topics/t", "kmsKeyName": ""})
    assert (record["cmek"], record["kms_key_name"]) == (False, None)
    summary = fetcher.summarize([record])
    assert (summary["cmek_topics"], summary["google_managed_topics"], summary["kms_keys_in_use"]) == (0, 1, [])


def test_a_topic_list_entry_that_is_not_a_topic_does_not_read_as_encrypted():
    record = fetcher.topic_record(None)
    assert (record["cmek"], record["name"], record["allowed_persistence_regions"]) == (False, None, [])


def test_summary_counts_and_is_documented(assert_summary_documented):
    topics = [fetcher.topic_record(t) for t in (CMEK_TOPIC, PLAIN_TOPIC, {**CMEK_TOPIC, "name": "projects/proj-a/topics/b"})]
    summary = fetcher.summarize(topics)
    assert summary == {
        "pubsub_api_readable": True,
        "total_topics": 3,
        "cmek_topics": 2,
        "google_managed_topics": 1,
        "cmek_percentage": 66,
        "kms_keys_in_use": [KEY],
        "topics_with_storage_policy": 2,
        "allowed_persistence_regions": ["us-central1", "us-east4"],
    }
    assert fetcher.summarize([])["cmek_percentage"] == 0
    assert_summary_documented("gcp/pubsub_topic_configuration", summary)


# --- main() through the discovery client (needs the gcp extra) ---

def test_fixtures_use_fields_the_api_defines(gcp_fake):
    assert unknown_fields("pubsub", "v1", "Topic", CMEK_TOPIC) == []
    assert unknown_fields("pubsub", "v1", "Topic", PLAIN_TOPIC) == []


def test_main_reads_every_page_and_writes_sorted_evidence(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/v1/projects/proj-a/topics", {"topics": [CMEK_TOPIC], "nextPageToken": "page2"}, {"topics": [PLAIN_TOPIC]})
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path, environment="prod")
    assert (code, status) == (0, None)
    assert len(gcp_fake.calls) == 2 and "pageToken=page2" in gcp_fake.calls[1]
    assert [t["name"] for t in evidence["results"]["topics"]] == ["audit", "orders"]
    assert evidence["summary"]["total_topics"] == 2 and evidence["summary"]["cmek_topics"] == 1
    metadata = evidence["metadata"]
    assert (metadata["project"], metadata["environment"]) == ("proj-a", "prod")
    assert metadata["partial_failure"] is False and metadata["api_failures"] == []
    assert "skipped_calls" not in metadata
    assert (tmp_path / "evidence" / "gcp_pubsub_topic_configuration_proj-a.json").exists()
    gcp_fake.assert_clean()


def test_an_api_that_was_never_enabled_is_evidence_not_a_failure(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/topics", service_disabled("pubsub.googleapis.com"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    assert evidence["summary"]["pubsub_api_readable"] is False and evidence["summary"]["total_topics"] == 0
    assert evidence["metadata"]["partial_failure"] is False
    assert [s["operation"] for s in evidence["metadata"]["skipped_calls"]] == ["pubsub.projects.topics.list"]


def test_a_denied_list_fails_the_run_and_says_why(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/topics", permission_denied("pubsub.topics.list"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert status["code"] == "not_authorized" and "pubsub.projects.topics.list" in status["error"]
    assert evidence["metadata"]["partial_failure"] is True
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == ["pubsub.projects.topics.list"]
    assert evidence["summary"]["pubsub_api_readable"] is False


def test_a_page_that_fails_part_way_keeps_no_partial_list(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/topics", {"topics": [CMEK_TOPIC], "nextPageToken": "page2"}, permission_denied("pubsub.topics.list"))
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert evidence["results"]["topics"] == [] and evidence["summary"]["pubsub_api_readable"] is False
