"""gcp_cloud_storage_encryption_status: retention lock, lifecycle rules, soft delete and holds, and main() through the real storage client."""

from __future__ import annotations

import json

import pytest

from tests.gcp_fake import load_fetcher, unknown_fields

fetcher = load_fetcher("cloud_storage_encryption_status")

KEY = "projects/keys-proj/locations/us/keyRings/data/cryptoKeys/storage"

# Shapes as buckets.list returns them: int64 values are strings, and an unset block is absent.
LOCKED_BUCKET = {
    "kind": "storage#bucket",
    "name": "bitrip-records",
    "location": "US",
    "locationType": "multi-region",
    "storageClass": "STANDARD",
    "labels": {"data": "records"},
    "encryption": {"defaultKmsKeyName": KEY},
    "iamConfiguration": {"uniformBucketLevelAccess": {"enabled": True}, "publicAccessPrevention": "enforced"},
    "versioning": {"enabled": True},
    "retentionPolicy": {"retentionPeriod": "31536000", "effectiveTime": "2026-01-10T00:00:00.000Z", "isLocked": True},
    "lifecycle": {
        "rule": [
            {"action": {"type": "SetStorageClass", "storageClass": "COLDLINE"},
             "condition": {"age": 90, "matchesStorageClass": ["STANDARD", "NEARLINE"]}},
            {"action": {"type": "Delete"}, "condition": {"age": 400}},
            {"action": {"type": "Delete"},
             "condition": {"isLive": False, "numNewerVersions": 3, "daysSinceNoncurrentTime": 30}},
        ]
    },
    "softDeletePolicy": {"retentionDurationSeconds": "604800", "effectiveTime": "2026-01-10T00:00:00.000Z"},
    "defaultEventBasedHold": True,
    "objectRetention": {"mode": "Enabled"},
}
UNLOCKED_BUCKET = {
    "name": "bitrip-uploads",
    "location": "US-EAST4",
    "locationType": "region",
    "storageClass": "STANDARD",
    "iamConfiguration": {"uniformBucketLevelAccess": {"enabled": True}, "publicAccessPrevention": "inherited"},
    "retentionPolicy": {"retentionPeriod": "2592000", "effectiveTime": "2026-03-01T00:00:00.000Z"},
    "softDeletePolicy": {"retentionDurationSeconds": "0"},
}
PLAIN_BUCKET = {"name": "scratch", "location": "US", "locationType": "multi-region", "storageClass": "STANDARD"}
EVERY_CONDITION_RULE = {
    "action": {"type": "Delete"},
    "condition": {
        "age": 0,
        "createdBefore": "2026-01-01",
        "customTimeBefore": "2026-02-01",
        "daysSinceCustomTime": 5,
        "daysSinceNoncurrentTime": 6,
        "isLive": True,
        "matchesPattern": ".*\\.tmp",
        "matchesPrefix": ["tmp/", "cache/"],
        "matchesStorageClass": ["STANDARD"],
        "matchesSuffix": [".tmp"],
        "noncurrentTimeBefore": "2026-03-01",
        "numNewerVersions": 2,
        "sizeAboveBytes": "1024",
        "sizeBelowBytes": "1048576",
    },
}

EXISTING_FIELDS = {"name", "location", "location_type", "cmek", "kms_key_name", "uniform_bucket_level_access",
                   "versioning_enabled", "has_retention_policy", "retention_period_seconds", "public_access_prevention"}
EXISTING_SUMMARY_FIELDS = {"total_buckets", "cmek_buckets", "google_managed_buckets", "cmek_percentage",
                           "uniform_access_buckets", "versioned_buckets"}


# --- pure transforms (no SDK) ---

def test_the_fields_the_record_had_before_keep_their_values():
    record = fetcher.bucket_record(LOCKED_BUCKET)
    assert EXISTING_FIELDS <= set(record)
    assert {k: record[k] for k in EXISTING_FIELDS} == {
        "name": "bitrip-records", "location": "US", "location_type": "multi-region", "cmek": True,
        "kms_key_name": KEY, "uniform_bucket_level_access": True, "versioning_enabled": True,
        "has_retention_policy": True,
        # Kept as the API sends it, a string, as before.
        "retention_period_seconds": "31536000",
        "public_access_prevention": "enforced",
    }
    plain = fetcher.bucket_record(PLAIN_BUCKET)
    assert {k: plain[k] for k in EXISTING_FIELDS} == {
        "name": "scratch", "location": "US", "location_type": "multi-region", "cmek": False, "kms_key_name": None,
        "uniform_bucket_level_access": False, "versioning_enabled": False, "has_retention_policy": False,
        "retention_period_seconds": None, "public_access_prevention": None,
    }


def test_a_locked_retention_policy_is_read_with_its_period_and_effective_time():
    record = fetcher.bucket_record(LOCKED_BUCKET)
    assert record["retention_policy_locked"] is True
    assert record["retention_policy_effective_time"] == "2026-01-10T00:00:00.000Z"
    assert record["retention_period_days"] == 365
    assert record["default_event_based_hold"] is True
    assert (record["object_retention_mode"], record["object_retention_enabled"]) == ("Enabled", True)
    assert (record["storage_class"], record["labels"]) == ("STANDARD", {"data": "records"})


def test_an_unlocked_policy_and_no_policy_both_read_as_not_locked_and_differ_by_has_retention_policy():
    unlocked = fetcher.bucket_record(UNLOCKED_BUCKET)
    assert (unlocked["has_retention_policy"], unlocked["retention_policy_locked"]) == (True, False)
    assert unlocked["retention_period_days"] == 30
    plain = fetcher.bucket_record(PLAIN_BUCKET)
    assert (plain["has_retention_policy"], plain["retention_policy_locked"]) == (False, False)
    assert plain["retention_policy_effective_time"] is None and plain["retention_period_days"] is None
    assert plain["default_event_based_hold"] is False
    assert (plain["object_retention_mode"], plain["object_retention_enabled"]) == (None, False)
    assert plain["labels"] == {}


def test_lifecycle_rules_keep_every_action_and_condition():
    record = fetcher.bucket_record(LOCKED_BUCKET)
    assert record["lifecycle_rule_count"] == 3 and record["lifecycle_action_types"] == ["Delete", "SetStorageClass"]
    assert record["has_delete_lifecycle_rule"] is True and record["delete_lifecycle_rule_count"] == 2
    # Only one of the two Delete rules has an age condition.
    assert record["delete_rule_age_days"] == [400] and record["minimum_delete_age_days"] == 400
    by_conditions = {tuple(r["conditions_set"]): r for r in record["lifecycle_rules"]}
    age_delete = by_conditions[("age_days",)]
    assert (age_delete["action_type"], age_delete["storage_class"], age_delete["age_days"]) == ("Delete", None, 400)
    assert age_delete["is_live"] is None and age_delete["matches_prefix"] == [] and age_delete["other_conditions"] == []
    noncurrent = by_conditions[("days_since_noncurrent_time", "is_live", "num_newer_versions")]
    assert (noncurrent["is_live"], noncurrent["num_newer_versions"], noncurrent["days_since_noncurrent_time"]) == (False, 3, 30)
    assert noncurrent["age_days"] is None
    move = by_conditions[("age_days", "matches_storage_class")]
    assert (move["action_type"], move["storage_class"]) == ("SetStorageClass", "COLDLINE")
    assert move["matches_storage_class"] == ["NEARLINE", "STANDARD"]
    # Sorted, so the order the API sends them in does not change the evidence.
    reordered = {**LOCKED_BUCKET, "lifecycle": {"rule": list(reversed(LOCKED_BUCKET["lifecycle"]["rule"]))}}
    assert fetcher.bucket_record(reordered)["lifecycle_rules"] == record["lifecycle_rules"]


def test_a_rule_with_every_condition_and_an_age_of_zero():
    rule = fetcher.lifecycle_rule_record(EVERY_CONDITION_RULE)
    # False and 0 are real values, not "unset".
    assert rule["age_days"] == 0 and rule["is_live"] is True
    assert rule["conditions_set"] == [name for name, _api, _kind in fetcher._LIFECYCLE_CONDITIONS]
    assert rule["matches_prefix"] == ["cache/", "tmp/"] and rule["matches_pattern"] == ".*\\.tmp"
    assert (rule["size_above_bytes"], rule["size_below_bytes"]) == (1024, 1048576)
    record = fetcher.bucket_record({"name": "b", "lifecycle": {"rule": [EVERY_CONDITION_RULE]}})
    assert record["delete_rule_age_days"] == [0] and record["minimum_delete_age_days"] == 0
    assert record["has_delete_lifecycle_rule"] is True
    live_false = fetcher.lifecycle_rule_record({"action": {"type": "Delete"}, "condition": {"isLive": False}})
    assert live_false["is_live"] is False and live_false["conditions_set"] == ["is_live"]


def test_a_condition_this_code_does_not_know_is_named_not_dropped():
    rule = fetcher.lifecycle_rule_record({"action": {"type": "Delete"}, "condition": {"age": 7, "someNewCondition": 1}})
    assert rule["other_conditions"] == ["someNewCondition"] and rule["conditions_set"] == ["age_days"]
    empty = fetcher.lifecycle_rule_record({})
    assert empty["action_type"] is None and empty["conditions_set"] == [] and empty["other_conditions"] == []


def test_no_lifecycle_block_and_an_empty_rule_list_both_mean_no_rules():
    for bucket in (PLAIN_BUCKET, {**PLAIN_BUCKET, "lifecycle": {}}, {**PLAIN_BUCKET, "lifecycle": {"rule": []}}):
        record = fetcher.bucket_record(bucket)
        assert record["lifecycle_rules"] == [] and record["lifecycle_rule_count"] == 0
        assert record["has_delete_lifecycle_rule"] is False and record["minimum_delete_age_days"] is None
        assert record["lifecycle_action_types"] == [] and record["delete_rule_age_days"] == []
    only_move = {"name": "b", "lifecycle": {"rule": [LOCKED_BUCKET["lifecycle"]["rule"][0]]}}
    assert fetcher.bucket_record(only_move)["has_delete_lifecycle_rule"] is False


def test_soft_delete_off_is_zero_and_no_policy_is_unknown():
    on = fetcher.bucket_record(LOCKED_BUCKET)
    assert (on["soft_delete_retention_seconds"], on["soft_delete_enabled"]) == (604800, True)
    assert on["soft_delete_effective_time"] == "2026-01-10T00:00:00.000Z"
    off = fetcher.bucket_record(UNLOCKED_BUCKET)
    assert (off["soft_delete_retention_seconds"], off["soft_delete_enabled"]) == (0, False)
    absent = fetcher.bucket_record(PLAIN_BUCKET)
    assert (absent["soft_delete_retention_seconds"], absent["soft_delete_enabled"]) == (None, False)
    assert fetcher.whole_number("12") == 12 and fetcher.whole_number(12) == 12
    assert fetcher.whole_number(None) is None and fetcher.whole_number("n/a") is None and fetcher.whole_number(True) is None


def test_summary_counts_locked_unlocked_and_delete_rules():
    delete_only = {"name": "tmp", "lifecycle": {"rule": [{"action": {"type": "Delete"}, "condition": {"age": 7}}]}}
    buckets = [fetcher.bucket_record(b) for b in (LOCKED_BUCKET, UNLOCKED_BUCKET, PLAIN_BUCKET, delete_only)]
    summary = fetcher.summarize(buckets)
    assert EXISTING_SUMMARY_FIELDS <= set(summary)
    assert {k: summary[k] for k in EXISTING_SUMMARY_FIELDS} == {
        "total_buckets": 4, "cmek_buckets": 1, "google_managed_buckets": 3, "cmek_percentage": 25,
        "uniform_access_buckets": 2, "versioned_buckets": 1,
    }
    assert summary["buckets_with_retention_policy"] == 2
    assert summary["buckets_with_locked_retention_policy"] == 1
    assert summary["buckets_with_unlocked_retention_policy"] == 1
    assert summary["buckets_without_retention_policy"] == 2
    assert summary["buckets_with_lifecycle_rules"] == 2
    assert summary["buckets_with_delete_lifecycle_rule"] == 2
    assert summary["buckets_without_delete_lifecycle_rule"] == 2
    assert summary["buckets_with_locked_retention_policy_and_delete_rule"] == 1
    assert summary["buckets_with_soft_delete"] == 1
    assert summary["buckets_with_default_event_based_hold"] == 1
    assert summary["buckets_with_object_retention"] == 1
    empty = fetcher.summarize([])
    assert empty["buckets_with_locked_retention_policy"] == 0 and empty["buckets_without_delete_lifecycle_rule"] == 0


def test_summary_still_works_on_records_without_the_new_fields():
    old_shape = [{k: v for k, v in fetcher.bucket_record(b).items() if k in EXISTING_FIELDS}
                 for b in (LOCKED_BUCKET, PLAIN_BUCKET)]
    summary = fetcher.summarize(old_shape)
    assert summary["total_buckets"] == 2 and summary["cmek_buckets"] == 1
    assert summary["buckets_with_retention_policy"] == 1 and summary["buckets_with_locked_retention_policy"] == 0
    assert summary["buckets_without_delete_lifecycle_rule"] == 2


# --- main() through the real google-cloud-storage client, over a fake HTTP session (needs the gcp extra) ---

def test_fixtures_use_fields_the_api_defines():
    pytest.importorskip("googleapiclient", reason="needs the gcp extra: pip install -e '.[gcp]'")
    for bucket in (LOCKED_BUCKET, UNLOCKED_BUCKET, PLAIN_BUCKET, {"name": "b", "lifecycle": {"rule": [EVERY_CONDITION_RULE]}}):
        assert unknown_fields("storage", "v1", "Bucket", bucket) == []
    # Every condition the API defines is one the record copies.
    from tests.gcp_fake import _document

    conditions = _document("storage", "v1")["schemas"]["Bucket"]["properties"]["lifecycle"]["properties"]["rule"][
        "items"]["properties"]["condition"]["properties"]
    assert sorted(conditions) == sorted(api_name for _name, api_name, _kind in fetcher._LIFECYCLE_CONDITIONS)


class FakeSession:
    """Stands in for the requests session the storage client sends through: canned JSON pages, in order."""

    is_mtls = False

    def __init__(self, *pages):
        self.pages = list(pages)
        self.urls: list[str] = []

    def request(self, method=None, url=None, headers=None, data=None, timeout=None, **_kwargs):
        import requests

        self.urls.append(url)
        status, body = self.pages.pop(0) if len(self.pages) > 1 else self.pages[0]
        response = requests.Response()
        response.status_code = status
        response._content = json.dumps(body).encode()
        response.headers["Content-Type"] = "application/json"
        response.request = requests.Request(method, url).prepare()
        return response


def run_main(session: FakeSession, monkeypatch, tmp_path):
    storage = pytest.importorskip("google.cloud.storage", reason="needs the gcp extra: pip install -e '.[gcp]'")
    from google.auth.credentials import AnonymousCredentials

    real_client = storage.Client
    monkeypatch.setattr(storage, "Client",
                        lambda project=None, credentials=None: real_client(project=project, credentials=credentials, _http=session))
    monkeypatch.setattr(fetcher, "credentials", AnonymousCredentials)
    for name in ("GCLOUD_PROJECT", "GCP_ENVIRONMENT", "GCP_AUTH_SCOPES"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", "proj-a")
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path / "evidence"))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
    code = fetcher.main()
    evidence = json.loads((tmp_path / "evidence" / "gcp_cloud_storage_encryption_status_proj-a.json").read_text())
    status_file = tmp_path / "status.json"
    return code, evidence, json.loads(status_file.read_text()) if status_file.exists() else None


def test_main_reads_the_retention_fields_from_the_bucket_list_itself(monkeypatch, tmp_path):
    session = FakeSession(
        (200, {"kind": "storage#buckets", "items": [UNLOCKED_BUCKET, PLAIN_BUCKET], "nextPageToken": "page2"}),
        (200, {"kind": "storage#buckets", "items": [LOCKED_BUCKET]}),
    )
    code, evidence, status = run_main(session, monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    # One list call per page and no per-bucket get: the list response carries the whole bucket resource.
    assert len(session.urls) == 2 and all("/storage/v1/b?" in url for url in session.urls)
    assert all("projection=noAcl" in url and "project=proj-a" in url and "fields=" not in url for url in session.urls)
    assert "pageToken=page2" in session.urls[1]

    buckets = evidence["results"]["buckets"]
    assert [b["name"] for b in buckets] == ["bitrip-records", "bitrip-uploads", "scratch"]
    records = buckets[0]
    assert records["retention_policy_locked"] is True and records["retention_period_days"] == 365
    assert records["lifecycle_rule_count"] == 3 and records["minimum_delete_age_days"] == 400
    assert records["soft_delete_retention_seconds"] == 604800 and records["cmek"] is True
    summary = evidence["summary"]
    assert summary["total_buckets"] == 3 and summary["cmek_buckets"] == 1
    assert summary["buckets_with_locked_retention_policy"] == 1
    assert summary["buckets_with_unlocked_retention_policy"] == 1
    assert summary["buckets_with_delete_lifecycle_rule"] == 1
    assert summary["buckets_without_delete_lifecycle_rule"] == 2
    assert evidence["metadata"]["partial_failure"] is False and evidence["metadata"]["api_failures"] == []


def test_a_denied_bucket_list_fails_the_run_and_keeps_no_partial_list(monkeypatch, tmp_path):
    denied = {"error": {"code": 403, "message": "caller does not have storage.buckets.list access to the Google Cloud project. "
                                               "Permission 'storage.buckets.list' denied on resource (or it may not exist)."}}
    session = FakeSession((200, {"items": [LOCKED_BUCKET], "nextPageToken": "page2"}), (403, denied))
    code, evidence, status = run_main(session, monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "not_authorized" and "storage.buckets.list" in status["error"]
    assert evidence["metadata"]["partial_failure"] is True
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == ["storage.buckets.list"]
    assert evidence["results"]["buckets"] == [] and evidence["summary"]["total_buckets"] == 0
    assert evidence["summary"]["buckets_with_locked_retention_policy"] == 0


# --- review r6 ---

def test_a_lock_flag_without_a_retention_period_is_not_a_locked_policy():
    # The instructions say locked is true only when the bucket has a retention policy; the record must agree with
    # has_retention_policy, which needs a period.
    odd = fetcher.bucket_record({"name": "odd", "retentionPolicy": {"isLocked": True}})
    assert odd["has_retention_policy"] is False and odd["retention_policy_locked"] is False
    assert fetcher.summarize([odd])["buckets_with_locked_retention_policy"] == 0
    assert fetcher.bucket_record(LOCKED_BUCKET)["retention_policy_locked"] is True
    assert fetcher.bucket_record(UNLOCKED_BUCKET)["retention_policy_locked"] is False
    assert fetcher.bucket_record(PLAIN_BUCKET)["retention_policy_locked"] is False


def test_a_bucket_list_that_could_not_be_read_says_so_in_the_summary(monkeypatch, tmp_path):
    # Without this the summary of a failed run reads "0 buckets without a retention policy".
    denied = {"error": {"code": 403, "message": "Permission 'storage.buckets.list' denied on resource (or it may not exist)."}}
    code, evidence, _status = run_main(FakeSession((403, denied)), monkeypatch, tmp_path)
    assert code == 1 and evidence["summary"]["total_buckets"] == 0
    assert evidence["summary"]["storage_api_readable"] is False


def test_a_bucket_list_that_was_read_says_so_even_when_it_is_empty(monkeypatch, tmp_path):
    code, evidence, _status = run_main(FakeSession((200, {"kind": "storage#buckets"})), monkeypatch, tmp_path)
    assert code == 0 and evidence["results"]["buckets"] == []
    assert evidence["summary"]["storage_api_readable"] is True and evidence["summary"]["total_buckets"] == 0
    # summarize() as it was called before keeps working, and reads as readable.
    assert fetcher.summarize([])["storage_api_readable"] is True
    assert fetcher.summarize([], api_readable=False)["storage_api_readable"] is False
