"""gcp_kms_key_configuration: every key version with its state and times, and main() over a fake KMS client that returns real KMS messages."""

from __future__ import annotations

import inspect
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from tests.gcp_fake import load_fetcher, unknown_fields

fetcher = load_fetcher("kms_key_configuration")

NOW = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc)
RING = "projects/proj-a/locations/us-east4/keyRings/data"
KEY = f"{RING}/cryptoKeys/cloudsql"
SIGNING_KEY = f"{RING}/cryptoKeys/signing"


def version(key: str, number: int, state: str, created: str, **extra) -> dict:
    """A key version as CryptoKeyVersion.to_dict() gives it: snake_case, enum names, an empty string for an unset one."""
    return {
        "name": f"{key}/cryptoKeyVersions/{number}",
        "state": state,
        "protection_level": "HSM",
        "algorithm": "GOOGLE_SYMMETRIC_ENCRYPTION",
        "create_time": created,
        "generate_time": created,
        "import_job": "",
        "import_failure_reason": "",
        "generation_failure_reason": "",
        "external_destruction_failure_reason": "",
        "reimport_eligible": False,
        **extra,
    }


V1 = version(KEY, 1, "DESTROYED", "2026-03-01T00:00:00Z", destroy_event_time="2026-10-05T00:00:00Z")
V2 = version(KEY, 2, "DESTROY_SCHEDULED", "2026-06-01T00:00:00Z", destroy_time="2027-01-10T00:00:00Z")
V3 = version(KEY, 3, "DISABLED", "2026-08-01T00:00:00Z")
V4 = version(KEY, 4, "ENABLED", "2026-09-01T00:00:00Z")
V5 = version(KEY, 5, "ENABLED", "2026-11-30T00:00:00Z")
PRIMARY = f"{KEY}/cryptoKeyVersions/5"

ROTATED_KEY = {
    "name": KEY,
    "purpose": "ENCRYPT_DECRYPT",
    "create_time": "2026-03-01T00:00:00Z",
    "rotation_period": "7776000s",
    "next_rotation_time": "2027-02-28T00:00:00Z",
    "version_template": {"protection_level": "HSM", "algorithm": "GOOGLE_SYMMETRIC_ENCRYPTION"},
    "primary": {"name": PRIMARY, "state": "ENABLED", "protection_level": "HSM",
                "algorithm": "GOOGLE_SYMMETRIC_ENCRYPTION", "create_time": "2026-11-30T00:00:00Z",
                "generate_time": "2026-11-30T00:00:00Z"},
    "destroy_scheduled_duration": "2592000s",
}
ASYMMETRIC_KEY = {
    "name": SIGNING_KEY,
    "purpose": "ASYMMETRIC_SIGN",
    "create_time": "2026-01-01T00:00:00Z",
    "version_template": {"protection_level": "SOFTWARE", "algorithm": "EC_SIGN_P256_SHA256"},
}


def records(*versions: dict, primary: str | None = PRIMARY) -> list[dict]:
    return [fetcher.key_version_record(v, primary) for v in versions]


# --- pure transforms (no SDK) ---

def test_a_version_record_has_its_state_times_and_whether_it_is_the_primary():
    record = fetcher.key_version_record(V5, PRIMARY)
    assert (record["name"], record["version_id"], record["crypto_key"]) == (PRIMARY, "5", KEY)
    assert (record["key_id"], record["key_ring"], record["location"]) == ("cloudsql", "data", "us-east4")
    assert (record["is_primary"], record["state"], record["enabled"], record["retired"]) == (True, "ENABLED", True, False)
    assert (record["algorithm"], record["protection_level"]) == ("GOOGLE_SYMMETRIC_ENCRYPTION", "HSM")
    assert record["create_time"] == record["generate_time"] == "2026-11-30T00:00:00Z"
    # Nothing in a version record depends on when it was collected.
    assert "age_days" not in record
    assert record["destroy_time"] is None and record["destroy_event_time"] is None
    # The empty strings to_dict() gives for unset fields are not carried as values.
    assert record["import_job"] is None and record["failure_reason"] is None and record["import_time"] is None


def test_every_state_reads_as_enabled_retired_or_neither():
    by_state = {r["state"]: r for r in records(V1, V2, V3, V4)}
    assert by_state["DESTROYED"]["destroy_event_time"] == "2026-10-05T00:00:00Z" and by_state["DESTROYED"]["retired"] is True
    assert by_state["DESTROY_SCHEDULED"]["destroy_time"] == "2027-01-10T00:00:00Z"
    assert by_state["DESTROY_SCHEDULED"]["retired"] is True and by_state["DISABLED"]["retired"] is True
    assert by_state["ENABLED"]["retired"] is False and by_state["ENABLED"]["is_primary"] is False
    for state in ("PENDING_GENERATION", "PENDING_IMPORT", "IMPORT_FAILED", "GENERATION_FAILED"):
        pending = fetcher.key_version_record(version(KEY, 9, state, "2026-12-01T00:00:00Z"), PRIMARY)
        assert (pending["enabled"], pending["retired"]) == (False, False)
    for state in ("PENDING_EXTERNAL_DESTRUCTION", "EXTERNAL_DESTRUCTION_FAILED"):
        gone = fetcher.key_version_record(version(KEY, 9, state, "2026-12-01T00:00:00Z"), PRIMARY)
        assert (gone["enabled"], gone["retired"]) == (False, True)
    failed = fetcher.key_version_record(
        version(KEY, 9, "IMPORT_FAILED", "2026-12-01T00:00:00Z", import_failure_reason="bad wrapping",
                import_job=f"{RING}/importJobs/j1", import_time="2026-12-01T00:05:00Z"), PRIMARY)
    assert failed["failure_reason"] == "bad wrapping" and failed["import_job"] == f"{RING}/importJobs/j1"
    assert failed["import_time"] == "2026-12-01T00:05:00Z"
    # An enum value newer than the client library arrives as a number; it is kept as text, not dropped.
    odd = fetcher.key_version_record({"name": f"{KEY}/cryptoKeyVersions/9", "state": 42}, PRIMARY)
    assert (odd["state"], odd["enabled"], odd["retired"], odd["create_time"]) == ("42", False, False, None)


def test_the_rest_shape_gives_the_same_record_as_the_client_library_shape():
    rest = {
        "name": V2["name"], "state": "DESTROY_SCHEDULED", "protectionLevel": "HSM",
        "algorithm": "GOOGLE_SYMMETRIC_ENCRYPTION", "createTime": "2026-06-01T00:00:00Z",
        "generateTime": "2026-06-01T00:00:00Z", "destroyTime": "2027-01-10T00:00:00Z",
    }
    assert fetcher.key_version_record(rest, PRIMARY) == fetcher.key_version_record(V2, PRIMARY)


def test_key_facts_count_states_and_find_the_oldest_enabled_old_version():
    facts = fetcher.key_version_facts(records(V1, V2, V3, V4, V5), has_primary=True, now=NOW)
    assert facts["versions_readable"] is True and facts["version_count"] == 5
    assert (facts["versions_listed"], facts["versions_truncated"]) == (5, False)
    assert facts["versions_by_state"] == {"DESTROYED": 1, "DESTROY_SCHEDULED": 1, "DISABLED": 1, "ENABLED": 2}
    assert facts["enabled_version_count"] == 2
    assert (facts["non_primary_version_count"], facts["non_primary_enabled_version_count"]) == (4, 1)
    assert facts["oldest_enabled_non_primary_version_id"] == "4"
    assert facts["oldest_enabled_non_primary_version_create_time"] == "2026-09-01T00:00:00Z"
    # 2026-09-01 to 2026-12-28.
    assert facts["oldest_enabled_non_primary_version_age_days"] == 118
    assert facts["non_primary_versions_all_retired"] is False


def test_old_versions_all_retired_needs_old_versions_and_none_usable():
    retired = fetcher.key_version_facts(records(V1, V2, V3, V5), has_primary=True, now=NOW)
    assert retired["non_primary_versions_all_retired"] is True
    assert retired["non_primary_enabled_version_count"] == 0 and retired["oldest_enabled_non_primary_version_id"] is None
    assert retired["oldest_enabled_non_primary_version_age_days"] is None
    # A key that was never rotated has no old version to retire.
    only_primary = fetcher.key_version_facts(records(V5), has_primary=True, now=NOW)
    assert only_primary["non_primary_versions_all_retired"] is False and only_primary["non_primary_version_count"] == 0
    # A version still being generated is neither enabled nor retired, so "all retired" is false.
    pending = version(KEY, 6, "PENDING_GENERATION", "2026-12-20T00:00:00Z")
    assert fetcher.key_version_facts(records(V1, V5, pending), has_primary=True, now=NOW)["non_primary_versions_all_retired"] is False


def test_a_key_with_no_primary_version_has_no_old_version_fields():
    signing = [version(SIGNING_KEY, 1, "ENABLED", "2026-01-01T00:00:00Z"), version(SIGNING_KEY, 2, "ENABLED", "2026-07-01T00:00:00Z")]
    facts = fetcher.key_version_facts(records(*signing, primary=None), has_primary=False, now=NOW)
    assert facts["version_count"] == 2 and facts["enabled_version_count"] == 2
    assert facts["non_primary_version_count"] is None and facts["non_primary_enabled_version_count"] is None
    assert facts["non_primary_versions_all_retired"] is None and facts["oldest_enabled_non_primary_version_id"] is None
    assert all(r["is_primary"] is False for r in records(*signing, primary=None))


def test_unread_versions_are_none_not_zero():
    unread = fetcher.key_version_facts(None, has_primary=True, now=NOW)
    assert unread["versions_readable"] is False
    assert all(value is None for name, value in unread.items() if name != "versions_readable")
    record = fetcher.crypto_key_record(ROTATED_KEY, [], NOW)
    assert record["versions_readable"] is False and record["version_count"] is None
    empty = fetcher.key_version_facts([], has_primary=False, now=NOW)
    assert empty["versions_readable"] is True and empty["version_count"] == 0 and empty["versions_by_state"] == {}


def test_the_key_record_keeps_its_fields_and_adds_the_age_of_the_primary_version():
    record = fetcher.crypto_key_record(ROTATED_KEY, [], NOW, records(V1, V2, V3, V4, V5))
    assert record["key_id"] == "cloudsql" and record["rotation_period_days"] == 90
    assert record["meets_rotation_interval"] is True and record["primary_version_id"] == "5"
    assert record["primary_version_state"] == "ENABLED" and record["destroy_scheduled_days"] == 30
    assert record["primary_create_time"] == "2026-11-30T00:00:00Z"
    assert (record["primary_version_age_days"], record["primary_version_within_max_days"]) == (28, True)
    assert record["version_count"] == 5 and record["enabled_version_count"] == 2
    stale = {**ROTATED_KEY, "primary": {**ROTATED_KEY["primary"], "create_time": "2026-06-01T00:00:00Z"}}
    stale_record = fetcher.crypto_key_record(stale, [], NOW, [])
    assert (stale_record["primary_version_age_days"], stale_record["primary_version_within_max_days"]) == (210, False)
    signing = fetcher.crypto_key_record(ASYMMETRIC_KEY, [], NOW, [])
    assert signing["primary_version_id"] is None and signing["primary_create_time"] is None
    assert (signing["primary_version_age_days"], signing["primary_version_within_max_days"]) == (None, None)


def test_a_long_version_list_is_cut_to_the_newest_and_the_counts_still_cover_every_version(monkeypatch):
    monkeypatch.setattr(fetcher, "KEY_VERSION_LIST_LIMIT", 3)
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    many = [version(KEY, n, "ENABLED" if n >= 9 else "DESTROYED", (start + timedelta(days=n)).strftime("%Y-%m-%dT%H:%M:%SZ"))
            for n in range(1, 13)]
    all_records = [fetcher.key_version_record(v, f"{KEY}/cryptoKeyVersions/12") for v in reversed(many)]
    listed = fetcher.listed_versions(all_records)
    # Numeric order, not text order: 10, 11, 12 and not 10, 11, 9.
    assert [v["version_id"] for v in listed] == ["10", "11", "12"]
    facts = fetcher.key_version_facts(all_records, has_primary=True, now=NOW)
    assert (facts["version_count"], facts["versions_listed"], facts["versions_truncated"]) == (12, 3, True)
    assert facts["versions_by_state"] == {"DESTROYED": 8, "ENABLED": 4}
    # Version 9 is not written out, and it is still the oldest enabled old version.
    assert facts["oldest_enabled_non_primary_version_id"] == "9" and facts["non_primary_enabled_version_count"] == 3
    # 2026-01-10 to 2026-12-28.
    assert facts["oldest_enabled_non_primary_version_age_days"] == 352
    # Without a collection time there is no age, and the rest still reads.
    assert fetcher.key_version_facts(all_records, has_primary=True)["oldest_enabled_non_primary_version_age_days"] is None


def test_summary_answers_the_retirement_and_rotation_questions():
    rotated_versions = records(V1, V2, V3, V4, V5)
    rotated = fetcher.crypto_key_record(ROTATED_KEY, [], NOW, rotated_versions)
    tidy_name = f"{RING}/cryptoKeys/tidy"
    tidy_primary = f"{tidy_name}/cryptoKeyVersions/2"
    tidy_versions = [fetcher.key_version_record(v, tidy_primary) for v in (
        version(tidy_name, 1, "DESTROYED", "2026-08-01T00:00:00Z"), version(tidy_name, 2, "ENABLED", "2026-05-01T00:00:00Z"))]
    tidy = fetcher.crypto_key_record(
        {**ROTATED_KEY, "name": tidy_name, "primary": {"name": tidy_primary, "state": "ENABLED", "create_time": "2026-05-01T00:00:00Z"}},
        [], NOW, tidy_versions)
    signing_versions = records(version(SIGNING_KEY, 1, "ENABLED", "2026-01-01T00:00:00Z"), primary=None)
    signing = fetcher.crypto_key_record(ASYMMETRIC_KEY, [], NOW, signing_versions)
    unread = fetcher.crypto_key_record({**ROTATED_KEY, "name": f"{RING}/cryptoKeys/unread"}, [], NOW, None)
    listed = rotated_versions + tidy_versions + signing_versions
    summary = fetcher.summarize([], [rotated, tidy, signing, unread], ["us-east4"], versions=listed)
    assert summary["total_crypto_keys"] == 4 and summary["rotation_eligible_keys"] == 3
    assert (summary["keys_with_versions_read"], summary["keys_with_versions_unread"]) == (3, 1)
    assert (summary["total_key_versions"], summary["key_versions_listed"]) == (8, 8)
    assert summary["key_version_list_limit_per_key"] == fetcher.KEY_VERSION_LIST_LIMIT == 100
    assert summary["keys_with_truncated_version_list"] == 0
    assert summary["key_versions_by_state"] == {"DESTROYED": 2, "DESTROY_SCHEDULED": 1, "DISABLED": 1, "ENABLED": 4}
    assert summary["keys_with_multiple_enabled_versions"] == 1
    assert summary["keys_with_enabled_non_primary_versions"] == 1
    assert summary["keys_with_all_non_primary_versions_retired"] == 1
    assert summary["oldest_enabled_non_primary_version_age_days"] == 118
    # tidy's primary is from 2026-05-01 (241 days); the asymmetric key has no primary and is not counted.
    assert summary["keys_with_primary_version_older_than_max_days"] == 1
    assert summary["oldest_primary_version_age_days"] == 241


def test_summary_is_unchanged_for_callers_that_pass_no_versions():
    old_call = fetcher.summarize([], [fetcher.crypto_key_record(ROTATED_KEY, [], NOW)], ["us-east4"])
    assert old_call["total_crypto_keys"] == 1 and old_call["keys_meeting_rotation_interval"] == 1
    assert (old_call["keys_with_versions_read"], old_call["keys_with_versions_unread"]) == (0, 1)
    assert old_call["total_key_versions"] == 0 and old_call["key_versions_by_state"] == {}
    assert old_call["oldest_enabled_non_primary_version_age_days"] is None
    # A key that can rotate but has no primary version yet has no primary age, which is not "older than the interval".
    no_primary = fetcher.crypto_key_record({**ROTATED_KEY, "primary": {}}, [], NOW, [])
    assert no_primary["primary_version_within_max_days"] is None
    assert fetcher.summarize([], [no_primary], ["us-east4"])["keys_with_primary_version_older_than_max_days"] == 0
    empty = fetcher.summarize([], [], [], api_readable=False)
    assert empty["kms_api_readable"] is False and empty["keys_with_versions_unread"] == 0
    assert empty["oldest_primary_version_age_days"] is None


def test_the_rest_fixture_uses_fields_the_api_defines():
    pytest.importorskip("googleapiclient", reason="needs the gcp extra: pip install -e '.[gcp]'")
    rest = {
        "name": V1["name"], "state": "DESTROYED", "protectionLevel": "HSM", "algorithm": "GOOGLE_SYMMETRIC_ENCRYPTION",
        "createTime": "2026-03-01T00:00:00Z", "generateTime": "2026-03-01T00:00:00Z",
        "destroyTime": "2026-10-04T00:00:00Z", "destroyEventTime": "2026-10-05T00:00:00Z",
        "importJob": f"{RING}/importJobs/j1", "importTime": "2026-03-01T00:00:00Z", "importFailureReason": "x",
        "generationFailureReason": "y", "externalDestructionFailureReason": "z",
    }
    assert unknown_fields("cloudkms", "v1", "CryptoKeyVersion", rest) == []
    assert unknown_fields("cloudkms", "v1", "ListCryptoKeyVersionsResponse", {"cryptoKeyVersions": [rest], "nextPageToken": "t", "totalSize": 1}) == []


# --- collection over a fake client that returns real google-cloud-kms messages (needs the gcp extra) ---

def kms_types():
    return pytest.importorskip("google.cloud.kms", reason="needs the gcp extra: pip install -e '.[gcp]'")


def at(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def message(kms, raw: dict):
    """The CryptoKeyVersion message for one of the dict fixtures above."""
    fields = {"name": raw["name"], "state": kms.CryptoKeyVersion.CryptoKeyVersionState[raw["state"]],
              "protection_level": kms.ProtectionLevel[raw["protection_level"]],
              "algorithm": kms.CryptoKeyVersion.CryptoKeyVersionAlgorithm[raw["algorithm"]]}
    for name in ("create_time", "generate_time", "destroy_time", "destroy_event_time"):
        if raw.get(name):
            fields[name] = at(raw[name])
    return kms.CryptoKeyVersion(**fields)


class FakeKmsClient:
    """The five client methods the fetcher calls. `versions` maps a key name to its versions, or to an error to raise part way."""

    def __init__(self, kms, keys: list, versions: dict):
        self.kms, self.keys, self.versions = kms, keys, versions
        self.version_calls: list[dict] = []

    def list_locations(self, request):
        return SimpleNamespace(locations=[SimpleNamespace(location_id="us-east4", name="projects/proj-a/locations/us-east4")],
                               next_page_token="")

    def list_key_rings(self, parent):
        return [self.kms.KeyRing(name=RING)] if parent.endswith("/us-east4") else []

    def list_crypto_keys(self, parent):
        return self.keys

    def get_iam_policy(self, request):
        from google.iam.v1 import policy_pb2

        return policy_pb2.Policy()

    def list_crypto_key_versions(self, **kwargs):
        self.version_calls.append(kwargs)
        found = self.versions[kwargs["parent"]]

        def pages():
            for item in found:
                if isinstance(item, Exception):
                    raise item
                yield item

        return pages()


def rotated_key_message(kms):
    return kms.CryptoKey(
        name=KEY, purpose=kms.CryptoKey.CryptoKeyPurpose.ENCRYPT_DECRYPT, create_time=at("2026-03-01T00:00:00Z"),
        rotation_period=timedelta(days=90), next_rotation_time=at("2027-02-28T00:00:00Z"),
        primary=message(kms, V5),
        version_template=kms.CryptoKeyVersionTemplate(
            protection_level=kms.ProtectionLevel.HSM,
            algorithm=kms.CryptoKeyVersion.CryptoKeyVersionAlgorithm.GOOGLE_SYMMETRIC_ENCRYPTION),
    )


def signing_key_message(kms):
    return kms.CryptoKey(name=SIGNING_KEY, purpose=kms.CryptoKey.CryptoKeyPurpose.ASYMMETRIC_SIGN)


def run_main(client: FakeKmsClient, monkeypatch, tmp_path):
    monkeypatch.setattr(fetcher, "_client", lambda creds: client)
    monkeypatch.setattr(fetcher, "credentials", lambda scopes=None: object())
    monkeypatch.setattr(fetcher, "datetime", type("FixedClock", (datetime,), {"now": classmethod(lambda cls, tz=None: NOW)}))
    for name in ("GCLOUD_PROJECT", "GCP_ENVIRONMENT", "GCP_AUTH_SCOPES"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", "proj-a")
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path / "evidence"))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
    code = fetcher.main()
    evidence = json.loads((tmp_path / "evidence" / "gcp_kms_key_configuration_proj-a.json").read_text())
    status_file = tmp_path / "status.json"
    return code, evidence, json.loads(status_file.read_text()) if status_file.exists() else None


def test_the_real_client_has_the_call_and_the_message_has_the_fields_the_record_reads():
    kms = kms_types()
    parameters = inspect.signature(kms.KeyManagementServiceClient.list_crypto_key_versions).parameters
    assert "parent" in parameters
    fields = set(kms.CryptoKeyVersion.meta.fields)
    assert {"name", "state", "protection_level", "algorithm", "create_time", "generate_time", "destroy_time",
            "destroy_event_time", "import_job", "import_time", "import_failure_reason", "generation_failure_reason",
            "external_destruction_failure_reason"} <= fields
    # Every state the library knows is one the record sorts into enabled, retired or neither on purpose.
    states = {s.name for s in kms.CryptoKeyVersion.CryptoKeyVersionState} - {"CRYPTO_KEY_VERSION_STATE_UNSPECIFIED"}
    assert states == {"ENABLED"} | fetcher._RETIRED_VERSION_STATES | {
        "PENDING_GENERATION", "PENDING_IMPORT", "IMPORT_FAILED", "GENERATION_FAILED"}
    # to_dict() on a real message gives exactly the shape of the dict fixtures.
    as_dict = kms.CryptoKeyVersion.to_dict(message(kms, V2), use_integers_for_enums=False)
    assert fetcher.key_version_record(as_dict, PRIMARY) == fetcher.key_version_record(V2, PRIMARY)


def test_main_lists_every_version_of_every_key(monkeypatch, tmp_path):
    kms = kms_types()
    signing_version = kms.CryptoKeyVersion(
        name=f"{SIGNING_KEY}/cryptoKeyVersions/1", state=kms.CryptoKeyVersion.CryptoKeyVersionState.ENABLED,
        protection_level=kms.ProtectionLevel.SOFTWARE,
        algorithm=kms.CryptoKeyVersion.CryptoKeyVersionAlgorithm.EC_SIGN_P256_SHA256, create_time=at("2026-01-01T00:00:00Z"))
    client = FakeKmsClient(kms, [signing_key_message(kms), rotated_key_message(kms)], {
        # Out of order on purpose: the evidence is sorted by version number.
        KEY: [message(kms, v) for v in (V5, V3, V1, V4, V2)],
        SIGNING_KEY: [signing_version],
    })
    code, evidence, status = run_main(client, monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    # One list call per key, by parent only: the default view, which leaves the attestation out.
    assert client.version_calls == [{"parent": SIGNING_KEY}, {"parent": KEY}]

    versions = evidence["results"]["crypto_key_versions"]
    assert [(v["key_id"], v["version_id"], v["state"]) for v in versions] == [
        ("cloudsql", "1", "DESTROYED"), ("cloudsql", "2", "DESTROY_SCHEDULED"), ("cloudsql", "3", "DISABLED"),
        ("cloudsql", "4", "ENABLED"), ("cloudsql", "5", "ENABLED"), ("signing", "1", "ENABLED"),
    ]
    assert [v["version_id"] for v in versions if v["is_primary"]] == ["5"]
    assert versions[0]["destroy_event_time"] == "2026-10-05T00:00:00Z" and versions[1]["destroy_time"] == "2027-01-10T00:00:00Z"
    assert versions[5]["algorithm"] == "EC_SIGN_P256_SHA256" and versions[5]["protection_level"] == "SOFTWARE"

    keys = {k["key_id"]: k for k in evidence["results"]["crypto_keys"]}
    assert list(keys) == ["cloudsql", "signing"]
    assert keys["cloudsql"]["versions_by_state"] == {"DESTROYED": 1, "DESTROY_SCHEDULED": 1, "DISABLED": 1, "ENABLED": 2}
    assert keys["cloudsql"]["oldest_enabled_non_primary_version_age_days"] == 118
    assert keys["cloudsql"]["rotation_period_days"] == 90 and keys["cloudsql"]["primary_version_age_days"] == 28
    assert keys["signing"]["non_primary_enabled_version_count"] is None and keys["signing"]["version_count"] == 1
    assert evidence["results"]["key_rings"][0]["crypto_keys"] == ["cloudsql", "signing"]

    summary = evidence["summary"]
    assert summary["kms_api_readable"] is True and summary["total_crypto_keys"] == 2
    assert (summary["keys_with_versions_read"], summary["keys_with_versions_unread"]) == (2, 0)
    assert (summary["total_key_versions"], summary["key_versions_listed"]) == (6, 6)
    assert summary["key_versions_by_state"] == {"DESTROYED": 1, "DESTROY_SCHEDULED": 1, "DISABLED": 1, "ENABLED": 3}
    assert summary["keys_with_enabled_non_primary_versions"] == 1
    assert summary["keys_with_all_non_primary_versions_retired"] == 0
    assert summary["keys_with_primary_version_older_than_max_days"] == 0
    assert evidence["metadata"]["partial_failure"] is False and evidence["metadata"]["api_failures"] == []


def test_a_version_list_that_fails_part_way_fails_the_run_and_keeps_no_partial_list(monkeypatch, tmp_path):
    kms = kms_types()
    from google.api_core.exceptions import PermissionDenied

    denied = PermissionDenied("Permission 'cloudkms.cryptoKeyVersions.list' denied on resource (or it may not exist).")
    client = FakeKmsClient(kms, [rotated_key_message(kms), signing_key_message(kms)], {
        KEY: [message(kms, V5), message(kms, V4), denied],
        SIGNING_KEY: [],
    })
    code, evidence, status = run_main(client, monkeypatch, tmp_path)
    assert code == 1
    assert status["code"] == "not_authorized" and f"cloudkms.cryptoKeyVersions.list ({KEY})" in status["error"]
    assert evidence["metadata"]["partial_failure"] is True
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == [f"cloudkms.cryptoKeyVersions.list ({KEY})"]
    keys = {k["key_id"]: k for k in evidence["results"]["crypto_keys"]}
    # The two versions read before the error are not kept, and the key's counts are None, not 2.
    assert keys["cloudsql"]["versions_readable"] is False and keys["cloudsql"]["version_count"] is None
    assert keys["cloudsql"]["enabled_version_count"] is None
    assert evidence["results"]["crypto_key_versions"] == []
    # The key itself, read before its versions, is still written.
    assert keys["cloudsql"]["rotation_period_days"] == 90
    assert keys["signing"]["versions_readable"] is True and keys["signing"]["version_count"] == 0
    summary = evidence["summary"]
    assert (summary["keys_with_versions_read"], summary["keys_with_versions_unread"]) == (1, 1)
    assert summary["total_key_versions"] == 0 and summary["keys_with_enabled_non_primary_versions"] == 0


# --- review r6: an age that could not be read must not read as "nothing old" ---

def test_an_unreadable_age_is_counted_and_makes_the_oldest_age_unknown():
    # Two keys with an enabled old version each; the second one's creation time cannot be read.
    aged = fetcher.crypto_key_record(ROTATED_KEY, [], NOW, records(V4, V5))
    other_name = f"{RING}/cryptoKeys/other"
    other_primary = f"{other_name}/cryptoKeyVersions/2"
    other_versions = [fetcher.key_version_record(v, other_primary) for v in (
        version(other_name, 1, "ENABLED", ""), version(other_name, 2, "ENABLED", "2026-12-01T00:00:00Z"))]
    # Its primary version reports no creation time either.
    other = fetcher.crypto_key_record(
        {**ROTATED_KEY, "name": other_name, "primary": {"name": other_primary, "state": "ENABLED"}}, [], NOW, other_versions)
    assert other["oldest_enabled_non_primary_version_id"] == "1"
    assert other["oldest_enabled_non_primary_version_age_days"] is None
    assert (other["primary_version_id"], other["primary_version_age_days"], other["primary_version_within_max_days"]) == ("2", None, None)

    summary = fetcher.summarize([], [aged, other], ["us-east4"], versions=[])
    assert summary["keys_with_enabled_non_primary_versions"] == 2
    # 118 days is the age on the first key only; the second key's is unknown, so the oldest is unknown.
    assert summary["oldest_enabled_non_primary_version_age_days"] is None
    assert summary["keys_with_primary_version_older_than_max_days"] == 0
    assert summary["rotation_eligible_keys_with_unknown_primary_version_age"] == 1
    assert summary["oldest_primary_version_age_days"] is None

    # With every age readable the fields read as before.
    known = fetcher.summarize([], [aged], ["us-east4"], versions=[])
    assert known["oldest_enabled_non_primary_version_age_days"] == 118
    assert known["rotation_eligible_keys_with_unknown_primary_version_age"] == 0
    assert known["oldest_primary_version_age_days"] == 28
    # A key with no primary version at all has no primary age to be unknown, and an asymmetric key is not asked.
    no_primary = fetcher.crypto_key_record({**ROTATED_KEY, "primary": {}}, [], NOW, [])
    signing = fetcher.crypto_key_record(ASYMMETRIC_KEY, [], NOW, [])
    neither = fetcher.summarize([], [no_primary, signing], ["us-east4"], versions=[])
    assert neither["rotation_eligible_keys_with_unknown_primary_version_age"] == 0
    assert neither["oldest_enabled_non_primary_version_age_days"] is None
