"""aws_kms_key_rotation says where each key's material is held and whether a deletion can still be cancelled.

Each test runs the real fetcher against the fake AWS in aws_fake.py.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

pytest.importorskip("boto3")

from tests import aws_parity  # noqa: E402
from tests.aws_fake import on  # noqa: E402

FETCHER = "kms_key_rotation"
CERTIFICATE = "-----BEGIN CERTIFICATE-----EXAMPLE-----END CERTIFICATE-----"
CONDITIONAL = {"custom_key_store_id", "cloud_hsm_cluster_id", "deletion_date", "pending_deletion_window_in_days",
               "expiration_model", "valid_to"}

HSM_STORE = {
    "CustomKeyStoreId": "cks-00000000000000001", "CustomKeyStoreName": "example-hsm-store",
    "CustomKeyStoreType": "AWS_CLOUDHSM", "CloudHsmClusterId": "cluster-1a23b4cdefg",
    "TrustAnchorCertificate": CERTIFICATE, "ConnectionState": "FAILED",
    "ConnectionErrorCode": "INSUFFICIENT_CLOUDHSM_HSMS", "CreationDate": "2026-01-02T03:04:05+00:00",
}
XKS_STORE = {
    "CustomKeyStoreId": "cks-00000000000000002", "CustomKeyStoreName": "example-external-store",
    "CustomKeyStoreType": "EXTERNAL_KEY_STORE", "ConnectionState": "CONNECTED",
    "XksProxyConfiguration": {"Connectivity": "PUBLIC_ENDPOINT", "AccessKeyId": "EXAMPLEACCESSKEYID00",
                              "UriEndpoint": "https://xks.example.com", "UriPath": "/kms/xks/v1"},
}


def _key(key_id: str, state: str = "Enabled", origin: str = "AWS_KMS", manager: str = "CUSTOMER", **extra) -> dict:
    return {"KeyId": key_id, "Arn": f"arn:aws-us-gov:kms:us-gov-west-1:111111111111:key/{key_id}",
            "KeyState": state, "KeyUsage": "ENCRYPT_DECRYPT", "Origin": origin, "KeyManager": manager, **extra}


KEYS = [
    _key("plain"),
    _key("managed", manager="AWS"),
    _key("hsm", origin="AWS_CLOUDHSM", CustomKeyStoreId="cks-00000000000000001",
         CloudHsmClusterId="cluster-1a23b4cdefg"),
    _key("deleting-hsm", state="PendingDeletion", origin="AWS_CLOUDHSM", CustomKeyStoreId="cks-00000000000000001",
         CloudHsmClusterId="cluster-1a23b4cdefg", DeletionDate="2026-12-30T10:00:00+00:00"),
    _key("deleting-primary", state="PendingReplicaDeletion", PendingDeletionWindowInDays=7),
    _key("imported", origin="EXTERNAL", ExpirationModel="KEY_MATERIAL_EXPIRES", ValidTo="2027-06-01T00:00:00+00:00"),
    _key("forever-imported", origin="EXTERNAL", ExpirationModel="KEY_MATERIAL_DOES_NOT_EXPIRE"),
]
STORES = on("kms", "describe_custom_key_stores", {"CustomKeyStores": [HSM_STORE, XKS_STORE]})


class _Run:
    """One run of the fetcher: its evidence, the operations it called and what it reported."""

    def __init__(self, tmp_path: Path, rules: list[dict]) -> None:
        tmp_path.mkdir(exist_ok=True)
        outcome = aws_parity.run_python(FETCHER, aws_parity.case(*rules), tmp_path)
        self.exit, self.stderr, self.status = outcome["exit"], outcome["stderr"], outcome["failure"]
        self.requests, self.called = outcome["requests"], {operation for _, operation, *_ in outcome["requests"]}
        (self.evidence,) = outcome["files"].values()
        self.metadata = self.evidence["metadata"]


def _run(tmp_path: Path, keys: list | None = None, first: list | None = None, stores: dict = STORES) -> _Run:
    """`first` rules win over the ones that answer for `keys`."""
    keys = KEYS if keys is None else keys
    rules = [*(first or []), stores,
             on("config", "describe_compliance_by_config_rule", {"ComplianceByConfigRules": []}),
             # A page holds three keys.
             on("kms", "list_keys", *({"Keys": [{"KeyId": k["KeyId"]} for k in keys[i:i + 3]]}
                                      for i in range(0, len(keys), 3)))]
    for key in keys:
        at = {"KeyId": key["KeyId"]}
        rules += [on("kms", "describe_key", {"KeyMetadata": key}, when=at),
                  on("kms", "get_key_rotation_status", {"KeyRotationEnabled": key["KeyId"] == "plain"}, when=at),
                  on("kms", "get_key_policy", {"Policy": "{}", "PolicyName": "default"}, when=at)]
    return _Run(tmp_path, rules)


def _by_id(run: _Run) -> dict:
    return {k["key_id"]: k for k in run.evidence["results"]["kms_keys"]["object"]}


def _conditional(key: dict) -> dict:
    return {k: v for k, v in key.items() if k in CONDITIONAL}


def test_each_key_says_where_its_material_is_held(tmp_path):
    run = _run(tmp_path)
    assert run.exit == 0, run.stderr
    keys = _by_id(run)
    assert {i: (k["origin"], k["key_manager"]) for i, k in keys.items()} == {
        "plain": ("AWS_KMS", "CUSTOMER"), "managed": ("AWS_KMS", "AWS"),
        "hsm": ("AWS_CLOUDHSM", "CUSTOMER"), "deleting-hsm": ("AWS_CLOUDHSM", "CUSTOMER"),
        "deleting-primary": ("AWS_KMS", "CUSTOMER"),
        "imported": ("EXTERNAL", "CUSTOMER"), "forever-imported": ("EXTERNAL", "CUSTOMER")}
    assert _conditional(keys["plain"]) == {}
    assert _conditional(keys["hsm"]) == {
        "custom_key_store_id": "cks-00000000000000001", "cloud_hsm_cluster_id": "cluster-1a23b4cdefg"}
    assert _conditional(keys["imported"]) == {
        "expiration_model": "KEY_MATERIAL_EXPIRES", "valid_to": "2027-06-01T00:00:00+00:00"}
    assert _conditional(keys["forever-imported"]) == {"expiration_model": "KEY_MATERIAL_DOES_NOT_EXPIRE"}


def test_a_key_pending_deletion_says_it_can_still_be_restored(tmp_path):
    keys = _by_id(_run(tmp_path))
    cancellable = {i for i, k in keys.items() if k["deletion_status"] == "scheduled_can_be_cancelled"}
    assert cancellable == {"deleting-hsm", "deleting-primary"}
    assert {k["deletion_status"] for i, k in keys.items() if i not in cancellable} == {"not_scheduled"}
    assert keys["deleting-hsm"]["deletion_date"] == "2026-12-30T10:00:00+00:00"
    # KMS sets no date for a multi-Region primary until its last replica is gone.
    assert _conditional(keys["deleting-primary"]) == {"pending_deletion_window_in_days": 7}


def test_managed_and_pending_deletion_keys_stay_in_the_rotation_counts(tmp_path):
    run = _run(tmp_path)
    assert run.evidence["results"]["summary"] == {
        "total_keys": 7, "readable_keys": 7, "unreadable_keys": 0, "rotated_keys": 1, "rotation_percentage": 14}


def test_custom_key_stores_are_listed_without_the_certificate_or_proxy_settings(tmp_path):
    run = _run(tmp_path)
    assert run.evidence["results"]["custom_key_stores"] == [
        {"custom_key_store_id": "cks-00000000000000001", "name": "example-hsm-store", "type": "AWS_CLOUDHSM",
         "cloud_hsm_cluster_id": "cluster-1a23b4cdefg", "connection_state": "FAILED",
         "connection_error_code": "INSUFFICIENT_CLOUDHSM_HSMS"},
        {"custom_key_store_id": "cks-00000000000000002", "name": "example-external-store",
         "type": "EXTERNAL_KEY_STORE", "connection_state": "CONNECTED"},
    ]
    written = json.dumps(run.evidence) + run.stderr
    assert "CERTIFICATE" not in written and "EXAMPLEACCESSKEYID00" not in written
    # Nothing limits the call, so every page is read.
    (asked,) = [asked for _, operation, _, asked in run.requests if operation == "describe_custom_key_stores"]
    assert asked == {}


def test_no_custom_key_stores_is_an_empty_list_and_not_a_failure(tmp_path):
    run = _run(tmp_path, stores=on("kms", "describe_custom_key_stores", {"CustomKeyStores": []}))
    assert run.exit == 0, run.stderr
    assert run.evidence["results"]["custom_key_stores"] == []
    assert run.metadata["partial_failure"] is False
    assert run.metadata["api_failures"] == []


@pytest.mark.parametrize("answer, kind", [
    ({"error": "AccessDeniedException"}, "not_authorized"),
    ({"error": "ThrottlingException", "message": "Rate exceeded"}, "rate_limited"),
    # boto3 raises for an answer that is not JSON; it never reaches the fetcher as text.
    ({"error": "InternalFailure", "message": "Unable to parse response"}, "partial_failure"),
    ({}, "partial_failure"),
], ids=["denied", "throttled", "not-json", "no-list"])
def test_unread_custom_key_stores_are_null_and_fail_the_run_but_keep_the_keys(tmp_path, answer, kind):
    run = _run(tmp_path, stores=on("kms", "describe_custom_key_stores", **answer))
    assert run.exit == 1
    assert run.evidence["results"]["custom_key_stores"] is None
    assert len(_by_id(run)) == 7
    assert run.evidence["results"]["summary"]["readable_keys"] == 7
    assert run.metadata["partial_failure"] is True
    (failure,) = run.metadata["api_failures"]
    assert (failure["operation"], failure["type"]) == ("kms:DescribeCustomKeyStores", kind)
    assert run.status["code"] == kind
    assert "describe-custom-key-stores failed" in run.status["error"]


def test_a_key_that_cannot_be_described_has_null_details_and_does_not_fail_the_run(tmp_path):
    denied = on("kms", "describe_key", when={"KeyId": "plain"}, error="AccessDeniedException")
    run = _run(tmp_path, first=[denied])
    assert run.exit == 0, run.stderr
    key = _by_id(run)["plain"]
    assert key["collection_error"] == "AccessDeniedException on DescribeKey"
    assert key["key_state"] == "Unknown"
    fields = CONDITIONAL | {"origin", "key_manager", "deletion_status"}
    assert {f: key[f] for f in fields} == dict.fromkeys(fields)
    assert run.metadata["api_failures"] == []


def test_every_page_of_keys_is_read(tmp_path):
    assert set(_by_id(_run(tmp_path))) == {k["KeyId"] for k in KEYS}, "the seven keys fill three pages"


def test_unlisted_keys_are_recorded_as_a_failed_call(tmp_path):
    run = _run(tmp_path, first=[on("kms", "list_keys", error="AccessDeniedException")])
    assert run.exit == 1
    assert [f["operation"] for f in run.metadata["api_failures"]] == ["kms:ListKeys"]
    assert len(run.evidence["results"]["custom_key_stores"]) == 2
