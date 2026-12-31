"""vault_key_rotation, against tests/vault_fake.py."""

from datetime import datetime, timedelta, timezone

import pytest

from tests.vault_fake import DENIED, EMPTY_LIST, HEALTH, NO_MOUNT, load, run

fetcher = load("key_rotation")
NOW = datetime.now(timezone.utc)
MOUNTS = {"transit/": {"type": "transit"}, "team-a/transit/": {"type": "transit"}, "kv/": {"type": "kv"}}


def key(age_days=1.0, period=2592000, latest=1, signing=False, **fields):
    created = NOW - timedelta(days=age_days)
    version = {"creation_time": created.strftime("%Y-%m-%dT%H:%M:%S.939242053Z"), "public_key": "PUBLIC"} if signing else int(created.timestamp())
    return {"type": "ecdsa-p256" if signing else "aes256-gcm96", "auto_rotate_period": period, "keys": {str(latest): version}, "latest_version": latest,
            "min_decryption_version": 1, "exportable": False, "allow_plaintext_backup": False, "deletion_allowed": False, "imported_key": False, **fields}


ROUTES = {
    "GET sys/mounts": MOUNTS, "LIST transit/keys": ["good", "loose", "stuck"], "LIST team-a/transit/keys": ["signing"],
    "GET transit/keys/good": key(latest=3, min_decryption_version=3), "GET transit/keys/stuck": key(age_days=40, latest=2),
    "GET transit/keys/loose": key(age_days=400, period=0, exportable=True, allow_plaintext_backup=True, deletion_allowed=True),
    "GET team-a/transit/keys/signing": key(age_days=10, signing=True)}


def test_keys_rotation_and_age(monkeypatch, tmp_path, assert_summary_documented):
    code, evidence, _, _ = run(fetcher, ROUTES, monkeypatch, tmp_path, VAULT_MAX_KEY_AGE_DAYS="30")
    s = evidence["summary"]
    assert (code, s["transit_mounts_total"], s["transit_mounts_unread"], s["keys_total"]) == (0, 2, 0, 4)
    assert s["secrets_engines_by_type"] == {"kv": 1, "transit": 2} and s["keys_by_type"] == {"aes256-gcm96": 3, "ecdsa-p256": 1}
    assert (s["keys_with_auto_rotation"], s["keys_without_auto_rotation"], s["keys_rotation_overdue"]) == (3, 1, 1)
    assert (s["max_key_age_days"], s["keys_over_max_age"], s["keys_with_older_versions_usable"]) == (30, 2, 1)
    assert (s["keys_exportable"], s["keys_allow_plaintext_backup"], s["keys_deletion_allowed"]) == (1, 1, 1)
    assert abs(s["oldest_latest_version_age_days"] - 400) < 0.2
    assert "PUBLIC" not in str(evidence)
    assert_summary_documented("vault/key_rotation", s)


def test_age_is_not_judged_without_a_setting_and_a_bad_setting_fails(monkeypatch, tmp_path):
    code, evidence, _, _ = run(fetcher, ROUTES, monkeypatch, tmp_path)
    assert (code, evidence["summary"]["keys_over_max_age"]) == (0, None)
    code, evidence, status, _ = run(fetcher, ROUTES, monkeypatch, tmp_path, VAULT_MAX_KEY_AGE_DAYS="0")
    assert (code, status["code"], evidence["summary"]["keys_total"]) == (1, "bad_config", None)


def test_an_unlisted_mount_is_unread_and_an_empty_one_is_zero(monkeypatch, tmp_path):
    code, evidence, _, _ = run(fetcher, {**ROUTES, "LIST team-a/transit/keys": EMPTY_LIST}, monkeypatch, tmp_path)
    assert (code, evidence["summary"]["keys_total"]) == (0, 3)
    assert evidence["transit_mounts"][0] == {"path": "team-a/transit/", "keys_read": True, "keys": 0}
    for answer in (DENIED, NO_MOUNT):
        code, evidence, status, _ = run(fetcher, {**ROUTES, "LIST team-a/transit/keys": answer}, monkeypatch, tmp_path)
        assert code == 1 and "LIST team-a/transit/keys" in status["error"]
        assert evidence["transit_mounts"][0] == {"path": "team-a/transit/", "keys_read": False, "keys": None}
        assert (evidence["summary"]["transit_mounts_unread"], evidence["summary"]["keys_total"], evidence["summary"]["keys_exportable"]) == (1, None, None)
        assert len(evidence["keys"]) == 3


def test_one_unread_key_nulls_the_counts_that_need_it(monkeypatch, tmp_path):
    code, evidence, status, _ = run(fetcher, {**ROUTES, "GET transit/keys/good": DENIED}, monkeypatch, tmp_path)
    s = evidence["summary"]
    assert (code, status["code"], s["keys_total"], s["keys_with_auto_rotation"], s["oldest_latest_version_age_days"]) == (1, "not_authorized", 4, None, None)
    assert next(k for k in evidence["keys"] if k["name"] == "good")["read"] is False


def test_unreadable_mounts_leave_everything_null(monkeypatch, tmp_path):
    code, evidence, _, _ = run(fetcher, {"GET sys/mounts": DENIED}, monkeypatch, tmp_path)
    assert code == 1 and evidence["keys"] is None and set(evidence["summary"].values()) == {None}


def one(settings, **more):
    return {"GET sys/mounts": {"transit/": {"type": "transit"}}, "LIST transit/keys": ["k"], "GET transit/keys/k": settings, **more}


@pytest.mark.parametrize("fields, rotates", [
    ({"imported_key": True, "imported_key_allow_rotation": False}, False), ({"imported_key": True, "imported_key_allow_rotation": True}, True),
    ({"imported_key": True}, None), ({"type": "managed_key"}, False), ({"latest_version_type": "managed_key"}, False), ({}, True),
])
def test_a_key_that_vault_skips_does_not_rotate_by_itself(monkeypatch, tmp_path, fields, rotates):
    _, evidence, _, _ = run(fetcher, one(key(**fields)), monkeypatch, tmp_path)
    assert evidence["keys"][0]["auto_rotation"] is rotates
    assert evidence["summary"]["keys_with_auto_rotation"] == (None if rotates is None else int(rotates))


def test_a_key_without_a_usable_time_is_counted_as_the_reason(monkeypatch, tmp_path):
    hmac = key(type="hmac")
    del hmac["keys"]
    for odd in (hmac, key(age_days=-300)):
        routes = one(odd, **{"LIST transit/keys": ["good", "k"], "GET transit/keys/good": key()})
        code, evidence, _, _ = run(fetcher, routes, monkeypatch, tmp_path, VAULT_MAX_KEY_AGE_DAYS="30")
        s = evidence["summary"]
        assert (code, s["keys_total"], s["keys_age_unknown"]) == (0, 2, 1)
        assert (s["keys_rotation_overdue"], s["keys_over_max_age"], s["oldest_latest_version_age_days"]) == (None, None, None)


def test_enterprise_evidence_says_that_it_covers_one_namespace(monkeypatch, tmp_path):
    _, evidence, _, _ = run(fetcher, one(key()), monkeypatch, tmp_path)
    assert evidence["summary"]["one_namespace_only"] is False
    _, evidence, _, _ = run(fetcher, one(key(), **{"GET sys/health": (200, {**HEALTH, "enterprise": True})}), monkeypatch, tmp_path)
    assert evidence["summary"]["one_namespace_only"] is True


def test_no_key_is_dropped(monkeypatch, tmp_path):
    names = [f"k{i:04}" for i in range(1500)]
    routes = {**ROUTES, "LIST transit/keys": names, **{f"GET transit/keys/{n}": key() for n in names}}
    _, evidence, _, _ = run(fetcher, routes, monkeypatch, tmp_path)
    assert evidence["summary"]["keys_total"] == len(evidence["keys"]) == 1501
