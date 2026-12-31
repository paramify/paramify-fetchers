"""vault_audit_devices, and the shared client every vault fetcher runs on, against tests/vault_fake.py."""

import pytest
import requests

from tests.vault_fake import BAD_TOKEN, DENIED, HEALTH, load, run

fetcher = load("audit_devices")


def device(options=None, **fields):
    return {"type": "file", "local": False, "description": "", "options": {"file_path": "/vault/logs/a.log", **(options or {})}, **fields}


GOOD = {"GET sys/audit": {
    "primary/": device(), "stdout/": device({"file_path": "stdout", "hmac_accessor": "false"}),
    "raw/": device({"log_raw": "true"}, local=True), "nowhere/": device({"file_path": "discard"}),
    "remote/": {"type": "socket", "local": False, "options": {"address": "logs.example.com:9000", "filter": "mount_type == kv", "exclude": "[]"}}}}


def go(monkeypatch, tmp_path, routes=GOOD, **env):
    return run(fetcher, routes, monkeypatch, tmp_path, **env)


def test_devices_and_seal(monkeypatch, tmp_path, assert_summary_documented):
    code, evidence, status, vault = go(monkeypatch, tmp_path)
    s = evidence["summary"]
    assert (code, status) == (0, None)
    assert (s["audit_devices_total"], s["audit_destinations_with_every_entry"], s["audit_devices_by_type"]) == (5, 2, {"file": 4, "socket": 1})
    assert (s["audit_devices_log_raw"], s["audit_devices_accessor_in_clear"], s["audit_devices_local"]) == (1, 1, 1)
    assert (s["audit_devices_filtered"], s["audit_devices_excluding_fields"]) == (1, 1)
    assert (s["seal_type"], s["auto_unseal"], s["key_shares"], s["key_threshold"], s["storage_type"]) == ("shamir", False, 5, 3, "raft")
    assert {d["path"]: d["destination"] for d in evidence["audit_devices"]} == {
        "nowhere/": "discarded", "primary/": "file", "raw/": "file", "remote/": "socket", "stdout/": "stdout"}
    assert "logs.example.com" not in str(evidence) and "/vault/logs" not in str(evidence)
    assert_summary_documented("vault/audit_devices", s)
    # Signs in once, reads, then ends its own token. Status endpoints get no token.
    assert vault.names() == ["GET sys/health", "POST auth/approle/login", "GET sys/seal-status", "GET sys/audit", "POST auth/token/revoke-self"]
    assert ["X-Vault-Token" in c["headers"] for c in vault.calls] == [False, False, False, True, True]
    assert vault.calls[0]["params"]["standbyok"] == "true"
    assert evidence["metadata"]["login_token_revoked"] is True


def test_no_devices_is_zero_and_an_odd_option_is_unknown(monkeypatch, tmp_path):
    _, evidence, _, _ = go(monkeypatch, tmp_path, {"GET sys/audit": {}})
    assert evidence["summary"]["audit_devices_total"] == evidence["summary"]["audit_destinations_with_every_entry"] == 0
    code, evidence, _, _ = go(monkeypatch, tmp_path, {"GET sys/audit": {"a/": device({"log_raw": "maybe"})}})
    assert (code, evidence["summary"]["audit_devices_log_raw"], evidence["summary"]["audit_devices_total"]) == (0, None, 1)


@pytest.mark.parametrize("devices, expected", [
    ([{"file_path": "/a.log"}, {"file_path": "/b.log"}], 2),
    ([{"file_path": "/a.log", "filter": "mount_type == nothing"}, {"file_path": "/b.log", "filter": "mount_type == nothing"}], 0),
    ([{"file_path": "/a.log", "filter": "mount_type == kv"}, {"file_path": "/b.log", "fallback": "true"}], 0),
    ([{"file_path": "/logs/a.log"}, {"file_path": "/logs//a.log"}], 1), ([{"file_path": "stdout"}, {"file_path": "STDOUT"}], 1),
    ([{"file_path": "/a.log", "filter": "mount_type == kv"}, {"file_path": "/a.log"}], 1),
    ([{"file_path": "/a.log"}, {"file_path": "/b.log", "fallback": "maybe"}], None),
])
def test_only_destinations_that_get_every_entry_count(monkeypatch, tmp_path, devices, expected):
    _, evidence, _, _ = go(monkeypatch, tmp_path, {"GET sys/audit": {f"d{i}/": device(options) for i, options in enumerate(devices)}})
    assert evidence["summary"]["audit_destinations_with_every_entry"] == expected


def test_refused_audit_read_keeps_the_seal_and_nulls_the_rest(monkeypatch, tmp_path):
    code, evidence, status, _ = go(monkeypatch, tmp_path, {"GET sys/audit": DENIED})
    assert (code, status["code"]) == (1, "not_authorized")
    assert "read and sudo on sys/audit" in status["error"]
    assert evidence["audit_devices"] is None and evidence["summary"]["audit_devices_total"] is None
    assert evidence["summary"]["seal_type"] == "shamir" and evidence["metadata"]["partial_failure"] is True


@pytest.mark.parametrize("routes, env, code, words", [
    ({"POST auth/approle/login": (400, {"errors": ["invalid role or secret ID"]})}, {}, "auth_failed", "refused the AppRole"),
    ({"POST auth/approle/login": DENIED}, {}, "bad_config", "check approle_mount"),
    ({"POST auth/approle/login": (200, {"auth": {"client_token": "", "mfa_requirement": {}}})}, {}, "auth_failed", "MFA"),
    ({"GET sys/audit": BAD_TOKEN}, {"VAULT_ROLE_ID": None, "VAULT_SECRET_ID": None, "VAULT_TOKEN": "token-value"}, "auth_failed", "refused the token"),
    ({"GET sys/audit": (307, "")}, {}, "bad_config", "active node"),
    ({"GET sys/health": (200, {**HEALTH, "sealed": True})}, {}, "target_unreachable", "is sealed"),
    ({"GET sys/health": (200, {**HEALTH, "initialized": False})}, {}, "target_unreachable", "not initialized"),
    ({"GET sys/health": (200, {**HEALTH, "replication_dr_mode": "secondary"})}, {}, "target_unreachable", "disaster recovery"),
    ({"GET sys/health": (200, "<html>")}, {}, "bad_config", "not a JSON object"),
    ({"GET sys/health": requests.exceptions.SSLError("x")}, {}, "target_unreachable", "set ca_bundle"),
    ({"GET sys/health": requests.exceptions.ConnectionError("x")}, {}, "target_unreachable", "could not reach"),
    ({}, {"VAULT_NAMESPACE": "admin"}, "bad_config", "Community"),
    ({}, {"VAULT_ROLE_ID": None}, "bad_config", "both role_id and secret_id"),
    ({}, {"VAULT_ROLE_ID": None, "VAULT_SECRET_ID": None}, "bad_config", "no credential"),
    ({}, {"VAULT_ADDR": "https://user:pw@vault.example.com"}, "bad_config", "must not contain credentials"),
    ({}, {"VAULT_ADDR": "https://user:1/pw@vault.example.com"}, "bad_config", "must not contain credentials"),
    ({}, {"VAULT_ADDR": "https://user:1#pw@vault.example.com"}, "bad_config", "must not contain credentials"),
    ({}, {"VAULT_ADDR": "vault.example.com"}, "bad_config", "http(s) URL"),
    ({}, {"VAULT_CACERT": "/no/such/ca.pem"}, "bad_config", "ca_bundle"),
])
def test_a_run_that_cannot_read_says_why(monkeypatch, tmp_path, routes, env, code, words):
    exit_code, evidence, status, _ = go(monkeypatch, tmp_path, {**GOOD, **routes}, **env)
    assert (exit_code, status["code"]) == (1, code)
    assert words in status["error"] and evidence["metadata"]["api_failures"]
    assert evidence["summary"]["audit_devices_total"] is None and evidence["summary"]["audit_devices_log_raw"] is None
    assert "pw" not in str(evidence["metadata"]["base_url"])


def test_busy_vault_is_retried_a_bounded_number_of_times(monkeypatch, tmp_path):
    busy = (429, {"errors": ["request path: rate limit quota exceeded"]}, {"Retry-After": "1"})
    code, _, _, _ = go(monkeypatch, tmp_path, {"GET sys/audit": [busy, (503, ""), GOOD["GET sys/audit"]]})
    assert code == 0
    code, _, status, vault = go(monkeypatch, tmp_path, {"GET sys/audit": busy})
    assert (code, status["code"], vault.names().count("GET sys/audit")) == (1, "rate_limited", 4)


def test_a_lost_host_is_not_retried_for_every_call(monkeypatch, tmp_path):
    lost = {"GET sys/seal-status": requests.exceptions.ConnectionError("x")}
    code, evidence, _, vault = go(monkeypatch, tmp_path, {**GOOD, **lost})
    assert code == 1 and "GET sys/audit" not in vault.names()
    assert [f["type"] for f in evidence["metadata"]["api_failures"]] == ["ConnectionError", "Skipped"]
    assert evidence["metadata"]["login_token_revoked"] is False


def test_namespace_goes_with_calls_but_not_with_the_status_endpoints(monkeypatch, tmp_path):
    routes = {**GOOD, "GET sys/health": (200, {**HEALTH, "enterprise": True})}
    code, evidence, _, vault = go(monkeypatch, tmp_path, routes, VAULT_NAMESPACE="admin/team-a/")
    assert (code, evidence["metadata"]["namespace"], evidence["metadata"]["child_namespaces_read"]) == (0, "admin/team-a", False)
    assert {c["name"]: c["headers"].get("X-Vault-Namespace") for c in vault.calls} == {
        "GET sys/health": None, "GET sys/seal-status": None, "GET sys/audit": "admin/team-a",
        "POST auth/approle/login": "admin/team-a", "POST auth/token/revoke-self": "admin/team-a"}


def test_a_supplied_token_is_used_and_never_revoked(monkeypatch, tmp_path):
    env = {"VAULT_ROLE_ID": None, "VAULT_SECRET_ID": None, "VAULT_TOKEN": "token-value", "VAULT_VERIFY_SSL": "false"}
    code, evidence, _, vault = go(monkeypatch, tmp_path, **env)
    assert code == 0 and not [n for n in vault.names() if n.startswith("POST")]
    assert (evidence["metadata"]["sign_in"], evidence["metadata"]["login_token_revoked"], evidence["metadata"]["tls_verified"]) == ("token", None, False)
    assert vault.calls[0]["verify"] is False
