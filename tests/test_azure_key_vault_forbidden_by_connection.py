"""azure_key_vault_key_rotation: a vault whose network rules refuse ARM's key and secret lists.

ARM answers ForbiddenByConnection for a vault reachable only through a private endpoint. The keys and secrets then come from the vault's data plane; only when that
fails too is the list unread. Synthetic fixtures, no SDK or network.
"""

from __future__ import annotations

import importlib.util
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace as ns

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
AZURE = REPO_ROOT / "fetchers" / "azure"
sys.path.insert(0, str(REPO_ROOT / "fetchers" / "_lib"))
sys.path.insert(0, str(AZURE / "_shared"))

_spec = importlib.util.spec_from_file_location(
    "azure_key_vault_key_rotation_fbc_under_test", AZURE / "key_vault_key_rotation" / "fetcher.py"
)
kv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(kv)
Collector = sys.modules["azure_common"].Collector

SUB = "/subscriptions/00000000-0000-0000-0000-000000000001"
RG = f"{SUB}/resourceGroups/rg-example"
VAULT_ID = f"{RG}/providers/Microsoft.KeyVault/vaults/kv-example"
VAULT_URI = "https://kv-example.vault.azure.net/"
CREATED = datetime(2025, 1, 1, tzinfo=timezone.utc)
EXPIRES = datetime(2027, 1, 1, tzinfo=timezone.utc)


class HttpResponseError(Exception):
    def __init__(self, status_code, message, code=None):
        super().__init__(f"({code or status_code}) {message}")
        self.status_code = status_code
        self.error = ns(code=code) if code else None


def forbidden_by_connection(with_parsed_code=True):
    return HttpResponseError(
        403, "Connection is not an approved private link and caller was ignored because bypass is not set",
        code="ForbiddenByConnection" if with_parsed_code else None,
    ) if with_parsed_code else HttpResponseError(
        403, "(ForbiddenByConnection) Connection is not an approved private link")


def collector():
    return Collector(logging.getLogger("test_kv_fbc"))


def key_props(name):
    return ns(id=f"{VAULT_URI}keys/{name}/v1", name=name, enabled=True, created_on=CREATED, updated_on=CREATED,
              expires_on=EXPIRES, not_before=None, recovery_level="Recoverable")


def rotate_policy():
    return ns(id=f"{VAULT_URI}keys/key-one/rotationpolicy", expires_in="P1Y", created_on=CREATED, updated_on=CREATED,
              lifetime_actions=[ns(action="Rotate", time_after_create="P90D", time_before_expiry=None)])


def secret_props(name, expires=EXPIRES):
    return ns(id=f"{VAULT_URI}secrets/{name}", name=name, enabled=True, created_on=CREATED, updated_on=CREATED,
              expires_on=expires, not_before=None, content_type="never-read", tags={"never": "read"})


class FakeManagementClient:
    """keys.list and secrets.list raise `error` on first iteration, as ARM's ItemPaged does."""

    def __init__(self, error):
        def refuse(*_):
            raise error
            yield  # pragma: no cover

        self.vaults = ns(list_by_subscription=lambda: [
            ns(id=VAULT_ID, name="kv-example", location="eastus",
               properties=ns(vault_uri=VAULT_URI, enable_rbac_authorization=True))])
        self.keys = ns(list=refuse, get=lambda *a: pytest.fail("keys.get after a refused list"))
        self.secrets = ns(list=refuse)


def install(monkeypatch, arm_error, key_list=None, key_error=None, secret_list=None, secret_error=None):
    """Fake ARM plus the key and secret data-plane clients."""
    monkeypatch.setitem(sys.modules, "azure.mgmt.keyvault",
                        ns(KeyVaultManagementClient=lambda **_: FakeManagementClient(arm_error)))
    monkeypatch.setattr(kv, "arm_client_kwargs", lambda: {})

    class KeyClient:
        def __init__(self, vault_url, credential):
            assert vault_url == VAULT_URI

        def list_properties_of_keys(self):
            if key_error:
                raise key_error
            return iter(key_list or [])

        def get_key_rotation_policy(self, name):
            return rotate_policy()

    class SecretClient:
        def __init__(self, vault_url, credential):
            assert vault_url == VAULT_URI

        def list_properties_of_secrets(self):
            if secret_error:
                raise secret_error
            return iter(secret_list or [])

        def get_secret(self, *_):  # the value is never requested
            pytest.fail("get_secret must never be called")

    class CertificateClient:
        def __init__(self, vault_url, credential):
            pass

        def list_properties_of_certificates(self):
            return iter([])

    monkeypatch.setitem(sys.modules, "azure.keyvault.keys", ns(KeyClient=KeyClient))
    monkeypatch.setitem(sys.modules, "azure.keyvault.secrets", ns(SecretClient=SecretClient))
    monkeypatch.setitem(sys.modules, "azure.keyvault.certificates", ns(CertificateClient=CertificateClient))


NOW = datetime(2026, 6, 1, tzinfo=timezone.utc)


@pytest.mark.parametrize("parsed_code", [True, False])
def test_forbidden_by_connection_is_recognised_from_the_code_or_the_message(parsed_code):
    assert kv.is_forbidden_by_connection(forbidden_by_connection(parsed_code))
    assert not kv.is_forbidden_by_connection(HttpResponseError(403, "Forbidden"))
    assert not kv.is_forbidden_by_connection(RuntimeError("ForbiddenByConnection"))  # not an HTTP error


def test_refused_arm_lists_fall_back_to_the_data_plane(monkeypatch):
    install(monkeypatch, forbidden_by_connection(),
            key_list=[key_props("key-one")], secret_list=[secret_props("secret-one")])
    c = collector()
    [vault] = kv.collect_key_vaults("sub", object(), c, NOW)

    assert c.ok, c.failures
    assert (vault["management_plane_status"], vault["keys_source"], vault["secrets_source"]) == (
        "forbidden_by_connection", "data_plane", "data_plane")
    [key] = vault["keys"]
    assert (key["name"], key["created"], key["expires"], key["expiration_set"]) == (
        "key-one", "2025-01-01T00:00:00Z", "2027-01-01T00:00:00Z", True)
    assert (key["rotation_enabled"], key["rotation_policy_readable"], key["rotation_policy_source"]) == (
        True, True, "data_plane")
    [secret] = vault["secrets"]
    assert secret == {"id": f"{VAULT_URI}secrets/secret-one", "name": "secret-one", "location": None, "enabled": True,
                      "created": "2025-01-01T00:00:00Z", "updated": "2025-01-01T00:00:00Z",
                      "expires": "2027-01-01T00:00:00Z", "not_before": None, "expiration_set": True}
    summary = kv.summarize([vault])
    assert (summary["management_plane_forbidden_by_connection_vaults"], summary["total_keys"],
            summary["keys_with_rotation_enabled"], summary["total_secrets"]) == (1, 1, 1, 1)


def test_unreachable_data_plane_leaves_the_lists_unread_not_empty(monkeypatch):
    blocked = forbidden_by_connection()
    install(monkeypatch, blocked, key_error=blocked, secret_error=blocked)
    c = collector()
    [vault] = kv.collect_key_vaults("sub", object(), c, NOW)

    operations = {f["operation"] for f in c.failures}
    assert operations == {"keyvault.keys.list (kv-example)", "keyvault.secrets.list (kv-example)"}
    assert all("inside the vault's network" in f["message"] for f in c.failures)
    assert (vault["data_plane_status"], vault["keys_source"], vault["secrets_source"]) == (
        "inaccessible", None, None)


@pytest.mark.parametrize("error", [HttpResponseError(500, "Internal error"),
                                    HttpResponseError(403, "Firewall denied", "ForbiddenByFirewall")])
def test_other_arm_failures_still_fail_the_run_without_a_fallback(monkeypatch, error):
    install(monkeypatch, error,
            key_list=[key_props("key-one")], secret_list=[secret_props("secret-one")])
    c = collector()
    [vault] = kv.collect_key_vaults("sub", object(), c, NOW)

    assert {f["operation"] for f in c.failures} == {
        "keyvault.keys.list (kv-example)", "keyvault.secrets.list (kv-example)"}
    assert (vault["management_plane_status"], vault["secrets"], vault["secrets_source"]) == (
        "failed", [], None)


def test_management_failure_preserves_the_private_fallback_status():
    def refused(error):
        def fail():
            raise error

        return fail

    vault = {"id": VAULT_ID, "name": "kv-example"}
    c = collector()
    kv.management_list(vault, "keys", "keys.list", c, refused(forbidden_by_connection()))
    kv.management_list(vault, "secrets", "secrets.list", c, refused(HttpResponseError(500, "Internal error")))
    assert not c.ok
    assert kv.vault_record(vault)["management_plane_status"] == "forbidden_by_connection"


def test_vault_without_resource_group_reports_management_failure(monkeypatch):
    install(monkeypatch, HttpResponseError(500, "Unexpected list"))
    monkeypatch.setattr(kv, "resource_group_from_id", lambda _: None)
    c = collector()
    [vault] = kv.collect_key_vaults("sub", object(), c, NOW)
    assert not c.ok
    assert vault["management_plane_status"] == "failed"


@pytest.mark.parametrize("field,listed", [("keys", key_props), ("secrets", secret_props)])
def test_child_id_exclusions_match_after_fallback(monkeypatch, field, listed):
    options = {"key_list" if field == "keys" else "secret_list": [listed("one"), listed("two")]}
    install(monkeypatch, forbidden_by_connection(), **options)
    c = collector()
    [vault] = kv.collect_key_vaults("sub", object(), c, NOW)
    assert c.ok
    arm_id = f"{VAULT_ID}/{field}/one"
    for record in (vault, {**vault, field: [{**vault[field][0], "id": arm_id}, vault[field][1]]}):
        exclusions = kv.ResourceExclusions([f"id:{arm_id}"])
        [in_scope], excluded = kv.exclude_vaults(exclusions, [record])
        assert [child["name"] for child in in_scope[field]] == ["two"]
        assert len(excluded) == 1


def test_a_vault_arm_lists_normally_reads_management_plane():
    vault = {"id": VAULT_ID, "name": "kv-example"}
    records = kv.management_list(vault, "keys", "keyvault.keys.list (kv-example)", collector(), lambda: [])
    assert (records, vault.get("keys_source"), vault.get("management_plane_status")) == ([], "management_plane", None)
    assert kv.vault_record(vault)["management_plane_status"] == "accessible"
