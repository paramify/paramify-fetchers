"""vault_auth_configuration, against tests/vault_fake.py."""

import pytest

from tests.vault_fake import DENIED, EMPTY_LIST, HEALTH, load, run

fetcher = load("auth_configuration")


def method(kind, default=0, maximum=0):
    return {"type": kind, "local": False, "config": {"default_lease_ttl": default, "max_lease_ttl": maximum, "token_type": "default-service"}}


def role(**fields):
    return {"token_ttl": 0, "token_max_ttl": 0, "token_explicit_max_ttl": 0, "token_period": 0, "token_num_uses": 0, "token_type": "default",
            "token_policies": ["app"], "token_no_default_policy": False, "token_bound_cidrs": [], **fields}


def approle(**fields):
    return role(**{"bind_secret_id": True, "secret_id_ttl": 0, "secret_id_num_uses": 0, "secret_id_bound_cidrs": None, **fields})


ROUTES = {
    "GET sys/auth": {"approle/": method("approle", 3600, 86400), "ci/jwt/": method("jwt"), "kubernetes/": method("kubernetes"),
                     "token/": method("token"), "userpass/": method("userpass")},
    "LIST auth/approle/role": ["short", "open", "no-secret", "periodic"], "LIST auth/ci/jwt/role": ["deploy"], "LIST auth/kubernetes/role": EMPTY_LIST,
    "GET auth/approle/role/short": approle(secret_id_ttl=3600, secret_id_num_uses=5, token_ttl=900, token_max_ttl=3600, secret_id_bound_cidrs=["192.0.2.0/24"]),
    "GET auth/approle/role/open": approle(),
    "GET auth/approle/role/no-secret": approle(bind_secret_id=False, secret_id_ttl=60, secret_id_num_uses=1, token_bound_cidrs=["0.0.0.0/0"]),
    "GET auth/approle/role/periodic": approle(secret_id_ttl=60, secret_id_num_uses=1, token_period=86400),
    "GET auth/ci/jwt/role/deploy": role()}


def test_methods_and_roles(monkeypatch, tmp_path, assert_summary_documented):
    code, evidence, _, _ = run(fetcher, ROUTES, monkeypatch, tmp_path)
    s = evidence["summary"]
    assert (code, s["auth_methods_total"], s["userpass_methods"], s["auth_methods_roles_not_read"]) == (0, 5, 1, ["token/", "userpass/"])
    assert (s["roles_total"], s["roles_by_type"], s["approle_roles_total"]) == (5, {"approle": 4, "jwt": 1}, 4)
    assert (s["approle_secret_id_not_required"], s["approle_secret_id_never_expires"], s["approle_secret_id_unlimited_uses"]) == (1, 1, 1)
    assert s["approle_not_address_bound"] == 3  # a range that holds every address does not bind anything
    assert s["roles_token_limit_set_by"] == {"auth_method": 2, "none_periodic": 1, "role": 1, "system_default": 1}
    rows = {r["name"]: r for r in evidence["roles"]}
    assert rows["open"]["token_life_limit_seconds"] == 86400 and "secret_id_ttl_seconds" not in rows["deploy"]
    assert_summary_documented("vault/auth_configuration", s)


@pytest.mark.parametrize("fields, method_max, expected", [
    ({"token_max_ttl": 100}, 50, (50, "auth_method")), ({"token_max_ttl": 100}, 0, (100, "role")),
    ({"token_explicit_max_ttl": 20, "token_max_ttl": 100}, 50, (20, "role")), ({}, 0, (None, "system_default")),
    ({"token_period": 60}, 50, (None, "none_periodic")), ({"token_period": 60, "token_explicit_max_ttl": 90}, 50, (90, "role")),
    ({"token_max_ttl": None}, 50, (None, None)), ({}, None, (None, None)),
])
def test_the_limit_on_a_token_life(fields, method_max, expected):
    assert fetcher.token_maximum(role(**fields), method_max) == expected


@pytest.mark.parametrize("names, namespaces, selector, expected", [
    (["*"], ["*"], "", True), (["**"], ["*"], "", True), (["*"], ["app"], "", False), (["app"], ["*"], "", False),
    (["*"], [], "{}", None), (["app"], [], "{}", False),
])
def test_a_kubernetes_role_for_every_service_account(monkeypatch, tmp_path, names, namespaces, selector, expected):
    bound = role(bound_service_account_names=names, bound_service_account_namespaces=namespaces, bound_service_account_namespace_selector=selector)
    routes = {"GET sys/auth": {"kubernetes/": method("kubernetes")}, "LIST auth/kubernetes/role": ["r"], "GET auth/kubernetes/role/r": bound,
              "GET sys/health": (200, {**HEALTH, "enterprise": True})}
    _, evidence, _, _ = run(fetcher, routes, monkeypatch, tmp_path)
    assert evidence["roles"][0]["any_service_account"] is expected and evidence["roles"][0]["service_account_names"] == names
    assert evidence["summary"]["kubernetes_roles_any_service_account"] == (None if expected is None else int(expected))
    assert evidence["summary"]["one_namespace_only"] is True


def test_an_unlisted_approle_method_is_unread_not_empty(monkeypatch, tmp_path):
    code, evidence, status, _ = run(fetcher, {**ROUTES, "LIST auth/approle/role": DENIED}, monkeypatch, tmp_path)
    s = evidence["summary"]
    assert (code, status["code"], s["auth_methods_total"], s["roles_total"], s["approle_roles_total"]) == (1, "not_authorized", 5, None, None)
    assert s["approle_secret_id_never_expires"] is None and "approle/" in s["auth_methods_roles_not_read"]


def test_another_unlisted_method_keeps_the_approle_counts(monkeypatch, tmp_path):
    code, evidence, _, _ = run(fetcher, {**ROUTES, "LIST auth/ci/jwt/role": DENIED}, monkeypatch, tmp_path)
    assert (code, evidence["summary"]["roles_total"], evidence["summary"]["approle_secret_id_never_expires"]) == (1, None, 1)


def test_an_unread_role_and_unread_methods(monkeypatch, tmp_path):
    code, evidence, _, _ = run(fetcher, {**ROUTES, "GET auth/approle/role/short": DENIED}, monkeypatch, tmp_path)
    assert (code, evidence["summary"]["approle_roles_total"], evidence["summary"]["approle_secret_id_never_expires"]) == (1, 4, None)
    assert next(r for r in evidence["roles"] if r["name"] == "short")["token_policies"] is None
    code, evidence, _, _ = run(fetcher, {"GET sys/auth": DENIED}, monkeypatch, tmp_path)
    assert code == 1 and set(evidence["summary"].values()) == {None}
