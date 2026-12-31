"""vault_policies: the policy reader on forms that Vault 2.2.3 accepts, and runs against tests/vault_fake.py."""

import json

import pytest

from tests.vault_fake import DENIED, HEALTH, load, run

fetcher = load("policies")
READ = '{ capabilities = ["read"] }'


@pytest.mark.parametrize("text, rules", [
    ('path "kv/a" { capabilities = ["read", "list",] }', {"kv/a": ["list", "read"]}),
    ('# note\n// note\n/* path "*" {} */\npath "kv/a" ' + READ, {"kv/a": ["read"]}),
    ('path "/*" ' + READ, {"*": ["read"]}),
    ('path "a\\u002a" ' + READ, {"a*": ["read"]}),
    ('"path" "kv/a" ' + READ, {"kv/a": ["read"]}),
    ('name = "x"\npath a ' + READ, {"a": ["read"]}),
    ('path "a" { policy = "write" }', {"a": ["create", "delete", "list", "read", "update"]}),
    ('path "a" { policy = "read" capabilities = ["sudo"] }', {"a": ["list", "read", "sudo"]}),
    ('path "a" { capabilities = ["read"], min_wrapping_ttl = 5 max_wrapping_ttl = "9s" }', {"a": ["read"]}),
    ('path "a" { capabilities = ["create"] allowed_parameters = { "k" = ["x", "}"] "*" = [] } }', {"a": ["create"]}),
    ('path "a" { control_group = { factor "ops" { identity { group_names = ["ops"] approvals = 2 } } } capabilities = ["read"] }', {"a": ["read"]}),
    ('path "a" ' + READ + ' path "a" { capabilities = ["list"] }', {"a": ["list", "read"]}),
    ('path "*" { capabilities = ["sudo"] } path "*" { capabilities = ["deny"] }', {"*": ["deny"]}),
    ('path "a" {}', {"a": []}),
    ("# nothing", {}),
    (json.dumps({"path": {"a/*": {"capabilities": ["read"]}, "b": {"policy": "deny"}}}), {"a/*": ["read"], "b": ["deny"]}),
])
def test_policies_that_are_understood(text, rules):
    assert fetcher.parse_policy(text) == rules


@pytest.mark.parametrize("text", [
    'path "a" "b" ' + READ, 'path "a" { new_setting = 1 capabilities = ["read"] }', 'other "a" ' + READ, 'path = "a"',
    'path "a" { capabilities = "read" }', 'path "a" { capabilities = ["read" "sudo"] }', 'path "a" { capabilities = ["read"] capabilities = ["sudo"] }',
    'path "a" { capabilities = ["read"]', 'path "a" { capabilities = <<E\nread\nE\n}', 'path "a\\x2a" ' + READ, "path 'a' " + READ, 'path "a" { policy = "new" }',
    '{"path": {"a": {"capabilities": ["read"]}, "a": {"capabilities": ["sudo"]}}}', '{"path": [{"a": {}}]}', '{"path": ',
    'path "a" { allowed_parameters = ' + "[" * 5000 + " }",
])
def test_anything_else_is_unparsed_never_safe(text):
    row = fetcher.policy_row("odd", text, [])
    assert (row["parsed"], row["rules"], row["grants_every_mount"], row["sudo_on_wildcard"]) == (False, None, None, None) and row["parse_problem"]


@pytest.mark.parametrize("path, every, wildcard", [
    ("*", True, True), ("+/*", True, True), ("+/+/*", True, True), ("sys/*", False, True), ("s*", False, True), ("kv/+/x", False, True),
    ("kv/a+b", False, False), ("kv/a*b", False, False), ("+/config", True, True), ("+/data/*", True, True), ("+/+", True, True), ("+", True, True), ("+a/x", False, False), ("sys/audit", False, False), ("", False, False),
])
def test_wildcards(path, every, wildcard):
    row = fetcher.policy_row("p", f'path "{path}" {{ capabilities = ["sudo"] }}', [])
    assert (row["grants_every_mount"], row["sudo_on_wildcard"], row["sudo"]) == (every, wildcard, True)


def test_deny_on_everything_is_not_a_grant():
    row = fetcher.policy_row("p", 'path "*" { capabilities = ["deny"] }', [])
    assert (row["parsed"], row["grants_every_mount"], row["sudo_on_wildcard"]) == (True, False, False)


ROUTES = {
    "LIST sys/policies/acl": ["admin", "default", "narrow", "root", "team-a/nested"],
    "GET sys/policies/acl/admin": {"name": "admin", "policy": 'path "*" { capabilities = ["read", "sudo"] } # secret comment'},
    "GET sys/policies/acl/default": {"policy": 'path "identity/{{identity.entity.id}}" ' + READ},
    "GET sys/policies/acl/narrow": {"policy": 'path "kv/a" ' + READ}, "GET sys/policies/acl/team-a/nested": {"policy": 'path "sys/audit" { capabilities = ["sudo"] }'},
    "GET sys/auth": {"approle/": {"type": "approle", "config": {}}, "token/": {"type": "token", "config": {}}},
    "LIST auth/approle/role": ["ops", "app"], "GET auth/approle/role/ops": {"token_policies": ["admin"], "token_no_default_policy": True},
    "GET auth/approle/role/app": {"token_policies": ["narrow"], "token_no_default_policy": False}}


def test_policies_and_who_uses_them(monkeypatch, tmp_path, assert_summary_documented):
    code, evidence, _, _ = run(fetcher, ROUTES, monkeypatch, tmp_path)
    s = evidence["summary"]
    assert (code, s["policies_total"], s["policies_parsed"], s["policies_unparsed"], s["policies_unread"]) == (0, 5, 4, 0, 0)
    assert (s["policies_granting_every_mount"], s["policies_with_sudo_on_wildcard"], s["policies_with_sudo"], s["policies_templated"]) == (1, 1, 2, 1)
    assert (s["roles_using_broad_policies"], s["auth_methods_roles_not_read"]) == (1, ["token/"])
    assert {p["name"]: p["used_by_roles"] for p in evidence["policies"]} == {
        "admin": ["auth/approle/role/ops"], "default": ["auth/approle/role/app"], "narrow": ["auth/approle/role/app"], "root": [], "team-a/nested": []}
    assert next(p for p in evidence["policies"] if p["name"] == "root")["builtin_root"] is True
    assert "secret comment" not in str(evidence)
    assert_summary_documented("vault/policies", s)


def test_an_unparsed_policy_nulls_what_policies_grant(monkeypatch, tmp_path):
    code, evidence, _, _ = run(fetcher, {**ROUTES, "GET sys/policies/acl/narrow": {"policy": 'path "a" "b" {}'}}, monkeypatch, tmp_path)
    s = evidence["summary"]
    assert (code, s["policies_unparsed"], s["policies_granting_every_mount"], s["roles_using_broad_policies"]) == (0, 1, None, None)


def test_no_role_is_counted_when_no_method_has_roles_that_are_read(monkeypatch, tmp_path):
    methods = {f"{kind}/": {"type": kind, "config": {}} for kind in ("aws", "ldap", "token")}
    routes = {**ROUTES, "GET sys/auth": methods, "GET sys/health": (200, {**HEALTH, "enterprise": True})}
    code, evidence, _, _ = run(fetcher, routes, monkeypatch, tmp_path)
    s = evidence["summary"]
    assert (code, s["roles_using_broad_policies"], s["auth_methods_roles_not_read"]) == (0, None, ["aws/", "ldap/", "token/"])
    assert evidence["policies"][0]["used_by_roles"] is None and s["one_namespace_only"] is True


def test_unread_policies_and_roles(monkeypatch, tmp_path):
    code, evidence, _, _ = run(fetcher, {**ROUTES, "GET sys/policies/acl/narrow": DENIED}, monkeypatch, tmp_path)
    s = evidence["summary"]
    assert (code, s["policies_unread"], s["policies_parsed"], s["policies_unparsed"], s["policies_with_sudo"]) == (1, 1, 3, None, None)
    code, evidence, _, _ = run(fetcher, {**ROUTES, "LIST sys/policies/acl": DENIED}, monkeypatch, tmp_path)
    assert code == 1 and evidence["policies"] is None and evidence["summary"]["policies_total"] is None
    code, evidence, _, _ = run(fetcher, {**ROUTES, "LIST auth/approle/role": DENIED}, monkeypatch, tmp_path)
    s = evidence["summary"]
    assert (code, s["policies_granting_every_mount"], s["roles_using_broad_policies"]) == (1, 1, None)
    assert evidence["policies"][0]["used_by_roles"] is None
