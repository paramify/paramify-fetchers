"""elastic_role_index_access: index patterns, effective access, role mappings, API keys, and reads that fail."""

from __future__ import annotations

import json

import pytest
from tests.elastic_fake import REFUSED, FakeClient, cluster, load

fetcher = load("role_index_access")
FUTURE, PAST = 9_000_000_000_000, 1_000


def role(names=(), privileges=(), cluster_=(), built_in=False, run_as=(), **entry):
    indices = [{"names": list(names), "privileges": list(privileges), **entry}] if names else []
    return {"cluster": list(cluster_), "indices": indices, "run_as": list(run_as), "metadata": {"_reserved": True} if built_in else {}}


ROLES = {
    "superuser": role(["*"], ["all"], ["all"], built_in=True, run_as=["*"]),
    "viewer": role(["/~(([.]|ilm-history-).*)/"], ["read"], built_in=True),
    "narrow": role(["logs-app"], ["read"]),
    "broad": role(["*"], ["read"], query="{}"),
    "deleter": role(["logs-*"], ["delete_index"]),
    "admin": role(cluster_=["manage_security"]),
    "monitor": role(["*"], ["monitor", "view_index_metadata"]),
    "off": {**role(["*"], ["read"]), "transient_metadata": {"enabled": False}},
}
USERS = {n: {"username": n, "roles": r, "enabled": e, "email": "PERSONAL", "full_name": "PERSONAL", "metadata": {"_reserved": True} if n == "elastic" else {}}
         for n, r, e in (("elastic", ["superuser"], True), ("reader", ["narrow"], True), ("broad", ["broad"], True), ("eraser", ["deleter"], True),
                         ("gives", ["admin"], True), ("watcher", ["monitor", "off"], True), ("gone", ["superuser"], False), ("odd", ["file-role"], True))}
MAPPINGS = {
    "everyone": {"enabled": True, "roles": ["broad"], "rules": {"field": {"username": "*"}}},
    "group": {"enabled": True, "roles": ["narrow"], "rules": {"all": [{"field": {"groups": ["g1"]}}, {"field": {"dn": "PERSONAL"}}, {"except": {"field": {"username": "PERSONAL"}}}]}},
    "template": {"enabled": True, "role_templates": [{}], "rules": {"field": {"groups": "g2"}}},
    "off": {"enabled": False, "roles": ["superuser"], "rules": {"field": {"realm.name": "saml1"}}},
}
OWNER = [{"superuser": ROLES["superuser"]}]


def key(name, own=None, expires=None, owner=OWNER, **extra):
    return {"id": name, "name": name, "username": "elastic", "role_descriptors": own or {}, "expiration": expires, "limited_by": owner, **extra}


KEYS = [key("inherits"), key("narrow", {"r": ROLES["narrow"]}, FUTURE), key("cut-by-owner", {"r": ROLES["broad"]}, FUTURE, [{"r": ROLES["monitor"]}]),
        key("expired", expires=PAST), key("revoked", invalidated=True), key("Alerting: x", metadata={"managed": True}),
        key("forged", {"r": ROLES["broad"]}, metadata={"managed": True, "kibana": {"type": "alerting_rule"}})]
USAGE = {"security": {
    "realms": {"native": {"enabled": True, "name": ["n"], "size": [7]}, "file": {"enabled": True, "size": [0]}, "saml": {"enabled": True, "name": ["saml1"]}, "ldap": {"enabled": False}},
    "roles": {"native": {"size": 6}}, "role_mapping": {"native": {"size": 4}}, "api_key_service": {"api_keys": {"active": 5}},
    "audit": {"enabled": False}, "anonymous": {"enabled": False}}}


def collect(patterns=("logs-*",), serverless=False, **changes):
    client = FakeClient({"/_cluster/state/metadata": cluster(["other"], ["logs-app", "logs-sys"], aliases={"app-alias": ["logs-app"]}),
                         "/_xpack/usage": USAGE, "/_license": {"license": {"type": "basic"}}, "/_security/role": ROLES, "/_security/user": USERS,
                         "/_security/role_mapping": MAPPINGS, "/_security/api_key": {"api_keys": KEYS}, **changes}, serverless)
    return client, fetcher.collect(client, {"log_patterns": list(patterns)})


def test_a_full_run(assert_summary_documented):
    client, result = collect()
    s = result["summary"]
    assert not client.failures
    assert s["log_sources_total"] == 2 and s["users_total"] == 8 and s["users_enabled"] == 7 and s["superusers"] == ["elastic"]
    assert s["users_can_manage_security"] == ["elastic", "gives"] and s["users_can_read_all_logs"] == ["broad", "elastic"]
    assert s["users_can_read_any_logs"] == ["broad", "elastic", "reader"] and s["users_can_delete_logs"] == ["elastic", "eraser"]
    assert s["api_keys_active_can_manage_security"] == ["inherits"] and s["marked_api_keys_can_manage_security"] == ["Alerting: x"]
    assert s["role_mappings_not_evaluated"] == []
    assert s["users_with_roles_not_listed"] == ["odd"] and s["users_can_run_as_others"] == ["elastic"]
    assert s["custom_roles_can_delete_logs"] == ["deleter"]
    assert s["realms_outside_user_list"] == ["file", "saml"]
    assert s["role_mappings_can_read_logs"] == ["everyone", "group"] and s["role_mappings_match_any_value"] == ["everyone"]
    assert s["role_mappings_with_unknown_roles"] == ["template"] and s["role_mappings_can_manage_security"] == []
    assert s["api_keys_active"] == 5 and s["marked_api_keys_active"] == 2
    assert s["marked_api_keys_without_expiry"] == s["marked_api_keys_can_read_logs"] == ["Alerting: x", "forged"]
    assert s["marked_api_keys_inheriting_owner_access"] == ["Alerting: x"]
    assert s["api_keys_active_without_expiry"] == s["api_keys_active_inheriting_owner_access"] == ["inherits"]
    assert s["api_keys_active_can_read_logs"] == ["inherits", "narrow"]
    assert s["audit_logging_enabled"] is False and s["license_type"] == "basic"
    assert_summary_documented("elastic/role_index_access", s)


def test_no_personal_data_beyond_the_user_name_is_copied():
    result = collect()[1]
    assert "PERSONAL" not in json.dumps(result)
    assert next(m for m in result["role_mappings"] if m["name"] == "group")["groups"] == ["g1"]


KIBANA = r"/metrics-.*&~(metrics-endpoint\.metadata_current_default.*)/"  # in the built-in kibana_system role


@pytest.mark.parametrize("pattern, name, matches", [
    ("logs-*", "logs-a", True), ("logs-?", "logs-ab", False), ("logs.a", "logs-a", False), ("/logs-.*/", "logs-a", True),
    ("/~(([.]|ilm-history-).*)/", "logs-a", True), ("/~(([.]|ilm-history-).*)/", ".security", False),
    (KIBANA, "metrics-app", True), (KIBANA, "metrics-endpoint.metadata_current_default-1", False), (KIBANA, "logs-app", False),
    ("/logs-[&].*/", "logs-&a", None), (r"/a\&b/", "a&b", None)])
def test_index_patterns(pattern, name, matches):
    if matches is None:
        with pytest.raises(fetcher.NotEvaluated):
            fetcher.matcher(pattern)
    else:
        assert bool(fetcher.matcher(pattern)(name)) is matches


@pytest.mark.parametrize("pattern", ["/~(a)b(c)/", "/a&b|c/", "/logs-<1-5>/", "/(/"])
def test_a_pattern_it_cannot_work_out_fails_the_run(pattern):
    client, result = collect(**{"/_security/role": {**ROLES, "narrow": role([pattern], ["read"])}})
    assert client.failures[0]["type"] == "UnsupportedPattern"
    assert result["summary"]["users_can_read_all_logs"] is None and result["summary"]["custom_roles_can_read_all_logs"] is None
    assert result["summary"]["superusers"] == ["elastic"]


@pytest.mark.parametrize("names, privileges, read, delete", [
    (["app-alias"], ["read"], 1, 0), ([".ds-logs-app-*"], ["read"], 1, 0), (["*"], ["indices:data/read/*"], 2, 0),
    (["logs-*"], ["manage"], 0, 2), (["logs-*"], ["create_doc"], 0, 0), (["logs-*"], ["write"], 0, 2)])
def test_aliases_backing_indices_and_exact_actions(names, privileges, read, delete):
    sources = fetcher.log_sources(collect()[0].cluster_names(), ["logs-*"])
    found = fetcher.access([role(names, privileges)], sources)
    assert (len(found["read"]), len(found["delete"])) == (read, delete)


@pytest.mark.parametrize("privilege, counted", [
    ("cluster:*", True), ("cluster:admin/xpack/security", True), ("cluster:admin/xpack/security/role/*", True), ("MANAGE_SECURITY", True),
    ("cluster:monitor/*", False), ("manage", False)])
def test_raw_and_named_privileges_that_manage_security(privilege, counted):
    assert fetcher.manages_security(fetcher.access([role(cluster_=[privilege])], {})) is counted


def test_a_right_to_shorten_the_retention_counts_as_delete():
    sources = {"logs-a": {"logs-a"}}
    for privilege in ("manage_data_stream_lifecycle", "indices:admin/data_stream/lifecycle", "indices:data/write"):
        assert fetcher.access([role(["logs-*"], [privilege])], sources)["delete"] == {"logs-a"}


def test_a_role_that_is_not_listed_gives_null_and_keeps_what_is_known():
    users = {**USERS, "both": {"username": "both", "roles": ["deleter", "file-role"], "enabled": True}}
    result = collect(**{"/_security/user": users})[1]
    rows = {u["name"]: u for u in result["users"]}
    for field in ("log_sources_can_read", "can_read_all_logs", "log_sources_can_delete_from", "can_manage_security", "can_run_as_others"):
        assert rows["odd"][field] is None and rows["watcher"][field] in (0, False)
    assert rows["both"]["log_sources_can_delete_from"] == 2 and rows["both"]["log_sources_can_read"] is None
    assert result["summary"]["users_can_delete_logs"] == ["both", "elastic", "eraser"]
    assert next(m for m in result["role_mappings"] if m["name"] == "template")["can_manage_security"] is None


EXCEPT = {"except": {"field": {"username": "x"}}}


@pytest.mark.parametrize("rules, result", [
    ({"field": {"username": "/.*/"}}, True), ({"field": {"username": "**"}}, True), ({"field": {"username": ["ann", "?*"]}}, True),
    ({"field": {"username": "/~(admin)/"}}, True), ({"field": {"username": ["/[a-m].*/", "/[k-z].*/"]}}, True), ({"field": {"dn": "*=*"}}, True),
    ({"any": [{"field": {"groups": "g"}}, {"all": [EXCEPT]}]}, True), ({"all": []}, True),
    ({"field": {"username": "/@/"}}, None), ({"field": {"groups": None}}, None), ({"any": [{"field": {"username": "/@/"}}, {"field": {"dn": "*"}}]}, True),
    ({"field": {"username": "svc-*"}}, False), ({"field": {"dn": "*,ou=admin,dc=example"}}, False), ({"field": {"groups": ["g1", "g2"]}}, False),
    ({"all": [{"field": {"groups": "g"}}, EXCEPT]}, False)])
def test_role_mappings_that_let_anyone_in(rules, result):
    assert fetcher.matches_anyone(rules) is result
    mappings = {**MAPPINGS, "everyone": {"enabled": True, "roles": ["superuser"], "rules": rules}}
    summary = collect(**{"/_security/role_mapping": mappings})[1]["summary"]
    assert summary["role_mappings_match_any_value"] == {True: ["everyone"], False: [], None: None}[result]
    assert summary["role_mappings_not_evaluated"] == (["everyone"] if result is None else [])


@pytest.mark.parametrize("setting, license_, on", [
    (True, {"type": "basic", "status": "active"}, False), (True, {"type": "standard", "status": "active"}, False),
    (True, {"type": "platinum", "status": "active"}, True), (True, {"type": "trial", "status": "active"}, True),
    (True, {"type": "platinum", "status": "expired"}, False), (True, {"type": "new-type", "status": "active"}, None), (True, None, None),
    (False, {"type": "platinum", "status": "active"}, False), (None, {"type": "platinum", "status": "active"}, None)])
def test_audit_logging_needs_the_setting_and_an_active_license_that_includes_it(setting, license_, on):
    assert fetcher.audit_logging({"audit": {"enabled": setting}}, license_) is on


def test_a_key_without_its_owners_privileges_is_judged_by_its_own_and_an_empty_one_is_unknown():
    result = collect(**{"/_security/api_key": {"api_keys": [key("a", {"r": ROLES["broad"]}, owner=None), key("b", owner=None), *KEYS]}})[1]
    rows = {k["name"]: k for k in result["api_keys"]}
    assert rows["a"]["can_read_all_logs"] is True and rows["b"]["log_sources_can_read"] is None
    assert result["summary"]["api_keys_active_can_read_logs"] is None


def test_with_no_log_source_nobody_reads_all_logs():
    s = collect(patterns=["nothing-*"])[1]["summary"]
    assert s["log_sources_total"] == 0 and s["users_can_read_all_logs"] == []


@pytest.mark.parametrize("path, fields", [
    ("/_security/user", ["users_total", "superusers"]), ("/_security/role", ["users_can_read_all_logs", "custom_roles_total", "role_mappings_can_read_logs"]),
    ("/_security/role_mapping", ["role_mappings_total"]), ("/_security/api_key", ["api_keys_active", "api_keys_active_without_expiry"]),
    ("/_xpack/usage", ["audit_logging_enabled", "realms_enabled"]), ("/_cluster/state/metadata", ["log_sources_total", "users_can_read_all_logs", "api_keys_active"])])
def test_a_refused_read_gives_null_and_a_failure(path, fields):
    client, result = collect(**{path: REFUSED})
    assert client.failures and all(result["summary"][f] is None for f in fields)


def test_a_list_shorter_than_the_usage_report_fails_the_run():
    client, result = collect(**{"/_security/user": {"elastic": USERS["elastic"]}})
    assert "listed 0 native users, the usage report counts 7" in client.failures[0]["message"]
    assert result["summary"]["superusers"] is None


def test_serverless_is_not_supported_and_fails():
    client, result = collect(serverless=True)
    assert not client.asked and client.failure_code() == "bad_config" and set(result["summary"].values()) == {None}
