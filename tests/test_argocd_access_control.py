"""argocd_access_control with a fake Argo CD session and fake ConfigMaps: no Argo CD, no cluster."""

import importlib.util
import json
import sys
import types
from pathlib import Path
from urllib.parse import unquote, urlsplit

import pytest
import requests

ROOT = Path(__file__).resolve().parent.parent
for shared in ("fetchers/argocd/_shared", "fetchers/_lib"):
    sys.path.insert(0, str(ROOT / shared))
spec = importlib.util.spec_from_file_location("argocd_access_control_under_test", ROOT / "fetchers/argocd/access_control/fetcher.py")
fx = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fx)
import argocd_client as ac  # noqa: E402

NOW = 1_800_000_000
DAY = 86400
CM = {"accounts.ci": "apiKey", "accounts.old": "apiKey, login", "accounts.old.enabled": "false", "users.anonymous.enabled": "true",
      "oidc.config": "name: SSO\nissuer: https://sso.example.com\nclientSecret: SECRET-VALUE\n"}
RBAC = {"policy.default": "role:readonly", "policy.csv": """
# SECRET comment
p, role:ops, *, *, */*, allow
p, ci, applications, get, */*, allow
g, "example-org:ops", role:ops
g, role:lead, role:admin
not a rule
""", "policy.extra.csv": "g, example-org:leads, role:lead"}


RESOURCES = ("applications", "applicationsets", "clusters", "projects", "repositories", "accounts", "certificates", "gpgkeys")
SIGNED_OUT = "without a token"


def answers():
    return {
        SIGNED_OUT: 401, "/api/v1/account/can-i/accounts/get/*": {"value": "yes"}, "/api/version": {"Version": "v3.6.7"},
        "/api/v1/account": {"items": [
            {"name": "admin", "enabled": True, "capabilities": ["login"]},
            {"name": "ci", "enabled": True, "capabilities": ["apiKey"], "tokens": [
                {"id": "never", "issuedAt": NOW - 400 * DAY}, {"id": "ended", "issuedAt": NOW - 20 * DAY, "expiresAt": NOW - DAY},
                {"id": "good", "issuedAt": NOW - 10 * DAY, "expiresAt": NOW + DAY}]},
            {"name": "old", "capabilities": ["apiKey", "login"]}]},
        "/api/v1/settings": {"oidcConfig": {"name": "SSO", "issuer": "https://sso.example.com", "clientID": "x"}},
    }


class ConfigException(Exception):
    pass


class ApiException(Exception):
    def __init__(self, status):
        super().__init__("SECRET body")
        self.status = status


@pytest.fixture
def run(monkeypatch, tmp_path):
    def go(bodies=None, cm=CM, rbac=RBAC, kube_error=None, load_error=None, **env):
        bodies, reads = bodies or answers(), []

        def get(self, url, auth=None, **_):
            path = unquote(urlsplit(url).path)
            body = bodies.get(SIGNED_OUT if auth else path, 404)
            response = requests.Response()
            response.status_code = body if isinstance(body, int) else 200
            response._content = json.dumps(body).encode()
            return response

        class Api:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return None

        class Core:
            def __init__(self, api):
                pass

            def read_namespaced_config_map(self, name, namespace, _request_timeout):
                reads.append((namespace, name))
                if kube_error:
                    raise kube_error
                return types.SimpleNamespace(data={"argocd-cm": cm, "argocd-rbac-cm": rbac}[name])

        def load(**_):
            if load_error:
                raise ConfigException("SECRET path")
            return Api()

        k8s, client, config = types.ModuleType("kubernetes"), types.ModuleType("kubernetes.client"), types.ModuleType("kubernetes.config")
        exceptions = types.ModuleType("kubernetes.client.exceptions")
        client.CoreV1Api, client.Configuration, client.ApiClient, exceptions.ApiException = Core, object, lambda c: Api(), ApiException
        config.ConfigException, config.new_client_from_config, config.load_incluster_config = ConfigException, load, load
        k8s.client, k8s.config = client, config
        for name, module in (("kubernetes", k8s), ("kubernetes.client", client), ("kubernetes.config", config), ("kubernetes.client.exceptions", exceptions)):
            monkeypatch.setitem(sys.modules, name, module)
        for key in ("ARGOCD_READ_CONFIGMAPS", "ARGOCD_KUBERNETES_CONTEXT", "ARGOCD_NAMESPACE", "ARGOCD_MAX_API_KEY_AGE_DAYS", "ARGOCD_CA_BUNDLE"):
            monkeypatch.delenv(key, raising=False)
        for key, value in {"ARGOCD_BASE_URL": "https://argocd.example.com", "ARGOCD_TOKEN": "t", "EVIDENCE_DIR": str(tmp_path),
                           "FETCHER_STATUS_FILE": str(tmp_path / "status.json"), **env}.items():
            monkeypatch.setenv(key, value)
        monkeypatch.setattr(ac.requests.Session, "get", get)
        monkeypatch.setattr(ac.time, "sleep", lambda s: None)
        monkeypatch.setattr(fx.time, "time", lambda: NOW)
        code = fx.run_fetcher("out.json", lambda: ac.collect_with(fx.build), fx.logger)
        return code, json.loads((tmp_path / "out.json").read_text()), json.loads((tmp_path / "status.json").read_text()) if code else None, reads
    return go


BY_CONFIGMAP = ("anonymous_access_enabled", "session_duration", "sso_secret_in_configmap", "default_role", "default_role_is_admin", "rbac_rules",
                "rbac_role_members", "rbac_unread_lines", "admin_subjects")


def test_accounts_keys_sign_in_and_policy(run, assert_summary_documented):
    code, ev, _, reads = run(ARGOCD_MAX_API_KEY_AGE_DAYS="90")
    s = ev["summary"]
    assert code == 0 and reads == [("argocd", "argocd-cm"), ("argocd", "argocd-rbac-cm")]
    assert (s["admin_account_enabled"], s["enabled_local_accounts"], s["enabled_accounts_with_password_sign_in"]) == (True, 1, 1)
    assert (s["api_keys"], s["api_keys_without_expiry"], s["expired_api_keys"], s["oldest_api_key_days"], s["api_keys_over_max_age"]) == (3, 1, 1, 400.0, 1)
    assert (s["sso_configured"], s["sso_secret_in_configmap"], s["anonymous_access_enabled"]) == (True, True, True)
    assert (s["default_role"], s["default_role_is_admin"], s["rbac_unread_lines"]) == ("role:readonly", False, 1)
    # role:ops allows everything and role:lead is in role:admin, so both groups are administrators.
    assert ev["results"]["rbac"]["admin_subjects"] == ["admin", "example-org:leads", "example-org:ops"]
    assert "SECRET" not in json.dumps(ev)
    assert_summary_documented("argocd/access_control", s)


def test_a_reference_is_not_a_plain_secret_and_an_admin_default_role_is_seen(run):
    _, ev, _, _ = run(cm={**CM, "oidc.config": "clientSecret: $oidc.secret\n", "dex.config": "connectors:\n- {id: a, config: {bindPW: $x}}\n"},
                      rbac={"policy.default": "role:ops", "policy.csv": "p, role:ops, *, *, *, allow"})
    assert ev["summary"]["sso_secret_in_configmap"] is False and ev["summary"]["default_role_is_admin"] is True
    assert run(cm={**CM, "dex.config": "connectors:\n- {id: a, config: {bindPW: plain}}\n"})[1]["summary"]["sso_secret_in_configmap"] is True


def test_read_configmaps_false_is_a_stated_choice(run):
    code, ev, _, reads = run(ARGOCD_READ_CONFIGMAPS="false")
    assert (code, reads) == (0, []) and "read_configmaps" in ev["results"]["not_collected"][0]
    assert ev["summary"]["configmaps_read"] is False and all(ev["summary"][k] is None for k in BY_CONFIGMAP)
    assert ev["summary"]["api_keys"] == 3


@pytest.mark.parametrize("broken,code", [
    ({"kube_error": ApiException(403)}, "not_authorized"), ({"kube_error": OSError("SECRET host")}, "target_unreachable"),
    ({"load_error": True}, "bad_config"), ({"cm": {"accounts.someone-else": "apiKey"}}, "bad_config"),
    ({"cm": {**CM, "dex.config": "SECRET: [unclosed"}}, "partial_failure"),
])
def test_unread_configmaps_fail_the_run_with_nulls(run, broken, code):
    exit_code, ev, status, _ = run(**broken)
    assert (exit_code, status["code"]) == (1, code) and "SECRET" not in json.dumps([ev, status])
    assert all(ev["summary"][k] is None for k in BY_CONFIGMAP) and ev["summary"]["admin_account_enabled"] is True


@pytest.mark.parametrize("path,answer", [("/api/v1/account", 403), ("/api/v1/account/can-i/accounts/get/*", {"value": "no"})])
def test_unread_accounts_are_null_not_zero(run, path, answer):
    code, ev, status, _ = run({**answers(), path: answer})
    assert (code, status["code"]) == (1, "not_authorized")
    assert all(ev["summary"][k] is None for k in ("admin_account_enabled", "api_keys", "api_keys_without_expiry", "rbac_rules"))


def test_a_hidden_admin_account_makes_the_accounts_null(run):
    bodies = answers()
    bodies["/api/v1/account"]["items"].pop(0)
    code, ev, status, _ = run(bodies, ARGOCD_READ_CONFIGMAPS="false")
    assert (code, status["code"]) == (1, "not_authorized") and "deny rule" in status["error"]
    assert ev["results"]["accounts"] is None and ev["summary"]["admin_account_enabled"] is None


def test_without_configmaps_the_account_list_is_not_proven(run):
    assert "not proven complete" in run(ARGOCD_READ_CONFIGMAPS="false")[1]["results"]["not_collected"][0]


@pytest.mark.parametrize("ours,theirs,kube_namespace", [
    ({"url": "https://staging.example.com"}, {"url": "https://argocd.example.com"}, "argocd"), ({}, {"url": "https://argocd.example.com"}, "argocd"),
    ({"installationID": "a"}, {"installationID": "b"}, "argocd"), ({}, {"controllerNamespace": "argocd"}, "argocd-2")])
def test_configmaps_of_another_instance_with_the_same_accounts(run, ours, theirs, kube_namespace):
    bodies = answers()
    bodies["/api/v1/settings"].update(theirs)
    code, ev, status, _ = run(bodies, cm={**CM, **ours}, ARGOCD_NAMESPACE=kube_namespace)
    assert (code, status["code"]) == (1, "bad_config") and all(ev["summary"][k] is None for k in BY_CONFIGMAP)


def test_the_right_instance_and_a_key_for_admin(run):
    bodies = answers()
    same = {"url": "https://argocd.example.com", "installationID": "a"}
    bodies["/api/v1/settings"].update(same, controllerNamespace="argocd")
    code, ev, _, _ = run(bodies, cm={**CM, **same, "accounts.admin": "apiKey"})
    assert code == 0 and ev["summary"]["configmaps_read"] is True


def test_an_installation_id_that_an_old_argo_cd_does_not_return_is_not_another_instance(run):
    bodies = answers()
    bodies["/api/v1/settings"].pop("installationID", None)  # before 3.2
    code, ev, _, _ = run(bodies, cm={**CM, "installationID": "a"})
    assert code == 0 and ev["summary"]["configmaps_read"] is True


@pytest.mark.parametrize("rbac,admin", [
    ({"policy.matchMode": "regex", "policy.csv": "p, role:x, .*, .*, .*, allow"}, True),
    ({"policy.csv": "p, role:x, **, **, **, allow"}, True),
    ({"policy.csv": "\n".join(f"p, role:x, {r}, *, *, allow" for r in RESOURCES)}, True),
    ({"policy.csv": "g, role:x, role:y\n" + "\n".join(f"p, role:{'xy'[i % 2]}, {r}, *, */*, allow" for i, r in enumerate(RESOURCES))}, True),
    ({"policy.csv": "\n".join(f"p, role:x, {r}, *, *, allow" for r in RESOURCES[1:])}, False),
    ({"policy.csv": "p, role:x, *, get, *, allow"}, False), ({"policy.csv": "p, role:x, *, *, team/*, allow"}, False),
    ({"policy.csv": "p, role:x, *, *, *, deny"}, False), ({"policy.matchMode": "regex", "policy.csv": "p, role:x, applications, .*, .*, allow"}, False)])
def test_a_default_role_with_the_rights_of_an_administrator(run, rbac, admin):
    assert run(rbac={"policy.default": "role:x", **rbac})[1]["summary"]["default_role_is_admin"] is admin


@pytest.mark.parametrize("answer,required,exit_code", [(401, True, 0), ({}, False, 0), ({"items": []}, False, 0), (302, None, 1), (403, None, 1)])
def test_a_request_without_a_token_shows_if_sign_in_is_required(run, answer, required, exit_code):
    code, ev, _, _ = run({**answers(), SIGNED_OUT: answer}, cm={k: v for k, v in CM.items() if "anonymous" not in k})
    assert (code, ev["summary"]["sign_in_required"], ev["summary"]["anonymous_access_enabled"]) == (exit_code, required, False)


def test_a_quoted_group_with_commas_is_one_administrator(run):
    group = "CN=Admins,OU=Groups,DC=example,DC=com"
    ev = run(rbac={"policy.csv": f'g, "{group}", role:admin'})[1]
    assert ev["results"]["rbac"]["admin_subjects"] == [group, "admin"] and ev["summary"]["rbac_unread_lines"] == 0


def test_a_key_just_over_the_maximum_age_counts(run):
    bodies = answers()
    bodies["/api/v1/account"]["items"][1]["tokens"] = [{"id": "a", "issuedAt": int(NOW - 90.04 * DAY), "expiresAt": NOW + 9}]
    assert run(bodies, ARGOCD_MAX_API_KEY_AGE_DAYS="90")[1]["summary"]["api_keys_over_max_age"] == 1


def test_a_secret_of_digits_is_a_plain_secret(run):
    assert run(cm={**CM, "oidc.config": "clientSecret: 12345678\n"})[1]["summary"]["sso_secret_in_configmap"] is True


@pytest.mark.parametrize("url", ["", "https://argocd.example.com"])
def test_dex_is_off_without_a_url(run, url):
    settings = {"url": url, "dexConfig": {"connectors": [{"name": "g", "type": "github"}]}}
    ev = run({**answers(), "/api/v1/settings": settings}, cm={**CM, "url": url})[1]
    assert ev["summary"]["sso_configured"] is bool(url)


def test_no_sso_is_false_and_unread_settings_are_null(run):
    assert run({**answers(), "/api/v1/settings": {}})[1]["summary"]["sso_configured"] is False
    code, ev, _, _ = run({**answers(), "/api/v1/settings": 500})
    assert code == 1 and ev["summary"]["sso_configured"] is None
