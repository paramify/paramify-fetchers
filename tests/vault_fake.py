"""A Vault for the vault fetchers' tests: replies measured on Vault 2.2.3 Community, with made-up names. No network."""

import importlib.util
import json
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

REPO_ROOT = Path(__file__).resolve().parent.parent
for shared in ("_lib", "vault/_shared"):
    sys.path.insert(0, str(REPO_ROOT / "fetchers" / shared))
import vault_client  # noqa: E402

DENIED = (403, {"errors": ["1 error occurred:\n\t* permission denied\n\n"]})
BAD_TOKEN = (403, {"errors": ["2 errors occurred:\n\t* permission denied\n\t* invalid token\n\n"]})
EMPTY_LIST = (404, {"errors": []})
NO_MOUNT = (404, {"errors": ['no handler for route "nomount/keys/". route entry not found.']})
HEALTH = {"initialized": True, "sealed": False, "standby": False, "replication_dr_mode": "disabled", "version": "2.2.3",
          "enterprise": False, "removed_from_cluster": False}
SEAL = {"type": "shamir", "initialized": True, "sealed": False, "t": 3, "n": 5, "version": "2.2.3", "storage_type": "raft"}
ENV = {"VAULT_TARGET_NAME": "team a", "VAULT_ADDR": "https://vault.example.com:8200/", "VAULT_ROLE_ID": "role-id-value",
       "VAULT_SECRET_ID": "secret-id-value"}


class Reply:
    def __init__(self, status, body, headers=None):
        self.status_code, self.body, self.headers = status, body, headers or {}

    def json(self):
        if isinstance(self.body, str):
            raise ValueError("not JSON")
        return self.body


class FakeVault:
    """`routes` maps "GET sys/audit" or "LIST transit/keys" to data, a (status, body[, headers]) reply, an exception, or
    a list of those to use in turn. A call with no route fails the test."""

    def __init__(self, routes):
        self.routes = {"GET sys/health": (200, HEALTH), "GET sys/seal-status": (200, SEAL), "POST auth/token/revoke-self": (204, ""),
                       "POST auth/approle/login": (200, {"auth": {"client_token": "login-token-value"}}), **routes}
        self.calls = []

    def request(self, method, url, params=None, json=None, headers=None, timeout=None, verify=None, allow_redirects=True):
        assert timeout and allow_redirects is False
        path = unquote(urlsplit(url).path).removeprefix("/v1/")
        name = f"{'LIST' if (params or {}).get('list') else method} {path}"
        self.calls.append({"name": name, "headers": headers, "json": json, "verify": verify, "params": params})
        assert name in self.routes, f"no route for {name}"
        answer = self.routes[name]
        if isinstance(answer, list) and not name.startswith("LIST"):
            answer = answer.pop(0) if len(answer) > 1 else answer[0]
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, tuple):
            return Reply(*answer)
        return Reply(200, {"data": {"keys": answer} if name.startswith("LIST") else answer})

    def names(self):
        return [c["name"] for c in self.calls]


def load(short_name):
    spec = importlib.util.spec_from_file_location(f"vault_{short_name}_under_test", REPO_ROOT / "fetchers" / "vault" / short_name / "fetcher.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run(module, routes, monkeypatch, tmp_path, **env):
    """(exit code, evidence, status file or None, the fake) of one run. An env value of None is left unset."""
    vault = FakeVault(routes)
    monkeypatch.setattr(vault_client.requests, "Session", lambda: vault)
    monkeypatch.setattr(vault_client.time, "sleep", lambda s: None)
    monkeypatch.setattr(vault_client, "load_dotenv", lambda: None)
    for name in ("VAULT_TOKEN", "VAULT_NAMESPACE", "VAULT_APPROLE_MOUNT", "VAULT_VERIFY_SSL", "VAULT_CACERT", "VAULT_MAX_KEY_AGE_DAYS", *ENV):
        monkeypatch.delenv(name, raising=False)
    for name, value in {**ENV, "EVIDENCE_DIR": str(tmp_path), "FETCHER_STATUS_FILE": str(tmp_path / "status.json"), **env}.items():
        if value is not None:
            monkeypatch.setenv(name, value)
    config = getattr(module, "CONFIG", None)
    empty = {"key_rotation": lambda s: module.build(None, {}, s), "policies": lambda s: module.build(None, None),
             "audit_devices": lambda s: module.build(None, None), "auth_configuration": lambda s: module.build(None)}
    code = vault_client.run(module.NAME, module.collect, empty[module.NAME.removeprefix("vault_")], config)
    text = (tmp_path / f"{module.NAME}_team_a.json").read_text()
    for secret in ("role-id-value", "secret-id-value", "login-token-value", "token-value"):
        assert secret not in text
    status = tmp_path / "status.json"
    return code, json.loads(text), json.loads(status.read_text()) if status.exists() else None, vault
