"""The shared read-only client and entry point for every HashiCorp Vault fetcher.

A fetcher is `build(...)`, which turns what was read (None = could not be read) into `{"summary": {...}, ...}`, and
`collect(client, settings)`, which reads and calls it. `run` does the rest: target, sign-in, evidence file, failure.

Only GET is sent, with two exceptions when AppRole is used: the login, and the revocation of the token it returned.
A LIST is sent as GET ?list=true. Vault answers an empty list with 404 and no error text, a missing mount with 404 and
an error text, and a refused call with 403, so only the first one is "none".
"""

import json
import logging
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import quote, urlsplit

import requests
from dotenv import load_dotenv

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "_lib"))
from fetcher_status import error_text, report_failure  # noqa: E402

logger = logging.getLogger("vault")

TIMEOUT = (10, 60)
RETRY_STATUS = frozenset({429, 500, 502, 503, 504})
MAX_RETRIES = 3
MAX_BACKOFF_SECONDS = 30
# Without these, /sys/health answers a standby with 429, a sealed Vault with 503 and so on.
HEALTH = {"standbyok": "true", "perfstandbyok": "true", "sealedcode": "200", "uninitcode": "200", "drsecondarycode": "200",
          "haunhealthycode": "200", "removedcode": "200"}
# Auth method types whose roles live at auth/<path>/role and share Vault's token_* fields.
ROLE_TYPES = frozenset({"approle", "jwt", "kubernetes", "oidc"})

# A fetcher's CONFIG: {metadata key: env var}. Each is an optional whole number of days with no default.
Config = Dict[str, str]


class VaultError(RuntimeError):
    def __init__(self, kind: str, message: str, code: str):
        super().__init__(message)
        self.kind, self.code = kind, code


# --- values ---

def count(records: Optional[List[Dict[str, Any]]], field: str, value: Any = True) -> Optional[int]:
    """Records whose `field` equals `value`; None when the records, or that field on any of them, could not be read."""
    if records is None or any(r[field] is None for r in records):
        return None
    return sum(1 for r in records if r[field] == value)


def tally(records: Optional[List[Dict[str, Any]]], field: str) -> Optional[Dict[str, int]]:
    if records is None or any(r[field] is None for r in records):
        return None
    values = [r[field] for r in records]
    return {v: values.count(v) for v in sorted(set(values))}


# --- the client ---

class VaultClient:
    def __init__(self, base_url: str, namespace: Optional[str] = None, verify: Any = True, session: Any = None):
        self.base_url, self.namespace, self.verify = base_url, namespace, verify
        self.session = session or requests.Session()
        self.enterprise: Optional[bool] = None  # from sys/health; True means that there can be other namespaces
        self.failures: List[Dict[str, str]] = []
        self.codes: List[str] = []
        self._token: Optional[str] = None
        self._stopped: Optional[VaultError] = None  # set once no later call can work: host gone or token refused

    def fail(self, operation: str, kind: str, message: str, code: str) -> None:
        self.failures.append({"operation": operation, "type": kind, "message": message})
        self.codes.append(code)

    def _send(self, method: str, path: str, params: Optional[Dict[str, str]] = None, body: Optional[dict] = None,
              cluster: bool = False) -> requests.Response:
        """One request with bounded retries. `cluster` leaves out the token and the namespace, for the status endpoints."""
        if self._stopped:
            raise VaultError("Skipped", f"not attempted: {self._stopped}", self._stopped.code)
        headers = {"X-Vault-Request": "true"}
        if self._token and not cluster:
            headers["X-Vault-Token"] = self._token
        if self.namespace and not cluster:
            headers["X-Vault-Namespace"] = self.namespace
        for attempt in range(MAX_RETRIES + 1):
            try:
                resp = self.session.request(method, f"{self.base_url}/v1/{quote(path, safe='/')}", params=params, json=body,
                                            headers=headers, timeout=TIMEOUT, verify=self.verify, allow_redirects=False)
            except requests.RequestException as exc:
                if attempt < MAX_RETRIES and not isinstance(exc, (requests.exceptions.SSLError, requests.exceptions.InvalidHeader)):
                    time.sleep(2 ** attempt)
                    continue
                logger.error("%s %s: %s", method, path, error_text(exc))
                hint = ("Vault's certificate is not trusted; set ca_bundle" if isinstance(exc, requests.exceptions.SSLError)
                        else "could not reach Vault; check base_url and the network")
                self._stopped = VaultError(type(exc).__name__, hint, "target_unreachable")
                raise self._stopped from exc
            if resp.status_code not in RETRY_STATUS or attempt == MAX_RETRIES:
                return resp
            time.sleep(_backoff(resp, attempt))
        raise AssertionError("unreachable")

    def _json(self, resp: requests.Response, needs: str) -> Dict[str, Any]:
        status = resp.status_code
        try:
            body = resp.json()
        except ValueError:
            body = None
        errors = body.get("errors") if isinstance(body, dict) else None
        text = " ".join(" ".join(str(e) for e in errors or []).split())[:300]
        if status == 200 and isinstance(body, dict):
            return body
        if status == 200:
            raise VaultError("InvalidJSON", "the answer was not a JSON object; check base_url", "bad_config")
        if 300 <= status < 400:
            raise VaultError(f"HTTP {status}", "Vault redirected the call, which is not followed; set base_url to the active "
                             "node or the cluster address", "bad_config")
        if status == 403 and "invalid token" in text:
            self._stopped = VaultError("HTTP 403", "Vault refused the token: it is wrong, expired or revoked", "auth_failed")
            raise self._stopped
        if status == 403:
            raise VaultError("HTTP 403", f"permission denied; the policy must allow {needs}", "not_authorized")
        code = {401: "auth_failed", 429: "rate_limited"}.get(status, "partial_failure")
        raise VaultError(f"HTTP {status}", text or ("no error text" if errors is not None else
                         "the answer did not come from the Vault API; check base_url"), code)

    def status(self, path: str, params: Optional[Dict[str, str]] = None) -> Optional[Dict[str, Any]]:
        """An unauthenticated status endpoint, sys/health or sys/seal-status."""
        try:
            return self._json(self._send("GET", path, params=params, cluster=True), "nothing (public endpoint)")
        except VaultError as exc:
            self.fail(f"GET {path}", exc.kind, str(exc), exc.code)
            return None

    def get(self, path: str, capabilities: str = "read") -> Optional[Dict[str, Any]]:
        """The `data` of one read; None and a recorded failure when it could not be read."""
        try:
            data = self._json(self._send("GET", path), f"{capabilities} on {path}").get("data")
            if not isinstance(data, dict):
                raise VaultError("InvalidResponse", "the answer had no data", "partial_failure")
            return data
        except VaultError as exc:
            self.fail(f"GET {path}", exc.kind, str(exc), exc.code)
            return None

    def list(self, path: str) -> Optional[List[str]]:
        """Every name under `path`, which Vault returns in one answer; [] when there are none, None when it is unread."""
        try:
            resp = self._send("GET", path, params={"list": "true"})
            if resp.status_code == 404 and _is_empty(resp):
                return []
            keys = (self._json(resp, f"list on {path}").get("data") or {}).get("keys")
            if not isinstance(keys, list):
                raise VaultError("InvalidResponse", "the answer had no list of keys", "partial_failure")
            return sorted(str(k) for k in keys)
        except VaultError as exc:
            self.fail(f"LIST {path}", exc.kind, str(exc), exc.code)
            return None

    def login(self, mount: str, role_id: str, secret_id: str) -> None:
        path = f"auth/{mount}/login"
        resp = self._send("POST", path, body={"role_id": role_id, "secret_id": secret_id})
        if resp.status_code == 400:
            raise VaultError("HTTP 400", "Vault refused the AppRole role ID or secret ID, or the address they came from", "auth_failed")
        if resp.status_code in (403, 404):
            raise VaultError(f"HTTP {resp.status_code}", f"Vault has no AppRole login at {path}; check approle_mount and namespace", "bad_config")
        token = (self._json(resp, f"update on {path}").get("auth") or {}).get("client_token")
        if not token:
            raise VaultError("InvalidResponse", "the login gave no token, for example because it needs MFA", "auth_failed")
        self._token = token

    def use_token(self, token: str) -> None:
        self._token = token

    def revoke_login(self) -> bool:
        """Revoke the token that login() created. A failure is logged only: the token still ends with its own TTL."""
        try:
            if self._send("POST", "auth/token/revoke-self", body={}).status_code == 204:
                return True
        except VaultError:
            pass
        logger.warning("could not revoke the login token; it ends at its own TTL")
        return False


def _is_empty(resp: requests.Response) -> bool:
    try:
        body = resp.json()
    except ValueError:
        return False
    return isinstance(body, dict) and body.get("errors") == []


def _backoff(resp: requests.Response, attempt: int) -> float:
    try:
        return max(0.0, min(float(resp.headers.get("Retry-After") or 2 ** attempt), MAX_BACKOFF_SECONDS))
    except ValueError:
        return 2 ** attempt


def read_auth_methods(client: VaultClient) -> Optional[List[Dict[str, Any]]]:
    """Every auth method as {path, type, info, roles}. `roles` maps each name to its settings (None if unread); it is
    None when the list could not be read, and {} for a type whose roles this does not read (roles_supported false)."""
    mounts = client.get("sys/auth")
    if mounts is None:
        return None
    methods = []
    for path, info in sorted(mounts.items()):
        supported = info.get("type") in ROLE_TYPES
        names = client.list(f"auth/{path}role") if supported else []
        methods.append({"path": path, "type": info.get("type"), "info": info, "roles_supported": supported,
                        "roles": None if names is None else {n: client.get(f"auth/{path}role/{n}") for n in names}})
    return methods


# --- the entry point ---

def run(name: str, collect: Callable[[VaultClient, Dict[str, Optional[int]]], Dict[str, Any]],
        empty: Callable[[Dict[str, Optional[int]]], Dict[str, Any]], config: Optional[Config] = None) -> int:
    """Run one fetcher against the target in the environment. `empty` gives the evidence for a run that read nothing."""
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(name)s %(message)s")
    load_dotenv()
    settings: Dict[str, Optional[int]] = {key: None for key in config or {}}
    target: Dict[str, Any] = {}
    health: Dict[str, Any] = {}
    revoked: Optional[bool] = None
    result: Optional[Dict[str, Any]] = None
    client = VaultClient("")
    try:
        target = _target_from_env()
        settings = {key: _days(env) for key, env in (config or {}).items()}
        client = VaultClient(target["base_url"], target["namespace"], target["verify"])
        health = client.status("sys/health", HEALTH) or {}
        client.enterprise = health.get("enterprise")
        if target["namespace"] and health.get("enterprise") is False:
            # Vault Community ignores the header and answers for the whole server.
            raise VaultError("BadConfig", "namespace is set, but this Vault Community server has none; remove it", "bad_config")
        if health and _serving(health, client):
            if target["role_id"]:
                client.login(target["approle_mount"], target["role_id"], target["secret_id"])
            else:
                client.use_token(target["token"])
            try:
                result = collect(client, settings)
            finally:
                revoked = client.revoke_login() if target["role_id"] else None
    except VaultError as exc:
        client.fail("read the settings" if exc.kind == "BadConfig" else "sign in to Vault", exc.kind, str(exc), exc.code)
    except Exception as exc:  # noqa: BLE001 - an unexpected answer must still leave evidence and a reason
        logger.exception("collection failed")
        client.fail("collect", type(exc).__name__, "unexpected answer from Vault; see the run log", "internal_error")

    evidence = {
        "metadata": {
            "collected_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "target": target.get("name"),
            "base_url": target.get("base_url"),
            "tls_verified": target.get("tls_verified"),
            "namespace": target.get("namespace") or "root",
            "child_namespaces_read": False,
            "vault_version": health.get("version") or None,
            "enterprise": health.get("enterprise"),
            "sign_in": target.get("sign_in"),
            "login_token_revoked": revoked,
            **settings,
            "partial_failure": bool(client.failures),
            "api_failures": client.failures,
        },
        **(result if result is not None else empty(settings)),
    }
    label = target.get("name") or os.environ.get("VAULT_TARGET_NAME") or "unknown"
    out_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{name}_{re.sub(r'[^a-zA-Z0-9_-]', '_', label)}.json"
    path.write_text(json.dumps(evidence, indent=2))
    logger.info("Evidence saved to %s", path)

    if client.failures:
        shown = "; ".join(f"{f['operation']}: {f['message']}" for f in client.failures[:5])
        report_failure(f"{len(client.failures)} collection failure(s): {shown}",
                       client.codes[0] if len(set(client.codes)) == 1 else "partial_failure")
        return 1
    return 0


def _serving(health: Dict[str, Any], client: VaultClient) -> bool:
    """False, with the reason recorded, for a Vault that answers its status but cannot answer anything else."""
    reason = ("is not initialized" if not health.get("initialized") else "is sealed" if health.get("sealed") else
              "is a disaster recovery secondary" if health.get("replication_dr_mode") == "secondary" else
              "was removed from its cluster" if health.get("removed_from_cluster") else None)
    if reason:
        client.fail("GET sys/health", "NotServing", f"this Vault {reason}, so nothing could be read", "target_unreachable")
    return reason is None


def _target_from_env() -> Dict[str, Any]:
    env = {k: os.environ.get(k, "").strip() for k in ("VAULT_TARGET_NAME", "VAULT_ADDR", "VAULT_NAMESPACE", "VAULT_APPROLE_MOUNT",
                                                      "VAULT_VERIFY_SSL", "VAULT_CACERT", "VAULT_TOKEN", "VAULT_ROLE_ID", "VAULT_SECRET_ID")}
    base_url = re.sub(r"(/v1|/ui)?/*$", "", env["VAULT_ADDR"].rstrip("/"))
    url = urlsplit(base_url)
    if url.scheme not in ("http", "https") or not url.hostname:
        raise VaultError("BadConfig", "base_url is missing or is not an http(s) URL", "bad_config")
    # urlsplit does not find a password with a / or # in it, so any @ or # is refused.
    if set(base_url) & set("@?#"):
        raise VaultError("BadConfig", "base_url must not contain credentials or a query", "bad_config")
    if bool(env["VAULT_ROLE_ID"]) != bool(env["VAULT_SECRET_ID"]):
        raise VaultError("BadConfig", "AppRole needs both role_id and secret_id", "bad_config")
    if not env["VAULT_ROLE_ID"] and not env["VAULT_TOKEN"]:
        raise VaultError("BadConfig", "no credential: set role_id and secret_id, or token", "bad_config")
    if env["VAULT_CACERT"] and not Path(env["VAULT_CACERT"]).exists():
        raise VaultError("BadConfig", "ca_bundle does not exist", "bad_config")
    verify = env["VAULT_CACERT"] or env["VAULT_VERIFY_SSL"].lower() not in ("false", "0", "no")
    if not verify:
        requests.packages.urllib3.disable_warnings()
    return {"name": env["VAULT_TARGET_NAME"] or url.hostname, "base_url": base_url, "namespace": env["VAULT_NAMESPACE"].strip("/") or None,
            "approle_mount": env["VAULT_APPROLE_MOUNT"].strip("/") or "approle", "verify": verify,
            "tls_verified": url.scheme == "https" and bool(verify), "sign_in": "approle" if env["VAULT_ROLE_ID"] else "token",
            "token": env["VAULT_TOKEN"], "role_id": env["VAULT_ROLE_ID"], "secret_id": env["VAULT_SECRET_ID"]}


def _days(env: str) -> Optional[int]:
    raw = os.environ.get(env, "").strip()
    if not raw:
        return None
    if raw.isdigit() and 0 < int(raw) <= 3650:
        return int(raw)
    raise VaultError("BadConfig", f"{env} must be a whole number from 1 to 3650", "bad_config")


def parse_time(value: Any) -> Optional[datetime]:
    """Epoch seconds or an RFC 3339 time, the two forms Vault uses."""
    try:
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return datetime.fromtimestamp(value, timezone.utc)
        return datetime.fromisoformat(re.sub(r"\.\d+", "", str(value)).replace("Z", "+00:00"))
    except (ValueError, OverflowError):
        return None
