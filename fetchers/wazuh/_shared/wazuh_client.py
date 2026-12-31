"""Read-only Wazuh server API client shared by the wazuh fetchers. Only GET is exposed, apart from the sign-in.

A failed read is recorded in `api_failures` and returns None, so what depends on it reads null and the run fails.
Wazuh answers 200 when part of a read failed, and leaves out what the user may not see; both are caught here.
"""

import logging
import os
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Tuple
from urllib.parse import quote, urlsplit

import requests

RETRY_STATUS = frozenset({500, 502, 503, 504})
MAX_RETRIES = 3
RATE_LIMIT_WAITS = 6
RATE_LIMIT_WAIT = 15
PACE = 0.3  # Wazuh allows 300 requests a minute for everybody together, the dashboard included
TIMEOUT = 60
PAGE = 500
MAX_FAILURES = 10  # a per-agent loop stops here
CLOCK_DIFFERENCE = timedelta(minutes=5)  # how far the clock of a host may be ahead
GONE = "gone"  # what `get` returns when Wazuh answers one of the caller's `gone` error codes
CODES = {401: "auth_failed", 403: "not_authorized", 429: "rate_limited"}
SIGN_IN = "/security/user/authenticate"

logger = logging.getLogger("wazuh_client")


class WazuhError(RuntimeError):
    """Nothing can be read: a bad setting, a refused sign-in, or a version that isn't supported."""

    def __init__(self, operation: str, message: str, code: str):
        super().__init__(message)
        self.operation, self.code = operation, code


class ApiAuth(requests.auth.AuthBase):
    """Sets the Authorization header as an auth object, so a .netrc entry can't replace it."""

    def __init__(self, token: str):
        self._token = token

    def __call__(self, request: Any) -> Any:
        request.headers["Authorization"] = f"Bearer {self._token}"
        return request


class NamedTls(requests.adapters.HTTPAdapter):
    """Checks the certificate against this name in place of the URL's host name."""

    def __init__(self, name: str):
        self._name = name
        super().__init__()

    def init_poolmanager(self, *args: Any, **kwargs: Any) -> None:
        super().init_poolmanager(*args, assert_hostname=self._name, server_hostname=self._name, **kwargs)


def int_setting(name: str, maximum: Optional[int] = None) -> Optional[int]:
    """A whole number of 1 or more from the environment; None when unset."""
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return None
    if not (raw.isascii() and raw.isdigit()) or int(raw) < 1 or (maximum and int(raw) > maximum):
        limit = f"from 1 to {maximum}" if maximum else "of 1 or more"
        raise WazuhError(f"read the setting {name}", f"{name} must be a whole number {limit}, not {raw!r}", "bad_config")
    return int(raw)


def hours_since(value: Optional[str]) -> Optional[float]:
    if not value:
        return None
    return round((datetime.now(timezone.utc) - datetime.fromisoformat(value.replace("Z", "+00:00"))).total_seconds() / 3600, 1)


def in_time(value: Optional[str], max_hours: Optional[int]) -> Optional[bool]:
    """Whether a date is at most max_hours ago; None without a limit. No date and a date in the future are not in time."""
    if not max_hours:
        return None
    if not value:
        return False
    age = datetime.now(timezone.utc) - datetime.fromisoformat(value.replace("Z", "+00:00"))
    return -CLOCK_DIFFERENCE <= age <= timedelta(hours=max_hours)


def version_tuple(value: Optional[str]) -> Optional[Tuple[int, ...]]:
    match = re.search(r"(\d+)\.(\d+)\.(\d+)", value or "")
    return tuple(int(n) for n in match.groups()) if match else None


def count(items: Optional[List[Any]], test: Callable[[Any], Any]) -> Optional[int]:
    """How many items pass; None when there is no list or any item's answer is None."""
    if items is None:
        return None
    answers = [test(i) for i in items]
    return None if any(a is None for a in answers) else sum(1 for a in answers if a)


class WazuhClient:
    def __init__(self, base_url: str, user: str, password: str, ca_bundle: Optional[str] = None, tls_name: Optional[str] = None):
        self.base_url = base_url.rstrip("/")
        self._credentials = (user, password)
        self.session = requests.Session()
        if ca_bundle:
            self.session.verify = ca_bundle
        if tls_name:
            self.session.mount("https://", NamedTls(tls_name))
        self.auth: Any = None
        self.api_failures: List[Dict[str, str]] = []
        self.failure_codes: List[str] = []
        self.unavailable: Dict[str, str] = {}  # what this Wazuh version does not have; reads null, and is no failure
        self.version: Optional[Tuple[int, ...]] = None
        self.policies: Dict[str, Any] = {}

    def fail(self, operation: str, kind: str, message: str, code: str) -> None:
        self.api_failures.append({"operation": operation, "type": kind, "message": message})
        self.failure_codes.append(code)
        logger.error("%s failed: %s", operation, kind)

    def _request(self, method: str, path: str, params: Optional[Dict[str, Any]], auth: Any) -> Any:
        """The response, or the RequestException that outlasted the retries."""
        attempt = limited = 0
        while True:
            time.sleep(PACE)
            try:
                response = self.session.request(method, f"{self.base_url}{path}", params=params, auth=auth, timeout=TIMEOUT,
                                                allow_redirects=False)
            except requests.exceptions.SSLError as exc:
                return exc
            except requests.RequestException as exc:
                if attempt == MAX_RETRIES:
                    return exc
            else:
                if response.status_code == 429 and limited < RATE_LIMIT_WAITS:
                    limited += 1
                    time.sleep(RATE_LIMIT_WAIT)
                    continue
                if response.status_code not in RETRY_STATUS or attempt == MAX_RETRIES:
                    return response
            time.sleep(2 ** attempt)
            attempt += 1

    def sign_in(self) -> bool:
        operation = "sign in"
        user, password = (c.encode() for c in self._credentials)
        body = self._body(operation, self._request("POST", SIGN_IN, None, requests.auth.HTTPBasicAuth(user, password)))
        if body is None:
            return False
        token = (body.get("data") or {}).get("token")
        if not isinstance(token, str) or not token:
            self.fail(operation, "ValueError", "the answer has no token; check the API address", "partial_failure")
            return False
        self.auth = ApiAuth(token)
        return True

    def _body(self, operation: str, response: Any, gone: FrozenSet[int] = frozenset()) -> Any:
        """The JSON body of a complete answer, GONE, or None after recording why."""
        if isinstance(response, requests.exceptions.SSLError):
            return self.fail(operation, "SSLError", "the certificate of the Wazuh API was not accepted; check ca_bundle and "
                             "tls_server_name", "target_unreachable")
        if isinstance(response, Exception):
            # The type only: requests' text repeats the URL.
            return self.fail(operation, type(response).__name__, "no answer from the Wazuh API; check the address, the port and "
                             "the network", "target_unreachable")
        status = response.status_code
        try:
            body = response.json()
        except ValueError:
            body = None
        if not isinstance(body, dict):
            if status == 200:
                return self.fail(operation, "ValueError", "the answer was not a JSON object; check the API address and port",
                                 "partial_failure")
            body = {}
        data = body.get("data") if isinstance(body.get("data"), dict) else {}
        if status == 200 and body.get("error") == 0 and not data.get("total_failed_items"):
            return body
        number, detail = body.get("error"), body.get("detail") or body.get("message") or "no error message; check the API address"
        if data.get("failed_items"):  # HTTP 200, and the body says that a part was not read
            first = data["failed_items"][0]["error"]
            number, detail = first.get("code"), first.get("message")
        if number in gone:
            return GONE
        if 300 <= status < 400:
            detail = "the Wazuh API answered with a redirect, which is not followed; use the final address"
        elif status == 401:
            detail = "Wazuh refused the user name or password"
        elif status == 429:
            detail = "the limit of requests a minute stayed reached; another program uses the API, or raise max_request_per_minute"
        code = "not_authorized" if number == 4000 else CODES.get(status, "partial_failure")
        kind = f"HTTP {status}" + (f", Wazuh error {number}" if number else "")
        return self.fail(operation, kind, str(detail)[:300], code)

    def get(self, operation: str, path: str, params: Optional[Dict[str, Any]] = None, gone: FrozenSet[int] = frozenset()) -> Any:
        """The answer's `data`, GONE, or None. An answer without `data` is a failure, never an empty value."""
        response = self._request("GET", path, params, self.auth)
        if getattr(response, "status_code", None) == 401:  # the token lives 15 minutes unless somebody changed that
            if not self.sign_in():
                return None
            response = self._request("GET", path, params, self.auth)
        body = self._body(operation, response, gone)
        if body is None or body == GONE:
            return body
        if not isinstance(body.get("data"), dict):
            return self.fail(operation, "ValueError", "the answer has no data", "partial_failure")
        return body["data"]

    def get_one(self, operation: str, path: str, key: Optional[str] = None) -> Any:
        """The one item of a list answer, or its `key`, or None."""
        data = self.get(operation, path)
        if data is None:
            return None
        items = data.get("affected_items")
        if not isinstance(items, list) or len(items) != 1 or (key and key not in items[0]):
            return self.fail(operation, "ValueError", f"the answer has no {key or 'item'}", "partial_failure")
        return items[0][key] if key else items[0]

    def get_all(self, operation: str, path: str, item_id: Tuple[str, ...] = ("id",), params: Optional[Dict[str, Any]] = None,
                gone: FrozenSet[int] = frozenset(), repeats: bool = False) -> Any:
        """Every item of a list, GONE, or None. Wazuh's own total must match the distinct items read. With `repeats` two items can
        have the same id, so the total must then stay the same on every page."""
        items: Dict[Any, Dict[str, Any]] = {}
        everything: List[Dict[str, Any]] = []
        totals = set()
        offset = 0
        while True:
            data = self.get(operation, path, {**(params or {}), "limit": PAGE, "offset": offset}, gone)
            if data is None or data == GONE:
                return data
            batch, total = data.get("affected_items"), data.get("total_affected_items")
            if not isinstance(batch, list) or not isinstance(total, int) or any(k not in i for i in batch for k in item_id):
                return self.fail(operation, "ValueError", f"the answer has no list, no total or an item with no "
                                 f"{' or '.join(item_id)}", "partial_failure")
            items.update({tuple(i[k] for k in item_id): i for i in batch})
            everything += batch
            totals.add(total)
            offset += len(batch)
            if not batch or offset >= total:
                break
        found = everything if repeats else list(items.values())
        if len(found) != total or repeats and len(totals) > 1:
            return self.fail(operation, "Incomplete", f"read {len(found)} of the {total} that Wazuh reports; the list may have "
                             "changed during the run", "partial_failure")
        return found

    def sees_every(self, action: str, resource: str) -> bool:
        """Whether the user may read every `resource`. If not, Wazuh would leave some out of a list and say nothing."""
        rights = self.policies.get(action) or {}
        allowed = self.policies["rbac_mode"] == "black" or rights.get(f"{resource}:*") == "allow"
        if allowed and "deny" not in rights.values():
            return True
        self.fail(f"check the permission {action}", "MissingPermission", f"the API user needs {action} on {resource}:* with no "
                  "deny; Wazuh would leave the others out of its answer", "not_authorized")
        return False

    def each(self, what: str, items: List[Any], read: Callable[[Any], Any]) -> Optional[List[Any]]:
        """read(item) for every item. After MAX_FAILURES failed reads it stops and gives None, not a short list."""
        records = []
        for item in items:
            if len(self.api_failures) >= MAX_FAILURES:
                return self.fail(f"read the remaining {what}", "Stopped", "too many reads failed", "partial_failure")
            records.append(read(item))
        return records


def accepted_address() -> Optional[str]:
    """WAZUH_API_URL, or None if it is refused: then it can hold a password, so the evidence must not show it. Any @ is refused,
    because urlsplit does not find a password with a / or # in it."""
    address = (os.environ.get("WAZUH_API_URL") or "").strip()
    try:
        url = urlsplit(address)
    except ValueError:
        return None
    return address.rstrip("/") if url.scheme == "https" and url.hostname and not set(address) & set("@?#") else None


def connect(majors: Tuple[int, ...] = (4,), why: str = "") -> WazuhClient:
    """A signed-in client for a Wazuh version in `majors`; raises WazuhError otherwise. `why` explains a refused version."""
    missing = [n for n in ("WAZUH_API_URL", "WAZUH_API_USER", "WAZUH_API_PASSWORD") if not (os.environ.get(n) or "").strip()]
    if missing:
        raise WazuhError("read the settings", f"missing setting: {', '.join(missing)}", "bad_config")
    address = accepted_address()
    if address is None:
        raise WazuhError("read the settings", "WAZUH_API_URL must be an https address with no sign-in or query in it", "bad_config")
    ca_bundle = (os.environ.get("WAZUH_CA_BUNDLE") or "").strip() or None
    if ca_bundle and not os.path.isfile(ca_bundle):
        raise WazuhError("read the settings", "WAZUH_CA_BUNDLE is not a file", "bad_config")
    client = WazuhClient(address, os.environ["WAZUH_API_USER"].strip(), os.environ["WAZUH_API_PASSWORD"], ca_bundle,
                         (os.environ.get("WAZUH_TLS_SERVER_NAME") or "").strip() or None)
    if not client.sign_in():
        raise _first_failure(client)
    server = client.get("read the server version", "/")
    if server is None:
        raise _first_failure(client)
    client.version = version_tuple(server.get("api_version"))
    if client.version is None or client.version[0] not in majors:
        found = server.get("api_version") or "with no version"
        raise WazuhError("use this server", f"it is Wazuh {found}, and this fetcher supports "
                         f"{' and '.join(f'{m}.x' for m in majors)} only{why}", "bad_config")
    client.policies = client.get("read the user's permissions", "/security/users/me/policies") or {}
    if client.policies.get("rbac_mode") not in ("white", "black"):
        raise _first_failure(client) if client.api_failures else WazuhError(
            "read the user's permissions", "the answer has no rbac_mode", "partial_failure")
    return client


def _first_failure(client: WazuhClient) -> WazuhError:
    first = client.api_failures[0]
    return WazuhError(first["operation"], f"{first['type']}: {first['message']}", client.failure_codes[0])


def list_nodes(client: WazuhClient) -> Optional[List[Dict[str, Any]]]:
    """Each connected server node with the API path of its settings, or None. Wazuh does not list a node that is not connected."""
    status = client.get("read the cluster status", "/cluster/status")
    if status is None:
        return None
    # Wazuh 5 has no servers outside a cluster, and no longer says `enabled`.
    enabled = "yes" if client.version and client.version[0] >= 5 else status.get("enabled")
    if enabled == "no":
        return [{"name": None, "type": "single", "path": "/manager"}]
    if enabled != "yes":
        return client.fail("read the cluster status", "ValueError", "the answer does not say if a cluster is enabled",
                           "partial_failure")
    if not client.sees_every("cluster:read", "node:id"):
        return None
    nodes = client.get_all("list the cluster nodes", "/cluster/nodes", ("name",))
    return None if nodes is None else [
        {"name": n["name"], "type": n.get("type"), "path": f"/cluster/{quote(n['name'], safe='')}"} for n in nodes]


def list_agents(client: WazuhClient) -> Optional[List[Dict[str, Any]]]:
    """Every enrolled agent, or None. Wazuh 4.x also lists the server itself, as agent 000; that one is left out."""
    if not client.sees_every("agent:read", "agent:id"):
        return None
    agents = client.get_all("list agents", "/agents", params={"sort": "+id"})
    if agents is not None and any("status" not in a or "name" not in a for a in agents):
        return client.fail("list agents", "ValueError", "an agent has no name or status", "partial_failure")
    return None if agents is None else [a for a in agents if a["id"] != "000"]


def evidence(client: WazuhClient, summary: Dict[str, Any], results: Dict[str, Any], limits: str) -> Dict[str, Any]:
    failures = client.api_failures
    result: Dict[str, Any] = {
        "status": "partial_failure" if failures else "success",
        "metadata": {**_metadata(), "wazuh_version": ".".join(map(str, client.version or ())), "limits": limits,
                     "unavailable": client.unavailable,
                     "partial_failure": bool(failures), "api_failures": failures},
        "summary": summary, "results": results,
    }
    if failures:
        result["error_code"] = client.failure_codes[0]
        result["message"] = f"Wazuh could not {failures[0]['operation']}: {failures[0]['type']}: {failures[0]['message']}"
    return result


def collect_with(read: Callable[[], Dict[str, Any]], empty_summary: Dict[str, Any]) -> Dict[str, Any]:
    """read()'s evidence; when nothing can be read, every summary field null and the reason."""
    try:
        return read()
    except WazuhError as exc:
        return {
            "status": "error", "error_code": exc.code, "message": f"The Wazuh fetcher could not {exc.operation}: {exc}",
            "metadata": {**_metadata(), "partial_failure": True,
                         "api_failures": [{"operation": exc.operation, "type": type(exc).__name__, "message": str(exc)}]},
            "summary": empty_summary, "results": {},
        }


def _metadata() -> Dict[str, Any]:
    return {"api_url": accepted_address(),
            "retrieved_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
