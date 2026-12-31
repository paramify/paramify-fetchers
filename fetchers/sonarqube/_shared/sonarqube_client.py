"""Read-only SonarQube web API client shared by the sonarqube fetchers. Only GET is exposed.

A failed GET is recorded in `api_failures` and returns None, so what depends on it reads null and the run fails.
A read marked `optional` that the token may not make is kept in `unavailable` with its reason instead.
"""

import logging
import os
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlsplit

import requests

RETRY_STATUS = frozenset({429, 500, 502, 503, 504})
MAX_RETRIES = 3
MAX_WAIT = 30
TIMEOUT = 30
PAGE = 100
RESULT_CAP = 10000  # SonarQube's search index answers 400 past this many results
MAX_FAILURES = 10  # a per-project or per-user loop stops here
CLOCK_SKEW = timedelta(minutes=5)  # how far ahead a server date may be before it counts as a future date
ALL_PROJECTS = "list all projects as an administrator"
CLOUD_HOSTS = ("sonarcloud.io", "sonarqube.us")
CODES = {401: "auth_failed", 403: "not_authorized", 429: "rate_limited"}

logger = logging.getLogger("sonarqube_client")


class SonarQubeError(RuntimeError):
    """Nothing can be read: a bad setting, a refused token, or a server that isn't up."""

    def __init__(self, operation: str, message: str, code: str):
        super().__init__(message)
        self.operation, self.code = operation, code


class TokenAuth(requests.auth.AuthBase):
    """Bearer auth as an auth object, so a .netrc entry can't replace the header."""

    def __init__(self, token: str):
        self._token = token

    def __call__(self, request: Any) -> Any:
        request.headers["Authorization"] = f"Bearer {self._token}"
        return request


def int_setting(name: str) -> Optional[int]:
    """A whole number of 1 or more from the environment; None when unset."""
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return None
    if not raw.isdigit() or int(raw) < 1:
        raise SonarQubeError(f"setting {name}", f"{name} must be a whole number of 1 or more, not {raw!r}", "bad_config")
    return int(raw)


def parse_date(value: Optional[str]) -> Optional[datetime]:
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S%z") if value else None


def age_of(value: Optional[str]) -> Optional[timedelta]:
    """The exact time since a date; None when there is no date or it is in the future, because neither shows an age."""
    when = parse_date(value)
    age = datetime.now(timezone.utc) - when if when else None
    return None if age is None or age < -CLOCK_SKEW else max(age, timedelta(0))


def full_days(age: Optional[timedelta]) -> Optional[int]:
    return None if age is None else age.days


def older_than_days(age: Optional[timedelta], limit: Optional[int]) -> Optional[bool]:
    return age > timedelta(days=limit) if limit and age is not None else None


def count(items: Optional[List[Any]], test: Any) -> Optional[int]:
    """How many items pass; None when there is no list or any item's answer is None."""
    if items is None:
        return None
    answers = [test(i) for i in items]
    return None if any(a is None for a in answers) else sum(1 for a in answers if a)


class SonarQubeClient:
    def __init__(self, base_url: str, token: str, ca_bundle: Optional[str] = None):
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()
        self.session.auth = TokenAuth(token)
        if ca_bundle:
            self.session.verify = ca_bundle
        self.api_failures: List[Dict[str, str]] = []
        self.failure_codes: List[str] = []
        self.unavailable: Dict[str, str] = {}
        self.server: Dict[str, Any] = {}
        self.token_permissions: List[str] = []

    def fail(self, operation: str, kind: str, message: str, code: str) -> None:
        self.api_failures.append({"operation": operation, "type": kind, "message": message})
        self.failure_codes.append(code)
        logger.error("%s failed: %s", operation, kind)

    def _request(self, path: str, params: Optional[Dict[str, Any]]) -> Any:
        """The response, or the RequestException that outlasted the retries."""
        for attempt in range(MAX_RETRIES + 1):
            wait = 2 ** attempt
            try:
                response = self.session.get(f"{self.base_url}{path}", params=params, timeout=TIMEOUT, allow_redirects=False,
                                            headers={"Accept": "application/json"})
            except requests.exceptions.SSLError as exc:
                return exc
            except requests.RequestException as exc:
                if attempt == MAX_RETRIES:
                    return exc
            else:
                if response.status_code not in RETRY_STATUS or attempt == MAX_RETRIES:
                    return response
                retry_after = response.headers.get("Retry-After") or ""
                wait = int(retry_after) if retry_after.isdigit() else wait
            time.sleep(min(wait, MAX_WAIT))

    def get(self, operation: str, path: str, params: Optional[Dict[str, Any]] = None, needs: str = "",
            optional: bool = False, field: Optional[str] = None, new_value: bool = False) -> Any:
        """The JSON body, or its `field`, or None. An answer without the field is a failure, never an empty value.
        `needs` is the permission SonarQube checks, named when it refuses. `new_value` is for a parameter value that older
        versions do not have: they answer 400 and list the values they know."""
        response = self._request(path, params)
        if isinstance(response, Exception):
            # The type only: requests' text repeats the URL.
            return self.fail(operation, type(response).__name__, "no answer from SonarQube; check the address, the network and "
                             "the certificate authority", "target_unreachable")
        status = response.status_code
        if status == 200:
            try:
                body = response.json()
            except ValueError:
                body = None
            if isinstance(body, dict) and field and body.get(field) is None:
                return self.fail(operation, "ValueError", f"the answer has no {field}", "partial_failure")
            if isinstance(body, dict):
                return body[field] if field else body
            return self.fail(operation, "ValueError", "the answer was not a JSON object; check the base URL", "partial_failure")
        if status == 401:
            detail = "SonarQube refused the token: it is wrong, expired or revoked"
        elif status == 403:
            detail = f"the token's account needs {needs}" if needs else "the token's account may not read this"
        elif 300 <= status < 400:
            detail = "SonarQube answered with a redirect, which is not followed; use the final address as the base URL"
        else:
            detail = _error_text(response)
        if optional and status in (403, 404) or new_value and status == 400 and "must be one of" in detail:
            self.unavailable[operation] = f"HTTP {status}: {detail}"
            return None
        return self.fail(operation, f"HTTP {status}", detail, CODES.get(status, "partial_failure"))

    def get_all(self, operation: str, path: str, key: str, item_id: str, params: Optional[Dict[str, Any]] = None,
                needs: str = "", cap: Optional[int] = None) -> Optional[List[Dict[str, Any]]]:
        """Every item of a paged list, or None. SonarQube's own total must match the distinct items read."""
        v2 = path.startswith("/api/v2/")
        number, size, paging = ("pageIndex", "pageSize", "page") if v2 else ("p", "ps", "paging")
        items: Dict[Any, Dict[str, Any]] = {}
        page = 1
        while True:
            body = self.get(operation, path, {**(params or {}), number: page, size: PAGE}, needs=needs)
            if body is None:
                return None
            batch, total = body.get(key), (body.get(paging) or {}).get("total")
            if not isinstance(batch, list) or not isinstance(total, int):
                return self.fail(operation, "ValueError", f"the answer has no {key} list or no total", "partial_failure")
            if cap and total > cap:
                return self.fail(operation, "ResultCap", f"SonarQube has {total} results but returns only the first {cap}",
                                 "partial_failure")
            items.update({i.get(item_id): i for i in batch})
            if not batch or page * PAGE >= total:
                break
            page += 1
        if len(items) != total:
            return self.fail(operation, "Incomplete", f"read {len(items)} of the {total} SonarQube reports; the list may have "
                             "changed during the run", "partial_failure")
        return list(items.values())

    def each(self, what: str, items: Optional[List[Any]], read: Callable[[Any], Any]) -> Optional[List[Any]]:
        """read(item) for every item. After MAX_FAILURES failed reads it stops and gives None, not a short list."""
        records = []
        for item in items or []:
            if len(self.api_failures) >= MAX_FAILURES:
                return self.fail(f"read the remaining {what}", "Stopped", "too many reads failed", "partial_failure")
            records.append(read(item))
        return None if items is None else records


def _error_text(response: Any) -> str:
    """SonarQube's own error message, from the v1 or v2 shape."""
    try:
        body = response.json()
        text = body.get("message") or "; ".join(e.get("msg", "") for e in body.get("errors", []))
    except (ValueError, AttributeError):
        text = ""
    return (text or "no error message; check the base URL")[:300]


def accepted_address() -> Optional[str]:
    """SONARQUBE_URL, or None if it is refused: then it can hold a password, so the evidence must not show it. Any @ is
    refused, because urlsplit does not find a password with a / or # in it."""
    address = (os.environ.get("SONARQUBE_URL") or "").strip()
    try:
        url = urlsplit(address)
    except ValueError:
        return None
    good = url.scheme in ("http", "https") and url.hostname and not set(address) & set("@?#")
    return address.rstrip("/") if good else None


def connect() -> SonarQubeClient:
    """A client for a server that says it is UP and accepts the token; raises SonarQubeError otherwise."""
    missing = [n for n in ("SONARQUBE_URL", "SONARQUBE_TOKEN") if not (os.environ.get(n) or "").strip()]
    if missing:
        raise SonarQubeError("settings", f"missing setting: {', '.join(missing)}", "bad_config")
    address = accepted_address()
    if address is None:
        raise SonarQubeError("settings", "SONARQUBE_URL must be an http(s) address with no sign-in or query in it", "bad_config")
    host = (urlsplit(address).hostname or "").lower()
    if any(host == c or host.endswith("." + c) for c in CLOUD_HOSTS):
        raise SonarQubeError("settings", "SonarQube Cloud is not supported; these fetchers read a SonarQube server", "bad_config")
    ca_bundle = (os.environ.get("SONARQUBE_CA_BUNDLE") or "").strip() or None
    if ca_bundle and not os.path.isfile(ca_bundle):
        raise SonarQubeError("settings", "SONARQUBE_CA_BUNDLE is not a file", "bad_config")
    token = os.environ["SONARQUBE_TOKEN"].strip()
    if not token.isascii() or len(token.split()) != 1:
        raise SonarQubeError("settings", "SONARQUBE_TOKEN is not a token: it has a space or a special character", "bad_config")
    client = SonarQubeClient(address, token, ca_bundle)

    # While SonarQube starts, other calls answer 401 or 404, which reads as a bad token or a bad address.
    status = client.get("read the server status", "/api/system/status")
    if status is None:
        raise _first_failure(client)
    if status.get("status") != "UP":
        raise SonarQubeError("read the server status", f"SonarQube says {status.get('status')!r}, not UP; run again when it is up",
                             "target_unreachable")
    me = client.get("check the token", "/api/users/current")
    if me is None:
        raise _first_failure(client)
    granted = (me.get("permissions") or {}).get("global")
    if not me.get("isLoggedIn") or not isinstance(granted, list):
        raise SonarQubeError("check the token", "SonarQube did not sign the token in", "auth_failed")
    client.token_permissions = sorted(granted)
    navigation = client.get("read the edition", "/api/navigation/global", optional=True) or {}
    client.server = {"version": status.get("version"), "edition": navigation.get("edition")}
    return client


def _first_failure(client: SonarQubeClient) -> SonarQubeError:
    first = client.api_failures[0]
    return SonarQubeError(first["operation"], f"{first['type']}: {first['message']}", client.failure_codes[0])


def list_projects(client: SonarQubeClient) -> Optional[List[Dict[str, Any]]]:
    """Every project the token's account can browse, with its last analysis date (main branch), or None."""
    components = client.get_all("list projects", "/api/components/search_projects", "components", "key",
                                {"f": "analysisDate"}, cap=RESULT_CAP)
    if components is None:
        return None
    # Commercial editions also list applications, which are groups of projects.
    return [{"key": c["key"], "visibility": c.get("visibility"), "last_analysis": c.get("analysisDate")}
            for c in components if c.get("qualifier", "TRK") == "TRK"]


def find_hidden(client: SonarQubeClient, projects: Optional[List[Dict[str, Any]]]) -> Optional[List[Dict[str, Any]]]:
    """Projects on the server that the token can't browse. Only an administrator's list can show them."""
    if "admin" not in client.token_permissions:
        client.unavailable[ALL_PROJECTS] = "the token's account does not have Administer System, so projects can be missing here"
        return None
    listed = client.get_all(ALL_PROJECTS, "/api/projects/search", "components", "key", {"qualifiers": "TRK"},
                            needs="Administer System")
    if listed is None or projects is None:
        return None
    visible = {p["key"] for p in projects}
    return [{"key": c["key"], "visibility": c.get("visibility"), "last_analysis": c.get("lastAnalysisDate")}
            for c in listed if c["key"] not in visible]


def completeness(client: Optional[SonarQubeClient], hidden: Optional[List[Dict[str, Any]]]) -> Dict[str, Any]:
    """The summary fields that say whether projects are missing; all null when there is no client."""
    if hidden is not None:
        reason = "compared with the list of every project that an administrator sees"
    else:
        reason = client.unavailable.get(ALL_PROJECTS) or "a project list could not be read" if client else None
    return {"projects_hidden_from_token": None if hidden is None else len(hidden),
            "project_list_complete": None if hidden is None else not hidden,
            "project_list_complete_reason": reason}


def evidence(client: SonarQubeClient, summary: Dict[str, Any], results: Dict[str, Any]) -> Dict[str, Any]:
    failures = client.api_failures
    result: Dict[str, Any] = {
        "status": "partial_failure" if failures else "success",
        "metadata": {**_metadata(), "server": client.server, "token_global_permissions": client.token_permissions,
                     "unavailable": client.unavailable, "partial_failure": bool(failures), "api_failures": failures},
        "summary": summary, "results": results,
    }
    if failures:
        result["error_code"] = client.failure_codes[0]
        result["message"] = f"SonarQube could not {failures[0]['operation']}: {failures[0]['type']}: {failures[0]['message']}"
    return result


def collect_with(read: Any, empty_summary: Dict[str, Any]) -> Dict[str, Any]:
    """read()'s evidence; when nothing can be read, every summary field null and the reason."""
    try:
        return read()
    except SonarQubeError as exc:
        return {
            "status": "error", "error_code": exc.code, "message": f"SonarQube could not {exc.operation}: {exc}",
            "metadata": {**_metadata(), "partial_failure": True,
                         "api_failures": [{"operation": exc.operation, "type": type(exc).__name__, "message": str(exc)}]},
            "summary": empty_summary, "results": {},
        }


def _metadata() -> Dict[str, Any]:
    return {"base_url": accepted_address(),
            "retrieved_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
