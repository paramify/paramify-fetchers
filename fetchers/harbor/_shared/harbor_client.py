"""Read-only Harbor API client shared by the harbor fetchers. Only GET is exposed.

A failed GET is recorded in `api_failures` and returns None, so what depends on it reads null and the run fails.
A read marked `optional` that the account may not make is kept in `unavailable` with its reason instead.
"""

import logging
import os
import re
import time
from datetime import datetime, timedelta, timezone
from http.cookiejar import DefaultCookiePolicy
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

import requests

RETRY_STATUS = frozenset({429, 500, 502, 503, 504})
MAX_RETRIES = 3
MAX_WAIT = 30
TIMEOUT = 30
PAGE = 100  # Harbor answers 422 to more
CLOCK_DIFFERENCE = timedelta(minutes=5)
MAX_FAILURES = 10  # a per-project loop stops here
CODES = {401: "auth_failed", 403: "not_authorized", 429: "rate_limited"}

logger = logging.getLogger("harbor_client")


class HarborError(RuntimeError):
    """Nothing can be read: a bad setting, or an account that Harbor refuses."""

    def __init__(self, operation: str, message: str, code: str):
        super().__init__(message)
        self.operation, self.code = operation, code


def int_setting(name: str) -> Optional[int]:
    """A whole number of 1 or more from the environment; None when unset."""
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return None
    if not raw.isdigit() or int(raw) < 1:
        raise HarborError(f"use the setting {name}", f"{name} must be a whole number of 1 or more, not {raw!r}", "bad_config")
    return int(raw)


def moment(value: Optional[str]) -> Optional[datetime]:
    """The time that a date text says; None when it is missing or cannot be read."""
    # Python before 3.11 cannot read the nanoseconds that some scanners write, a Z, or an offset with no colon.
    text = re.sub(r"\.\d+", "", value if isinstance(value, str) else "").replace("Z", "+00:00")
    try:
        found = datetime.fromisoformat(re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", text))
    except ValueError:
        return None
    # Harbor writes the year 1 for a time that never was.
    return found if found.tzinfo and found.year > 1 else None


def age_of(value: Optional[str]) -> Optional[timedelta]:
    """None also for a date in the future, past a small clock difference: it says nothing about the age."""
    when = moment(value)
    age = datetime.now(timezone.utc) - when if when else None
    return None if age is None or age < -CLOCK_DIFFERENCE else max(age, timedelta(0))


def iso(epoch: Optional[int]) -> Optional[str]:
    """Harbor gives expiry dates as seconds since 1970."""
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if epoch and epoch > 0 else None


def count(items: Optional[List[Any]], test: Callable[[Any], Any]) -> Optional[int]:
    """How many items pass; None when there is no list or any item's answer is None."""
    if items is None:
        return None
    answers = [test(i) for i in items]
    return None if any(a is None for a in answers) else sum(1 for a in answers if a)


class HarborClient:
    def __init__(self, base_url: str, username: str, secret: str, ca_bundle: Optional[str] = None):
        self.api = f"{base_url}/api/v2.0"
        self.session = requests.Session()
        self.session.auth = (username, secret)
        # Harbor answers with a session cookie; every request signs in by itself instead.
        self.session.cookies.set_policy(DefaultCookiePolicy(allowed_domains=[]))
        if ca_bundle:
            self.session.verify = ca_bundle
        self.api_failures: List[Dict[str, str]] = []
        self.failure_codes: List[str] = []
        self.unavailable: Dict[str, str] = {}
        self.system: Dict[str, Any] = {}

    def fail(self, operation: str, kind: str, message: str, code: str) -> None:
        self.api_failures.append({"operation": operation, "type": kind, "message": message})
        self.failure_codes.append(code)
        logger.error("%s failed: %s", operation, kind)

    def _request(self, path: str, params: Optional[Dict[str, Any]]) -> Any:
        """The response, or the RequestException that outlasted the retries."""
        for attempt in range(MAX_RETRIES + 1):
            wait = 2 ** attempt
            try:
                response = self.session.get(f"{self.api}{path}", params=params, timeout=TIMEOUT, allow_redirects=False,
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

    def _read(self, operation: str, path: str, params: Optional[Dict[str, Any]], needs: str,
              optional: bool) -> Optional[Tuple[Any, Any]]:
        """(body, headers), or None. `needs` is the robot permission, named when Harbor refuses."""
        response = self._request(path, params)
        if isinstance(response, Exception):
            # The type only: requests' text repeats the URL.
            return self.fail(operation, type(response).__name__, "no answer from Harbor; check the address, the network and "
                             "the certificate authority", "target_unreachable")
        status = response.status_code
        if status == 200:
            if not response.content:
                return {}, response.headers  # a schedule that was never set
            try:
                return response.json(), response.headers
            except ValueError:
                return self.fail(operation, "ValueError", "the answer was not JSON; check the base URL", "partial_failure")
        if status == 401:
            detail = "Harbor refused the account: the name or secret is wrong, or it is expired or disabled"
        elif status == 403:
            detail = f"the account needs the permission {needs}" if needs else "the account may not read this"
        elif 300 <= status < 400:
            detail = "Harbor answered with a redirect, which is not followed; use the final address as the base URL"
        else:
            detail = _error_text(response)
        if optional and status in (403, 404):
            self.unavailable[operation] = f"HTTP {status}: {detail}"
            return None
        return self.fail(operation, f"HTTP {status}", detail, CODES.get(status, "partial_failure"))

    def get(self, operation: str, path: str, params: Optional[Dict[str, Any]] = None, needs: str = "",
            optional: bool = False, field: Optional[str] = None) -> Optional[Dict[str, Any]]:
        """The JSON object, or None. An answer without `field` is a failure, never an empty value."""
        answer = self._read(operation, path, params, needs, optional)
        if answer is None:
            return None
        body = answer[0]
        if not isinstance(body, dict) or (field and field not in body):
            return self.fail(operation, "ValueError", f"the answer has no {field}" if field else "the answer was not a JSON object",
                             "partial_failure")
        return body

    def get_all(self, operation: str, path: str, item_id: str, params: Optional[Dict[str, Any]] = None, needs: str = "",
                optional: bool = False) -> Optional[List[Dict[str, Any]]]:
        """Every item of a paged list, or None. Harbor's own total must match the distinct items read."""
        items: Dict[Any, Dict[str, Any]] = {}
        page = 1
        while True:
            answer = self._read(operation, path, {**(params or {}), "page": page, "page_size": PAGE}, needs, optional)
            if answer is None:
                return None
            batch, total = answer[0], _total(answer[1])
            if not isinstance(batch, list) or total is None or any(item_id not in i for i in batch):
                return self.fail(operation, "ValueError", f"the answer is not a list with a total and a {item_id} for each item",
                                 "partial_failure")
            items.update({i[item_id]: i for i in batch})
            if not batch or page * PAGE >= total:
                break
            page += 1
        if len(items) != total:
            return self.fail(operation, "Incomplete", f"read {len(items)} of the {total} Harbor reports; the list may have "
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


def _total(headers: Any) -> Optional[int]:
    raw = headers.get("X-Total-Count") or ""
    return int(raw) if raw.isdigit() else None


def _error_text(response: Any) -> str:
    try:
        text = "; ".join(e.get("message", "") for e in response.json().get("errors", []))
    except (ValueError, AttributeError):
        text = ""
    return (text or "no error message; check the base URL")[:300]


def accepted_address() -> Optional[str]:
    """HARBOR_URL, or None if it is refused: then it can hold a password, so the evidence must not show it. Any @ is refused,
    because urlsplit does not find a password with a / or # in it."""
    address = (os.environ.get("HARBOR_URL") or "").strip()
    try:
        url = urlsplit(address)
    except ValueError:
        return None
    good = url.scheme in ("http", "https") and url.hostname and not set(address) & set("@?#")
    return address.rstrip("/") if good else None


def connect() -> HarborClient:
    """A client for a Harbor that accepts the account; raises HarborError otherwise."""
    missing = [n for n in ("HARBOR_URL", "HARBOR_USERNAME", "HARBOR_SECRET") if not (os.environ.get(n) or "").strip()]
    if missing:
        raise HarborError("start", f"missing setting: {', '.join(missing)}", "bad_config")
    address = accepted_address()
    if address is None:
        raise HarborError("start", "HARBOR_URL must be an http(s) address with no sign-in or query in it", "bad_config")
    ca_bundle = (os.environ.get("HARBOR_CA_BUNDLE") or "").strip() or None
    if ca_bundle and not os.path.isfile(ca_bundle):
        raise HarborError("start", "HARBOR_CA_BUNDLE is not a file", "bad_config")
    client = HarborClient(address, os.environ["HARBOR_USERNAME"].strip(), os.environ["HARBOR_SECRET"].strip(), ca_bundle)

    # Harbor answers a wrong secret as an anonymous visitor on some paths, with 200 and only the public projects.
    # /statistics is open to every account and to no visitor.
    if client.get("check the account", "/statistics", field="total_project_count") is None:
        raise _first_failure(client)
    system = client.get("read the system information", "/systeminfo", field="harbor_version")
    if system is None:
        raise _first_failure(client)
    client.system = system
    return client


def _first_failure(client: HarborClient) -> HarborError:
    first = client.api_failures[0]
    return HarborError(first["operation"], f"{first['type']}: {first['message']}", client.failure_codes[0])


NO_PROJECTS: Dict[str, Any] = {"projects_visible": None, "project_list_complete": None, "projects_hidden": None}


def list_projects(client: HarborClient) -> Tuple[Optional[List[Dict[str, Any]]], Dict[str, Any]]:
    """Every project the account sees, and whether that is every project in Harbor.

    Harbor leaves projects out of the list without saying so. The quota list is not cut to what the account may see, and
    each quota names its project. A project made while quotas were off has none, so the two lists are compared by project."""
    projects = client.get_all("list projects", "/projects", "project_id", needs="Project: List")
    if projects is None:
        return None, dict(NO_PROJECTS)
    if any("public" not in (p.get("metadata") or {}) for p in projects):
        return client.fail("list projects", "ValueError", "a project has no public setting", "partial_failure"), dict(NO_PROJECTS)
    what = "check that no project is missing"
    quotas = client.get_all(what, "/quotas", "id", {"reference": "project"}, "Quota: List", optional=True)
    complete: Optional[bool] = None
    hidden: Optional[int] = None
    if quotas is not None:
        seen, with_quota = {p["project_id"] for p in projects}, {(q.get("ref") or {}).get("id") for q in quotas}
        if with_quota and None not in with_quota and seen <= with_quota:
            hidden = len(with_quota - seen)
            complete = hidden == 0
        else:
            client.unavailable[what] = "there is no quota, a project has none, or a quota has no project, so other projects can be hidden"
            complete = False if with_quota - seen - {None} else None
    return projects, {"projects_visible": len(projects), "project_list_complete": complete, "projects_hidden": hidden}


def scheduler_paused(client: HarborClient) -> Optional[bool]:
    """True when an administrator paused the scheduler. Schedules then stay in place, but nothing starts."""
    answer = client.get("read whether the scheduler is paused", "/schedules/all/paused", optional=True, field="paused")
    return None if answer is None else answer["paused"] is True


def runs_on_schedule(schedule: Optional[Dict[str, Any]], paused: Optional[bool]) -> Optional[bool]:
    """Whether something with this schedule starts by itself; None when the scheduler's state is not known."""
    if not (schedule or {}).get("cron"):
        return False
    return None if paused is None else not paused


def evidence(client: HarborClient, summary: Dict[str, Any], results: Dict[str, Any], limits: str) -> Dict[str, Any]:
    failures = client.api_failures
    result: Dict[str, Any] = {
        "status": "partial_failure" if failures else "success",
        "metadata": {**_metadata(), "harbor_version": client.system.get("harbor_version"), "limits": limits,
                     "unavailable": client.unavailable, "partial_failure": bool(failures), "api_failures": failures},
        "summary": summary, "results": results,
    }
    if failures:
        result["error_code"] = client.failure_codes[0]
        result["message"] = f"Could not {failures[0]['operation']}: {failures[0]['type']}: {failures[0]['message']}"
    return result


def collect_with(read: Callable[[], Dict[str, Any]], empty_summary: Dict[str, Any]) -> Dict[str, Any]:
    """read()'s evidence; when nothing can be read, every summary field null and the reason."""
    try:
        return read()
    except HarborError as exc:
        return {
            "status": "error", "error_code": exc.code, "message": f"Could not {exc.operation}: {exc}",
            "metadata": {**_metadata(), "partial_failure": True,
                         "api_failures": [{"operation": exc.operation, "type": type(exc).__name__, "message": str(exc)}]},
            "summary": empty_summary, "results": {},
        }


def _metadata() -> Dict[str, Any]:
    return {"base_url": accepted_address(),
            "retrieved_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
