"""Read-only Argo CD REST client shared by the argocd fetchers. Only GET is exposed.

A failed read is recorded in `api_failures` and returns None, so the fields that depend on it are null and the run
exits non-zero. Argo CD leaves out of a list whatever the account may not see and says nothing, so list completeness is
checked separately: see `applications` and `projects`.
"""

import logging
import os
import re
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import quote, urlsplit

import requests
from fetcher_status import error_text

RETRY_STATUS = frozenset({429, 500, 502, 503, 504})
MAX_RETRIES = 3
TIMEOUT = (10, 60)
CODES = {401: "auth_failed", 403: "not_authorized", 429: "rate_limited"}
# The controller refreshes its application count every 10 seconds.
RECOUNT_WAIT = 15
LOCAL_CLUSTER = "https://kubernetes.default.svc"
REFS_OPERATION = "list repository branches and tags"

logger = logging.getLogger("argocd_client")


class ConfigError(ValueError):
    """A setting is missing or malformed. The message never holds the value."""


class _Bearer(requests.auth.AuthBase):
    """As `auth`, so that a ~/.netrc entry for the host cannot replace the token."""

    def __init__(self, token: str):
        self._token = token

    def __call__(self, request):
        request.headers["Authorization"] = f"Bearer {self._token}"
        return request


def clean_url(url: Optional[str]) -> Optional[str]:
    """The URL without user, password or query string. A password can hold a plain "/", so everything up to the last "@" goes."""
    return re.sub(r"(://).*@", r"\1", url).split("?", 1)[0] if url else url


def glob_match(pattern: Optional[str], text: str, separator: str = "") -> bool:
    """Argo CD's glob match: `*` stops at the separator, `**` does not, and a pattern that is not valid matches nothing."""
    one = f"[^{separator}]" if separator else "."
    out, depth, i = "", 0, 0
    pattern = pattern or ""
    while i < len(pattern):
        c = pattern[i]
        end = pattern.find("]", i + 2)
        if pattern.startswith("**", i):
            out, i = out + ".*", i + 1
        elif c in "*?":
            out += one + ("*" if c == "*" else "")
        elif c == "[" and end > 0:
            inside = pattern[i + 1:end]
            out += f"[^{inside[1:]}]" if inside[0] == "!" else f"[{inside}]"
            i = end
        elif c == "{":
            out, depth = out + "(?:", depth + 1
        elif c == "}" and depth:
            out, depth = out + ")", depth - 1
        elif c == "," and depth:
            out += "|"
        else:
            i += c == "\\"
            out += re.escape(pattern[i:i + 1])
        i += 1
    try:
        return re.fullmatch(out, text, re.DOTALL) is not None
    except re.error:
        return False


def utc(epoch: Any) -> Optional[str]:
    """An epoch as ISO 8601; None for the missing or zero value Argo CD uses for no expiry."""
    return datetime.fromtimestamp(int(epoch), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if int(epoch or 0) else None


def parse_time(value: Optional[str]) -> Optional[datetime]:
    return datetime.fromisoformat(value.replace("Z", "+00:00")) if value else None


def positive_int(env: str) -> Optional[int]:
    raw = (os.environ.get(env) or "").strip()
    if not raw:
        return None
    if not raw.isdigit() or int(raw) == 0:
        raise ConfigError(f"{env} must be a whole number above 0")
    return int(raw)


def nulls(summary: Dict[str, Any]) -> Dict[str, Any]:
    return dict.fromkeys(summary)


def sources_of(holder: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The sources of an application spec, history entry or sync operation: `sources` when it is multi-source, else
    `source`. A source hydrator deploys the branch it writes to, from a dry source."""
    if holder.get("sources"):
        return holder["sources"]
    if (holder.get("source") or {}).get("repoURL"):
        return [holder["source"]]
    hydrator = holder.get("sourceHydrator") or {}
    dry, synced = hydrator.get("drySource") or {}, hydrator.get("syncSource") or {}
    if dry.get("repoURL"):
        return [dry, {"repoURL": dry["repoURL"], "path": synced.get("path"), "targetRevision": synced.get("targetBranch")}]
    return []


class ArgoClient:
    def __init__(self, base_url: str, token: str, ca_bundle: Optional[str] = None, session: Any = None):
        self.base_url = base_url.rstrip("/")
        self.session = session or requests.Session()
        self.session.auth = _Bearer(token)
        self.verify = ca_bundle or True
        self.api_failures: List[Dict[str, str]] = []
        self.failure_codes: List[str] = []
        self.visibility: Dict[str, Any] = {}
        self.projects_by_name: Dict[str, Dict[str, Any]] = {}
        self._stopped = False
        self._refs: Dict[str, Optional[Dict[str, List[str]]]] = {}

    @classmethod
    def from_env(cls) -> "ArgoClient":
        missing = [n for n in ("ARGOCD_BASE_URL", "ARGOCD_TOKEN") if not os.environ.get(n)]
        if missing:
            raise ConfigError(f"Missing required setting: {', '.join(missing)}")
        url, bundle = os.environ["ARGOCD_BASE_URL"].strip(), os.environ.get("ARGOCD_CA_BUNDLE")
        parts = urlsplit(url)
        # urlsplit does not find a password with a / or # in it, so any @ or # is refused.
        if parts.scheme not in ("https", "http") or not parts.hostname or set(url) & set("@?#"):
            raise ConfigError("ARGOCD_BASE_URL must be an address such as https://argocd.example.com, without a user or query")
        if bundle and not os.path.isfile(bundle):
            raise ConfigError("ARGOCD_CA_BUNDLE is not a file")
        return cls(url, os.environ["ARGOCD_TOKEN"].strip(), bundle)

    def fail(self, operation: str, kind: str, message: str, code: str = "partial_failure") -> None:
        self.api_failures.append({"operation": operation, "type": kind, "message": message})
        self.failure_codes.append(code)
        logger.error("%s failed: %s", operation, kind)

    def _send(self, operation: str, path: str, tolerate: tuple = (), auth: Any = None) -> Optional[requests.Response]:
        """The response, after retries, or None and a recorded failure when the server cannot be reached."""
        for attempt in range(MAX_RETRIES + 1):
            try:
                # Argo CD refuses requests without a JSON content type.
                response = self.session.get(self.base_url + path, timeout=TIMEOUT, allow_redirects=False, verify=self.verify, auth=auth,
                                            headers={"Content-Type": "application/json", "Accept": "application/json"})
            except requests.RequestException as exc:
                if attempt == MAX_RETRIES or isinstance(exc, requests.exceptions.SSLError):
                    self._stopped = True
                    return self.fail(operation, type(exc).__name__, error_text(exc)[:300], "target_unreachable")
            else:
                if response.status_code in tolerate or response.status_code not in RETRY_STATUS or attempt == MAX_RETRIES:
                    break
            time.sleep(2 ** attempt)
        return response

    def sign_in_required(self) -> Optional[bool]:
        """Whether Argo CD refuses a request without a token. Call it first: Argo CD can answer a token with a session cookie."""
        operation = "read accounts without a token"
        # A callable that adds nothing keeps out both the session's token and a ~/.netrc entry.
        response = self._send(operation, "/api/v1/account", auth=lambda request: request)
        if response is None:
            return None
        if response.status_code in (200, 401):
            return response.status_code == 401
        return self.fail(operation, f"HTTP {response.status_code}", f"Argo CD answered {response.status_code}, which does not show "
                         "whether sign-in is required")

    def get(self, operation: str, path: str, permission: str = "", tolerate: tuple = ()) -> Any:
        """The JSON object at `path`, or None and a recorded failure. A status in `tolerate` answers {} instead. After a
        refused token or an unreachable server every later call would fail the same way, so none is sent."""
        response = None if self._stopped else self._send(operation, path, tolerate)
        if response is None:
            return None
        status = response.status_code
        if status in tolerate:
            return {}
        if status != 200:
            message = {401: "Argo CD refused the token: it is wrong, expired or revoked",
                       403: f"the account needs {permission}"}.get(status, f"Argo CD answered {status}")
            if 300 <= status < 400:
                message = "Argo CD answered with a redirect, which is not followed; check the base URL"
            self._stopped = status == 401
            return self.fail(operation, f"HTTP {status}", message, CODES.get(status, "partial_failure"))
        try:
            body = response.json()
        except ValueError:
            body = None
        if not isinstance(body, dict):
            return self.fail(operation, "ValueError", "the answer was not a JSON object; check the base URL")
        return body

    def items(self, operation: str, path: str, permission: str) -> Optional[List[Dict[str, Any]]]:
        body = self.get(operation, path, permission)
        if body is None:
            return None
        # An empty list is `"items": null`; an answer with neither items nor list metadata is something else.
        if not isinstance(body.get("items"), list) and not ("metadata" in body and body.get("items") is None):
            return self.fail(operation, "ValueError", "the answer had no list of items; check the base URL")
        return body.get("items") or []

    def may_get(self, resource: str, scope: str = "*") -> Optional[bool]:
        """Whether the account may read every object of the resource. False is a recorded failure, because the list then
        comes back shorter without an error."""
        body = self.get(f"permission check for {resource}", f"/api/v1/account/can-i/{resource}/get/{scope}")
        if body is None:
            return None
        if body.get("value") != "yes":
            self.fail(f"list {resource}", "NotAuthorized", f"the account needs {resource}, get on every object ({scope}); "
                      "without it the list leaves some out", "not_authorized")
            return False
        return True

    def projects(self) -> Optional[List[Dict[str, Any]]]:
        """Every project, or None when the account may not see them all."""
        allowed = self.may_get("projects")
        return self.items("list projects", "/api/v1/projects", "projects, get") if allowed else None

    def global_projects(self, name: str) -> Optional[List[Dict[str, Any]]]:
        """The global projects whose restrictions and sync windows this project inherits."""
        body = self.get(f"read global projects of {name}", f"/api/v1/projects/{quote(name, safe='')}/globalprojects", "projects, get")
        return None if body is None else body.get("items") or []

    def applications(self) -> Optional[List[Dict[str, Any]]]:
        """Every application, or None when some are hidden.

        Two checks: the account may get applications in every project, and no cluster has more applications by the
        controller's own count than the list shows. The second catches deny rules, which the first cannot see. Argo CD drops
        the count 10 minutes after the controller's last report and then shows 0, so a missing count is a failure."""
        if not (self.may_get("applications", "*/*") and self.may_get("clusters")):
            return None
        for recount in (False, True):
            apps = self.items("list applications", "/api/v1/applications", "applications, get")
            projects = self.projects()
            clusters = self.items("list clusters", "/api/v1/clusters", "clusters, get")
            if apps is None or projects is None or clusters is None:
                return None
            self.projects_by_name = {p["metadata"]["name"]: p for p in projects}
            uncounted = [c.get("name") or c.get("server") for c in clusters if not self._counted(c)]
            short = self._short_clusters(apps, clusters)
            if not short and not uncounted:
                return apps
            if not recount:
                time.sleep(RECOUNT_WAIT)
        if uncounted:
            self.visibility["applications_counted_by_controller"] = None
            return self.fail("list applications", "NoControllerCount", "the application controller has not reported on "
                             + ", ".join(uncounted) + " in the last 10 minutes, so the list cannot be checked and the statuses can be "
                             "old. Look if the controller runs, and if the cluster has the skip-reconcile annotation")
        self.fail("list applications", "IncompleteList", "Argo CD manages more applications than this account can see: "
                  + ", ".join(f"{s['cluster']} has {s['counted']}, the list shows {s['listed']}" for s in short)
                  + ". Look for a deny rule in the RBAC policy", "not_authorized")
        return None

    @staticmethod
    def _counted(cluster: Dict[str, Any]) -> bool:
        """Whether the cluster's info comes from the controller. The API server makes up its own, without a count or a sync
        time, when someone changes the cluster, and for the local cluster when the controller's report is gone. That last one can
        also say Failed, with 0 applications."""
        info = cluster.get("info") or {}
        state = info.get("connectionState") or {}
        synced = (info.get("cacheInfo") or {}).get("lastCacheSyncTime")
        if state.get("status") == "Failed" and cluster.get("server") == LOCAL_CLUSTER:
            return bool(info.get("applicationsCount"))
        return bool(state.get("attemptedAt")) and (state.get("status") != "Successful" or bool(synced))

    def _short_clusters(self, apps, clusters) -> List[Dict[str, Any]]:
        by_name = {c.get("name"): c.get("server") for c in clusters}
        listed: Dict[Optional[str], int] = {}
        for app in apps:
            # The controller does not count an application whose project does not exist.
            if (app["spec"].get("project") or "default") in self.projects_by_name:
                target = app["spec"].get("destination") or {}
                # The controller counts https://host/ under https://host.
                server = (target.get("server") or "").rstrip("/") or by_name.get(target.get("name"))
                listed[server] = listed.get(server, 0) + 1
        counts = [{"cluster": c.get("name") or c.get("server"), "counted": int((c.get("info") or {}).get("applicationsCount") or 0),
                   "listed": listed.get(c.get("server"), 0)} for c in clusters]
        self.visibility = {"applications_listed": len(apps), "applications_counted_by_controller": sum(c["counted"] for c in counts)}
        return [c for c in counts if c["counted"] > c["listed"]]

    def refs(self, repo_url: str) -> Optional[Dict[str, List[str]]]:
        """Branch and tag names of a Git repository, or None when Argo CD cannot list them (it answers 404 or 500 for a
        repository it cannot reach). A URL that holds a password is not sent, because it would land in access logs."""
        if repo_url not in self._refs:
            body = None
            if clean_url(repo_url) == repo_url:
                body = self.get(REFS_OPERATION, f"/api/v1/repositories/{quote(repo_url, safe='')}/refs",
                                "repositories, get", tolerate=(404, 500))
            self._refs[repo_url] = {k: body.get(k) or [] for k in ("branches", "tags")} if body else None
        return self._refs[repo_url]

    def result(self, evidence: Dict[str, Any]) -> Dict[str, Any]:
        version = None if self._stopped else (self.get("read version", "/api/version") or {}).get("Version")
        failed = bool(self.api_failures)
        out = {"status": "partial_failure" if failed else "success",
               "metadata": {"base_url": self.base_url, "argocd_version": version, "retrieved_at": utc(time.time()),
                            "partial_failure": failed, "api_failures": self.api_failures, **self.visibility}, **evidence}
        if failed:
            first = self.api_failures[0]
            out["error_code"], out["message"] = self.failure_codes[0], f"Argo CD, {first['operation']}: {first['message']}"
        return out


def collect_with(build: Callable[[ArgoClient], Dict[str, Any]]) -> Dict[str, Any]:
    """The result of `build` with its failures, or the bad setting that stopped it."""
    try:
        client = ArgoClient.from_env()
        return client.result(build(client))
    except ConfigError as exc:
        return {"status": "error", "error_code": "bad_config", "message": str(exc),
                "metadata": {"partial_failure": True, "api_failures": [
                    {"operation": "read settings", "type": "ConfigError", "message": str(exc)}]},
                "results": None, "summary": None}
