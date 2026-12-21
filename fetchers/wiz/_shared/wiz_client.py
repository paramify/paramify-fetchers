#!/usr/bin/env python3
"""
Shared Wiz GraphQL client for the wiz fetcher category.

Wiz exposes one GraphQL endpoint per tenant (``https://api.<dc>.app.wiz.us/graphql``
for Wiz for Government, ``https://api.<dc>.app.wiz.io/graphql`` for commercial).
Authentication is an OAuth2 client_credentials exchange with a Wiz service
account. Every fetcher here needs the same exchange, the same cursor paging and
the same failure handling, so it lives in this module.

What was verified against a live Wiz for Gov tenant (2026-09-22, read-only
service account) and what was not:

  verified   auth URL https://auth.app.wiz.us/oauth/token, audience "wiz-api",
             token lifetime 900 s (NOT the 24 h that public docs describe),
             root queries issuesV2 / vulnerabilityFindings / cloudAccounts /
             connectors / configurationFindings exist, and the node fields the
             fetchers select on issuesV2, vulnerabilityFindings and cloudAccounts.
  not yet    the exact filter input fields; filters used here are the ones
             public integrations (Elastic, XSOAR, Cribl) send, and each fetcher
             keeps them minimal so a wrong guess fails loudly, not silently.

Read-only by construction: ``graphql()`` only ever sends GraphQL *queries*. It
refuses to send a document that contains a mutation (see ``_assert_read_only``),
so a fetcher bug cannot change anything in the tenant even if the service
account were over-scoped.

One narrow exception, for Wiz Integration Network (WIN) certification: an
integration must create and rerun its own reports instead of asking the
customer to. ``report_mutation()`` sends one of the documents in
``REPORT_MUTATIONS`` and nothing else. The documents live in this module, so a
fetcher can pick one by name but cannot write a mutation of its own, and no
other object in the tenant can be changed through this client.

Collection-failure convention (same as crowdstrike/_shared/falcon_client.py):
a failed call appends to ``api_failures`` and returns None rather than raising,
so one bad query does not lose evidence already collected. Any entry in
``api_failures`` makes the fetcher exit non-zero. Authentication failure is the
one exception: nothing can proceed without a token, so it raises.

Two rules carried over from the crowdstrike category because they are
load-bearing:

- **No fetcher decides pass or fail.** Summaries report what Wiz shows and name
  what a reviewer should look at. The verdict is Paramify's, downstream.
- **An empty result and a broken collection must never look alike.** ``status``
  is ``success`` or ``partial_or_empty`` (both exit 0). A fault is
  ``api_failures`` being non-empty, which exits non-zero.
"""

import json
import logging
import math
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlparse

import requests
from dotenv import load_dotenv

# Re-export the one report_failure implementation (docs/fetcher_contract_guide.md, step 6).
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "_lib"))
from fetcher_status import report_failure  # noqa: E402,F401

logger = logging.getLogger("wiz._shared")

# Wiz for Government is the FedRAMP offering, so it is the default. Commercial
# tenants must set WIZ_AUTH_URL explicitly; guessing commercial for a FedRAMP
# customer would send the credential to the wrong authority.
DEFAULT_AUTH_URL = "https://auth.app.wiz.us/oauth/token"
KNOWN_AUTH_URLS = {
    "https://auth.app.wiz.us/oauth/token": "gov",
    "https://auth.app.wiz.io/oauth/token": "commercial",
    "https://auth.wiz.io/oauth/token": "commercial-legacy",
    "https://auth.gov.wiz.io/oauth/token": "commercial-govcloud",
}
DEFAULT_AUDIENCE = "wiz-api"
# Wiz Integration Network (WIN) certification requires every request to carry a
# User-Agent of the form WIN-<partner-name>-<integration-name>/<version>. Wiz
# attributes traffic by it, and requests without the WIN- prefix may be blocked.
# Bump the version when the Wiz queries change (a change needs recertification).
USER_AGENT = "WIN-Paramify-Fetchers/1.0"

# Wiz's gateway cuts a request at ~120 s; stay under it so the timeout is ours.
DEFAULT_TIMEOUT = 115
# Public guidance is "no more than 3 requests per second" per tenant, and the
# tenant's other integrations share that budget. One request per second keeps
# a fetcher well clear of it; override with WIZ_MIN_REQUEST_INTERVAL.
DEFAULT_MIN_INTERVAL = 1.0
# Wiz's maximum page size is 500; 100 keeps heavy nested queries under the
# gateway timeout.
DEFAULT_PAGE_SIZE = 100

RETRY_STATUS = {429, 500, 502, 503, 504}
MAX_RETRIES = 4
BACKOFF_BASE_SECONDS = 2
MAX_BACKOFF_SECONDS = 60
MAX_PAGES = 2000
MIN_PAGE_SIZE = 10
# WIN certification: cursor pagination with a page size of at least 100. A
# fetcher that is part of the certified integration passes this to paginate()
# as min_page_size, so a failing page is never retried below it.
WIN_MIN_PAGE_SIZE = 100

# The only mutations this client can send (see the module docstring). Each
# needs the create:reports scope. Neither is retried after a network or server
# error: the client cannot know whether Wiz acted on it, and a repeated
# CreateReport would leave a duplicate report in the customer's tenant.
REPORT_MUTATIONS: Dict[str, str] = {
    "CreateReport": (
        "mutation CreateReport($input: CreateReportInput!) {\n"
        "  createReport(input: $input) { report { id } }\n"
        "}"
    ),
    "RerunReport": (
        "mutation RerunReport($reportId: ID!) {\n"
        "  rerunReport(input: { id: $reportId }) { report { id } }\n"
        "}"
    ),
}

def _is_transient(errors: List[Any]) -> bool:
    text = " ".join(str((e or {}).get("message", e)) for e in errors).lower()
    return "internal error" in text or "timeout" in text or "temporarily unavailable" in text


_NAME = re.compile(r"[_A-Za-z][_0-9A-Za-z]*")
_FORBIDDEN_OPERATIONS = {"mutation", "subscription"}

# Hosts a Wiz credential may be sent to. Anything else needs
# WIZ_ALLOW_CUSTOM_ENDPOINTS=true (test doubles, proxies), and even then https.
_WIZ_API_HOST = re.compile(r"^api\.[a-z0-9-]+\.app\.wiz\.(us|io)$")


def operation_keywords(document: str) -> List[str]:
    """
    Names that appear at the top level of a GraphQL document (outside every
    selection set and argument list), with comments and strings removed.
    That is where "query" / "mutation" / "subscription" / "fragment" live, so a
    field that happens to be called ``subscription`` is not mistaken for one.
    Commas and a byte-order mark are insignificant in GraphQL and are ignored
    here the same way.

    One left-to-right pass, so a quote inside a comment, or a ``#`` inside a
    string, cannot hide the text after it.
    """
    names: List[str] = []
    braces = parens = 0
    i, n = 0, len(document)
    while i < n:
        ch = document[i]
        if ch == "#":  # comment: to end of line
            while i < n and document[i] not in "\r\n":
                i += 1
            continue
        if document.startswith('"""', i):  # block string
            end = document.find('"""', i + 3)
            i = n if end < 0 else end + 3
            continue
        if ch == '"':  # string, with escapes
            i += 1
            while i < n and document[i] != '"':
                i += 2 if document[i] == "\\" else 1
            i += 1
            continue
        if ch == "{":
            braces += 1
        elif ch == "}":
            braces -= 1
        elif ch == "(":
            parens += 1
        elif ch == ")":
            parens -= 1
        elif braces == 0 and parens == 0:
            m = _NAME.match(document, i)
            if m:
                names.append(m.group(0))
                i = m.end()
                continue
        i += 1
    return names


def check_endpoint(url: str, setting: str, allowed_exact: Optional[Dict[str, str]] = None) -> None:
    """
    Refuse to send a Wiz credential anywhere but Wiz. The client secret goes to
    the auth URL and the bearer token to the API URL, so a mistyped or
    tampered value in a manifest must stop the run, not leak the credential.
    """
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise WizConfigError(f"{setting} must use https://")
    if parsed.username or parsed.password or "@" in parsed.netloc:
        raise WizConfigError(f"{setting} must not contain a user name or password")
    if os.environ.get("WIZ_ALLOW_CUSTOM_ENDPOINTS", "").strip().lower() in {"true", "1", "yes"}:
        return
    host = (parsed.hostname or "").lower()
    if allowed_exact is not None:
        if url not in allowed_exact:
            raise WizConfigError(
                f"{setting} is not a known Wiz token endpoint (expected one of: {', '.join(sorted(allowed_exact))}). "
                "Set WIZ_ALLOW_CUSTOM_ENDPOINTS=true only for a trusted test double.")
    elif not _WIZ_API_HOST.match(host) or parsed.port not in (None, 443):
        raise WizConfigError(
            f"{setting} host must look like api.<data-center>.app.wiz.us or api.<data-center>.app.wiz.io. "
            "Set WIZ_ALLOW_CUSTOM_ENDPOINTS=true only for a trusted test double.")


class WizAuthError(RuntimeError):
    """The OAuth2 exchange failed. Fatal: nothing can proceed."""


class WizConfigError(RuntimeError):
    """A required setting is missing or malformed."""


def current_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_ts(value: Any) -> Optional[datetime]:
    """Wiz emits RFC3339 with a trailing Z; datetime wants +00:00."""
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def age_days(value: Any, now: Optional[datetime] = None) -> Optional[int]:
    ts = parse_ts(value)
    if ts is None:
        return None
    return max(((now or datetime.now(timezone.utc)) - ts).days, 0)


def env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "")
    if not raw.strip():
        return default
    try:
        return int(raw)
    except ValueError:
        raise WizConfigError(f"{name} must be a whole number (got {raw!r})") from None


def env_float(name: str, default: float) -> float:
    raw = os.environ.get(name, "")
    if not raw.strip():
        return default
    try:
        return float(raw)
    except ValueError:
        raise WizConfigError(f"{name} must be a number (got {raw!r})") from None


def env_list(name: str, default: List[str]) -> List[str]:
    raw = os.environ.get(name, "")
    if not raw.strip():
        return list(default)
    return [part.strip().upper() for part in raw.split(",") if part.strip()]


def normalize_api_url(value: str) -> str:
    """Accept the Tenant Info value with or without the /graphql suffix."""
    url = value.strip().rstrip("/")
    if not url:
        raise WizConfigError("WIZ_API_ENDPOINT_URL is empty")
    if not url.startswith("https://"):
        raise WizConfigError("WIZ_API_ENDPOINT_URL must start with https://")
    if not url.endswith("/graphql"):
        url += "/graphql"
    return url


def tenant_environment(api_url: str) -> str:
    """gov / commercial, from the endpoint host. 'unknown' for a test double."""
    host = urlparse(api_url).hostname or ""
    if host.endswith(".wiz.us"):
        return "gov"
    if host.endswith(".wiz.io"):
        return "commercial"
    return "unknown"


def data_center(api_url: str) -> Optional[str]:
    """'us2' from https://api.us2.app.wiz.us/graphql."""
    host = urlparse(api_url).hostname or ""
    m = re.match(r"^api\.([a-z0-9-]+)\.", host)
    return m.group(1) if m else None


class WizClient:
    """Minimal read-only Wiz GraphQL client with failure tracking and throttling."""

    def __init__(
        self,
        api_url: str,
        auth_url: str,
        client_id: str,
        client_secret: str,
        audience: str = DEFAULT_AUDIENCE,
        timeout: int = DEFAULT_TIMEOUT,
        min_interval: float = DEFAULT_MIN_INTERVAL,
        page_size: int = DEFAULT_PAGE_SIZE,
    ) -> None:
        self.api_url = normalize_api_url(api_url)
        self.auth_url = auth_url.strip()
        check_endpoint(self.api_url, "WIZ_API_ENDPOINT_URL")
        check_endpoint(self.auth_url, "WIZ_AUTH_URL", allowed_exact=KNOWN_AUTH_URLS)
        self.audience = audience
        self.timeout = timeout
        self.min_interval = max(min_interval, 0.0)
        self.page_size = max(1, min(page_size, 500))
        self._client_id = client_id
        self._client_secret = client_secret
        self._token: Optional[str] = None
        self._token_expires_at = 0.0
        self._last_request_at = 0.0
        self.api_failures: List[Dict[str, Any]] = []
        self.fallback_pages = 0
        self.request_count = 0
        self.token_lifetime_seconds: Optional[int] = None

        env = KNOWN_AUTH_URLS.get(self.auth_url)
        api_env = tenant_environment(self.api_url)
        if env == "gov" and api_env == "commercial" or env and env.startswith("commercial") and api_env == "gov":
            logger.warning(
                "Auth URL (%s) and API endpoint (%s) point at different Wiz environments; "
                "authentication will likely fail", self.auth_url, self.api_url,
            )

    # --- auth -------------------------------------------------------------

    def authenticate(self) -> None:
        try:
            response = requests.post(
                self.auth_url,
                data={
                    "grant_type": "client_credentials",
                    "client_id": self._client_id,
                    "client_secret": self._client_secret,
                    "audience": self.audience,
                },
                headers={"Content-Type": "application/x-www-form-urlencoded", "User-Agent": USER_AGENT},
                timeout=30,
                # A redirect would re-send the form body, secret included, to
                # whatever host the Location header names.
                allow_redirects=False,
            )
        except requests.exceptions.RequestException as e:
            raise WizAuthError(f"token request to {self.auth_url} failed: {type(e).__name__}") from e

        if response.status_code != 200:
            raise WizAuthError(
                f"token request to {self.auth_url} returned HTTP {response.status_code}"
                f"{self._auth_error_detail(response)}; "
                "check WIZ_CLIENT_ID / WIZ_CLIENT_SECRET and that WIZ_AUTH_URL matches the tenant"
            )
        try:
            payload = response.json()
        except ValueError as e:
            raise WizAuthError(f"token response from {self.auth_url} was not JSON") from e

        token = payload.get("access_token")
        if not isinstance(token, str) or not token.strip():
            raise WizAuthError(f"token response from {self.auth_url} contained no access_token")
        token = token.strip()
        if any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in token):
            # requests would quote the whole header, token included, in its error.
            raise WizAuthError(f"token response from {self.auth_url} contained a malformed access_token")

        # Our gov tenant issues 900 s tokens. Renew a minute early so a long
        # paginated pull never sends an expired token mid-walk.
        expires_in = int(payload.get("expires_in") or 900)
        self.token_lifetime_seconds = expires_in
        self._token = token
        self._token_expires_at = time.monotonic() + max(expires_in - 60, 30)
        logger.info("Authenticated to %s (token valid %ss)", self.auth_url, expires_in)

    def _auth_error_detail(self, response: Any) -> str:
        """
        Wiz's own words for a refused token request, e.g. `` (Wiz said:
        access_denied: Unauthorized)``. WIN certification asks that the error
        Wiz returned is shown to the person setting the integration up.

        Only the two standard OAuth2 error fields are read, never the body
        verbatim: some identity providers reflect the request, and the request
        holds the client secret. A value that contains the secret is dropped.
        """
        try:
            payload = response.json()
        except ValueError:
            return ""
        if not isinstance(payload, dict):
            return ""
        parts = []
        for key in ("error", "error_description"):
            value = payload.get(key)
            if not isinstance(value, str):
                continue
            text = " ".join("".join(c for c in value if c.isprintable()).split())[:200]
            if text and self._client_secret not in text:
                parts.append(text)
        return f" (Wiz said: {': '.join(parts)})" if parts else ""

    def _headers(self) -> Dict[str, str]:
        if self._token is None or time.monotonic() >= self._token_expires_at:
            self.authenticate()
        return {
            "Authorization": f"Bearer {self._token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        }

    # --- requests ---------------------------------------------------------

    @staticmethod
    def _assert_read_only(query: str) -> None:
        keywords = operation_keywords(query)
        if _FORBIDDEN_OPERATIONS.intersection(k.lower() for k in keywords):
            raise ValueError("wiz_client only sends GraphQL queries; refusing a mutation or subscription")
        if keywords.count("query") > 1:
            raise ValueError("wiz_client sends one operation per request; refusing a multi-operation document")

    def _throttle(self) -> None:
        wait = self.min_interval - (time.monotonic() - self._last_request_at)
        if wait > 0:
            time.sleep(wait)
        self._last_request_at = time.monotonic()

    @staticmethod
    def _retry_delay(response: Any, attempt: int) -> float:
        retry_after = None
        if response is not None:
            retry_after = (getattr(response, "headers", {}) or {}).get("Retry-After")
        if retry_after:
            try:
                delay = float(retry_after)
            except (TypeError, ValueError):
                delay = None
            if delay is not None and math.isfinite(delay):
                return max(0.0, min(delay, MAX_BACKOFF_SECONDS))
        return min(BACKOFF_BASE_SECONDS ** (attempt + 1), MAX_BACKOFF_SECONDS)

    def graphql(self, operation: str, query: str, variables: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
        """
        One GraphQL call. Returns ``data`` or None after recording the failure.

        GraphQL reports most faults as HTTP 200 with ``errors[]`` (a missing
        scope, a bad filter field). Those are recorded as failures even when
        ``data`` came back, because partial data presented as complete is the
        failure this category guards against hardest.
        """
        self._assert_read_only(query)
        return self._execute(operation, query, variables)

    def report_mutation(self, name: str, variables: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Send one of ``REPORT_MUTATIONS`` by name. Returns ``data`` or None after
        recording the failure, like ``graphql()``. Sent once: see the note on
        ``REPORT_MUTATIONS`` for why a failed one is not retried.
        """
        document = REPORT_MUTATIONS.get(name)
        if document is None:
            raise ValueError(f"wiz_client sends only these mutations: {', '.join(sorted(REPORT_MUTATIONS))}")
        return self._execute(name, document, variables, idempotent=False)

    def _execute(self, operation: str, query: str, variables: Optional[Dict[str, Any]] = None,
                 idempotent: bool = True) -> Optional[Dict[str, Any]]:
        """
        The request loop behind ``graphql()`` and ``report_mutation()``.

        ``idempotent=False`` (a mutation) is retried only when Wiz certainly did
        not act on it: a 429, or a 401 answered with a fresh token.
        """
        body = {"query": query, "variables": variables or {}}
        last_response: Any = None
        last_error: Optional[str] = None
        reauthed = False

        for attempt in range(MAX_RETRIES + 1):
            try:
                headers = self._headers()
            except WizAuthError as e:
                # A failed renewal mid-run is one failed call, not a lost run.
                self._record(operation, "AuthError", str(e), None)
                return None
            self._throttle()
            self.request_count += 1
            try:
                response = requests.post(self.api_url, headers=headers, json=body, timeout=self.timeout,
                                         allow_redirects=False)
            except requests.exceptions.RequestException as e:
                # Only the type: some requests errors quote the headers, and so the token.
                last_error, last_response = type(e).__name__, None
                if idempotent and attempt < MAX_RETRIES:
                    time.sleep(self._retry_delay(None, attempt))
                    continue
                break

            if response.status_code == 401 and not reauthed:
                # Token revoked or clock skew: one fresh token, then give up.
                reauthed = True
                self._token = None
                continue

            if (response.status_code in RETRY_STATUS and attempt < MAX_RETRIES
                    and (idempotent or response.status_code == 429)):
                delay = self._retry_delay(response, attempt)
                logger.warning("%s returned HTTP %s; retrying in %.1fs", operation, response.status_code, delay)
                time.sleep(delay)
                continue

            last_response = response
            if response.status_code != 200:
                last_error = f"HTTP {response.status_code}"
                break

            try:
                payload = response.json()
            except ValueError:
                last_error = "response was not JSON"
                break
            if not isinstance(payload, dict):
                last_error = "response was not a JSON object"
                break

            errors = payload.get("errors") or []
            if (errors and payload.get("data") is None and idempotent and attempt < MAX_RETRIES
                    and _is_transient(errors)):
                # Wiz answers some overloaded queries with HTTP 200 and
                # "an internal error has occurred". It is usually transient.
                delay = self._retry_delay(None, attempt)
                logger.warning("%s returned a Wiz internal error; retrying in %.1fs", operation, delay)
                time.sleep(delay)
                continue
            if errors:
                self._record(operation, "GraphQLError", "; ".join(
                    str(e.get("message", e)) for e in errors[:3]), response.status_code,
                    partial=payload.get("data") is not None)
            elif payload.get("data") is None:
                # HTTP 200 with neither data nor errors is not an answer. Returning
                # None unrecorded would read as "no more pages".
                self._record(operation, "EmptyResponse", "HTTP 200 with no data and no errors",
                             response.status_code)
            return payload.get("data")

        self._record(operation, "HTTPError" if last_response is not None else "ConnectionError",
                     last_error or "request failed", getattr(last_response, "status_code", None))
        return None

    def _record(self, operation: str, kind: str, message: str, status_code: Optional[int], partial: bool = False) -> None:
        failure: Dict[str, Any] = {"operation": operation, "type": kind, "message": message[:500]}
        if status_code is not None:
            failure["status_code"] = status_code
        if partial:
            failure["partial"] = True
        self.api_failures.append(failure)
        logger.warning("Wiz %s failed: %s", operation, message[:200])

    # --- pagination -------------------------------------------------------

    def paginate(
        self,
        operation: str,
        query: str,
        root: str,
        variables: Optional[Dict[str, Any]] = None,
        max_records: Optional[int] = None,
        fallback_queries: Optional[List[str]] = None,
        min_page_size: int = MIN_PAGE_SIZE,
    ) -> List[Dict[str, Any]]:
        """
        Walk a Relay connection (``first``/``after`` + ``pageInfo``) and return
        every node. The query must declare ``$first: Int`` and ``$after: String``.

        A cursor that repeats, the page cap, and ``max_records`` are all recorded
        as failures: a truncated list that reports success looks exactly like a
        small healthy estate, which is the most dangerous shape a compliance
        error can take.

        ``fallback_queries`` are lighter versions of ``query`` (same root, fewer
        nested fields). When a page still fails at the smallest page size, each
        fallback is tried for that same page before giving up, and the next
        page goes back to the full query. Pages served by a fallback are
        counted in ``fallback_pages`` so the evidence can say which rows are
        missing detail.

        ``min_page_size`` is the smallest page ever requested: the starting
        size is raised to it, and a failing page is not retried below it. The
        fetchers in the WIN-certified integration pass ``WIN_MIN_PAGE_SIZE``.
        """
        nodes: List[Dict[str, Any]] = []
        after: Optional[str] = None
        seen: set = set()

        floor = max(1, min_page_size)
        full_size = max(self.page_size, floor)
        size = full_size
        for _ in range(MAX_PAGES):
            page_vars = dict(variables or {})
            page_vars["first"] = size
            page_vars["after"] = after
            failures_before = len(self.api_failures)
            data = self.graphql(operation, query, page_vars)
            if data is None:
                # A heavy nested page can keep failing server-side at one size
                # and succeed at a smaller one. Halve and retry the same cursor
                # before giving up; the failure is only kept if even the
                # smallest page fails.
                if size > floor and len(self.api_failures) > failures_before:
                    del self.api_failures[failures_before:]
                    size = max(floor, size // 2)
                    logger.warning("%s failed; retrying the same page with first=%d", operation, size)
                    continue
                for fallback in fallback_queries or []:
                    logger.warning("%s failed at first=%d; retrying the same page with a lighter query",
                                   operation, size)
                    fb_before = len(self.api_failures)
                    data = self.graphql(operation, fallback, page_vars)
                    if data is not None:
                        # The page was recovered; drop the failures that led here.
                        del self.api_failures[failures_before:]
                        self.fallback_pages += 1
                        break
                    del self.api_failures[fb_before:]  # keep only the full query's failure
                if data is None:
                    return nodes
                size = full_size
            conn = data.get(root)
            if not isinstance(conn, dict):
                # A null root is Wiz declining to answer, not an empty connection.
                self.api_failures.append({"operation": operation, "type": "MissingConnection",
                                          "message": f"{root} came back null after {len(nodes)} records; "
                                                     "evidence is incomplete"})
                return nodes
            page = conn.get("nodes") or []
            nodes.extend(page)

            if max_records is not None and len(nodes) >= max_records:
                self.api_failures.append({
                    "operation": operation, "type": "RecordCapReached",
                    "message": f"stopped at {len(nodes)} records (cap {max_records}); evidence is incomplete. "
                               "Raise WIZ_MAX_RECORDS or narrow the filter.",
                })
                return nodes

            info = conn.get("pageInfo") or {}
            if not info.get("hasNextPage"):
                return nodes
            if not page:
                self.api_failures.append({"operation": operation, "type": "PaginationEmptyPage",
                                          "message": f"empty page with hasNextPage after {len(nodes)} records; "
                                                     "evidence may be incomplete"})
                return nodes
            after = info.get("endCursor")
            if not after:
                self.api_failures.append({"operation": operation, "type": "PaginationCursorMissing",
                                          "message": f"hasNextPage without endCursor after {len(nodes)} records"})
                return nodes
            if after in seen:
                self.api_failures.append({"operation": operation, "type": "PaginationCursorStalled",
                                          "message": f"cursor repeated after {len(nodes)} records"})
                return nodes
            seen.add(after)

        self.api_failures.append({"operation": operation, "type": "PaginationLimitExceeded",
                                  "message": f"stopped after {MAX_PAGES} pages; evidence may be incomplete"})
        return nodes


def build_client() -> WizClient:
    """Construct and authenticate a client from the declared env vars."""
    client_id = os.environ.get("WIZ_CLIENT_ID", "").strip()
    client_secret = os.environ.get("WIZ_CLIENT_SECRET", "").strip()
    api_url = os.environ.get("WIZ_API_ENDPOINT_URL", "").strip()
    missing = [n for n, v in (("WIZ_CLIENT_ID", client_id), ("WIZ_CLIENT_SECRET", client_secret),
                              ("WIZ_API_ENDPOINT_URL", api_url)) if not v]
    if missing:
        raise WizConfigError(f"Missing required env var(s): {', '.join(missing)}")

    client = WizClient(
        api_url=api_url,
        auth_url=os.environ.get("WIZ_AUTH_URL", "").strip() or DEFAULT_AUTH_URL,
        client_id=client_id,
        client_secret=client_secret,
        audience=os.environ.get("WIZ_AUDIENCE", "").strip() or DEFAULT_AUDIENCE,
        timeout=env_int("WIZ_HTTP_TIMEOUT", DEFAULT_TIMEOUT),
        min_interval=env_float("WIZ_MIN_REQUEST_INTERVAL", DEFAULT_MIN_INTERVAL),
        page_size=env_int("WIZ_PAGE_SIZE", DEFAULT_PAGE_SIZE),
    )
    client.authenticate()
    return client


def provenance(client: WizClient) -> Dict[str, Any]:
    """Where this evidence came from. An assessor needs gov vs commercial."""
    return {
        "api_endpoint_url": client.api_url,
        "auth_url": client.auth_url,
        "environment": tenant_environment(client.api_url),
        "data_center": data_center(client.api_url),
        "token_lifetime_seconds": client.token_lifetime_seconds,
        "request_count": client.request_count,
    }


def evidence_error(message: str, code: str = "internal_error") -> Dict[str, Any]:
    """Evidence body for a run that could not collect. Still written to disk."""
    return {
        "status": "error",
        "error_code": code,
        "message": message,
        "api_failures": [],
        "metadata": {"partial_failure": False, "api_failures": []},
        "retrieved_at": current_timestamp(),
    }


def evidence(
    *,
    client: WizClient,
    operations: List[str],
    records: List[Any],
    analysis: Dict[str, Any],
    empty_message: str,
    include_records: bool = True,
    **extra: Any,
) -> Dict[str, Any]:
    """One evidence shape for the whole category. See module docstring."""
    body: Dict[str, Any] = {
        "status": "success" if records else "partial_or_empty",
        "source": "wiz",
        "operations": operations,
        "record_count": len(records),
        "analysis": analysis,
        "data": records if include_records else [],
        "records_included": include_records,
        "api_failures": client.api_failures,
        "metadata": {
            "partial_failure": bool(client.api_failures),
            "api_failures": client.api_failures,
        },
        "tenant": provenance(client),
        "retrieved_at": current_timestamp(),
    }
    if not records:
        body["message"] = empty_message
    body.update(extra)
    return body


def _failure_code(failure: Dict[str, Any]) -> str:
    status = failure.get("status_code")
    if status == 401:
        return "auth_failed"
    if status == 403:
        return "not_authorized"
    if status == 429:
        return "rate_limited"
    if failure.get("type") == "ConnectionError":
        return "target_unreachable"
    message = str(failure.get("message", "")).lower()
    if "not authorized" in message or "unauthorized" in message or "permission" in message:
        return "not_authorized"
    return "partial_failure"


def run_fetcher(collect: Callable[[], Dict[str, Any]], output_name: str, log: logging.Logger) -> int:
    """
    Run one fetcher and write its evidence. Returns the process exit code.

    - The evidence file is always written, including on a fault.
    - Any entry in ``api_failures`` exits non-zero, even when records came back.
    - An unexpected exception becomes an error body, not a traceback.
    """
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    output_dir.mkdir(parents=True, exist_ok=True)

    try:
        result = collect()
    except Exception as e:  # noqa: BLE001 - evidence must be written even on an unexpected fault
        log.error("Collection failed: %s", type(e).__name__)
        result = evidence_error(f"{type(e).__name__}: {e}")

    output_path = output_dir / output_name
    with open(output_path, "w") as f:
        json.dump(result, f, indent=2, default=str)
    log.info("Evidence saved to %s", output_path)

    failures = result.get("api_failures") or []
    if failures:
        first = failures[0]
        report_failure(
            f"{len(failures)} Wiz API failure(s); first: {first.get('operation')}: {first.get('message')}",
            code=_failure_code(first),
        )
        return 1

    if result.get("status") not in {"success", "partial_or_empty"}:
        report_failure(str(result.get("message") or "collection did not complete"),
                       code=str(result.get("error_code") or "internal_error"))
        return 1
    return 0


def collect_guarded(fn: Callable[[WizClient], Dict[str, Any]]) -> Callable[[], Dict[str, Any]]:
    """Wrap a fetcher body so config and auth errors become clean error evidence."""
    def _collect() -> Dict[str, Any]:
        try:
            client = build_client()
        except WizConfigError as e:
            return evidence_error(str(e), code="bad_config")
        except WizAuthError as e:
            return evidence_error(str(e), code="auth_failed")
        try:
            return fn(client)
        except WizConfigError as e:
            return evidence_error(str(e), code="bad_config")
    return _collect
