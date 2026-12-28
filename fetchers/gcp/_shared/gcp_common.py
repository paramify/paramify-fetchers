"""Shared helpers for the GCP evidence fetchers.

Every GCP fetcher resolves its target project from ADC, collects one evidence
set, and exits non-zero if any API call failed, so a partial failure never
looks like success.

Nothing here imports a Google client library — the `google.*` imports stay lazy
inside each fetcher's `collect_*()`, so the pure transforms (and their tests)
import with only the standard library present.

Resource lists are sorted by a stable identifier and written with
sort_keys=True, so a re-run against unchanged infrastructure is byte-stable and
regex validators stay quiet.
"""

from __future__ import annotations

import json
import logging
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

# One implementation per runtime lives in fetchers/_lib; a category-shared module
# may RE-EXPORT it and must not reimplement it (docs/fetcher_contract_guide.md, step 6).
# Same mechanism a fetcher uses, one directory further up: this file is
# fetchers/gcp/_shared/, so fetchers/_lib is parents[2] / "_lib".
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "_lib"))
from fetcher_status import STATUS_CODES, report_failure  # noqa: E402,F401

# Least privilege at the token level, on top of the read-only IAM role.
READ_ONLY_SCOPES = ["https://www.googleapis.com/auth/cloud-platform.read-only"]
# For an API whose read methods accept no narrower scope; the IAM role still limits it to reads.
CLOUD_PLATFORM_SCOPE = "https://www.googleapis.com/auth/cloud-platform"
_SCOPE_PREFIX = "https://www.googleapis.com/auth/"

# Retries of a 429 or 5xx inside one discovery call, with the client's own backoff.
API_RETRIES = 2


def current_timestamp() -> str:
    """UTC, second-resolution, Z-suffixed — matches the AWS fetchers' format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sanitize_for_filename(value: str) -> str:
    """Make a target identifier safe for a per-target output filename."""
    sanitized = (value or "").replace("/", "_").replace(" ", "_")
    return re.sub(r"[^a-zA-Z0-9_-]", "_", sanitized) or "unknown"


def basename(resource_url: Optional[str]) -> Optional[str]:
    """Last path segment of a GCP self-link / partial URL.

    Compute returns fully-qualified URLs for `zone`, `type`, `sourceDisk`; KMS
    `name` values are already relative paths, so callers wanting the whole path
    skip this.
    """
    if not resource_url:
        return resource_url
    return resource_url.rstrip("/").rsplit("/", 1)[-1]


def first(obj: Optional[Dict[str, Any]], *keys: str) -> Any:
    """First present, non-None value among `keys` — the REST/Compute/KMS
    serializers disagree on camelCase vs snake_case spelling.
    """
    if not isinstance(obj, dict):
        return None
    for key in keys:
        val = obj.get(key)
        if val is not None:
            return val
    return None


def dig(obj: Any, *path: str) -> Any:
    """Walk a nested dict by keys, tolerating a missing link at any level."""
    cur = obj
    for key in path:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(key)
    return cur


def _spellings(key: str) -> Tuple[str, ...]:
    """`key` plus its camelCase and snake_case counterparts, deduplicated."""
    parts = key.split("_")
    camel = parts[0] + "".join(p[:1].upper() + p[1:] for p in parts[1:])
    snake = re.sub(r"(?<!^)(?=[A-Z])", "_", key).lower()
    return tuple(dict.fromkeys((key, camel, snake)))


def dig_any(obj: Any, *path: str) -> Any:
    """`dig()` tolerating camelCase or snake_case at every level.

    GAPIC `to_dict()` emits snake_case, the REST/discovery APIs camelCase; only
    the deeply-nested GKE and logging shapes need this over spelling both by hand.
    """
    cur = obj
    for key in path:
        if not isinstance(cur, dict):
            return None
        for variant in _spellings(key):
            if variant in cur:
                cur = cur[variant]
                break
        else:
            return None
    return cur


def _one_line(text: Any, limit: int = 800) -> str:
    """Collapse to a single bounded line: Google API errors run multi-line (gRPC
    status blocks, enable-this-API URLs) and the status file's `error` does not.
    """
    collapsed = " ".join(str(text).split())
    return collapsed if len(collapsed) <= limit else collapsed[: limit - 1] + "…"


# Substrings mapping a recorded failure onto a STATUS_CODES category, matched
# against "<exception type> <message>" lowercased. First hit wins, so the order
# is deliberate: a 403 while refreshing a token is auth, not a missing IAM role.
_FAILURE_SIGNATURES = (
    ("auth_failed", (
        "defaultcredentialserror", "refresherror", "invalid_grant", "invalid_client",
        "unauthorized_client", "reauthentication", "unauthenticated",
        "could not automatically determine credentials",
        "invalid authentication credentials",
        # gRPC wraps a credential refresh failure as an UNAVAILABLE from the auth
        # plugin, so the 503 has to be read past to reach the real cause.
        "getting metadata from plugin failed",
        "401",
    )),
    ("not_authorized", (
        "permissiondenied", "forbidden", "403", "does not have permission",
        "caller does not have", "iam_permission_denied",
    )),
    ("rate_limited", (
        "resourceexhausted", "toomanyrequests", "429", "quota exceeded", "ratelimitexceeded",
    )),
    ("target_unreachable", (
        "serviceunavailable", "deadlineexceeded", "connectionerror", "timeout", "timed out",
        "name resolution", "getaddrinfo", "503", "504", "incompletelist",
        # What httplib2 and the socket layer raise under the discovery client when the host cannot be reached.
        "servernotfounderror", "gaierror", "name or service not known", "transporterror",
        "connectionreseterror", "connectionrefusederror", "sslerror",
    )),
    ("bad_config", ("invalidargument", "badrequest", "notfound", "not_found", "no project id", "400", "404")),
)

# What an HTTP status means when the error carries one. Read before the text, except for a credential failure.
_STATUS_CATEGORY = {
    400: "bad_config", 401: "auth_failed", 403: "not_authorized", 404: "bad_config",
    429: "rate_limited", 503: "target_unreachable", 504: "target_unreachable",
}
# A 403 that IAM did not send: the token's scope, the calling (quota) project, billing, a quota or a service
# perimeter refused the call. The operator fixes these, so they are never "a read we are not granted".
_NOT_AN_IAM_DENIAL = (
    "access_token_scope_insufficient", "insufficient authentication scopes", "user_project_denied",
    "billing_disabled", "billing to be enabled", "security_policy_violated", "vpcservicecontrols",
    "prohibited by organization's policy", "rate_limit_exceeded", "ratelimitexceeded", "quota",
)

# Keeps the one-line reason legible in a UI cell; api_failures has the full ledger.
_MAX_REPORTED_FAILURES = 3
_MAX_REPORTED_MESSAGE_CHARS = 200


_URL = re.compile(r"https?://\S+")


def _error_text(exc_type: str, message: Any) -> str:
    """Type and message, lowercased, without URLs: a project number or a resource id in a request URL can hold
    "403" or "404", and must not be read as the status.
    """
    return f"{exc_type} {_URL.sub(' ', str(message))}".lower()


def _http_status(exc: BaseException) -> Optional[int]:
    """The HTTP status an API error carries (discovery HttpError.status_code, api_core's .code), or None."""
    for name in ("status_code", "code"):
        value = getattr(exc, name, None)
        if isinstance(value, int) and not isinstance(value, bool):
            return value
    return None


def _has(blob: str, signature: str) -> bool:
    """`signature` in the text. A status number must stand alone: the 403 inside project number 140312345678 or
    project id acme-403 is not a status.
    """
    if signature.isdigit():
        return re.search(rf"(?<![\w-]){signature}(?![\w-])", blob) is not None
    return signature in blob


def _credential_error(exc: BaseException) -> bool:
    """google.auth's own exceptions: the token could not be had, whatever status the text quotes."""
    return (type(exc).__module__ or "").startswith("google.auth")


def _failure_code(failure: Dict[str, str], status: Optional[int] = None) -> str:
    blob = _error_text(failure.get("type", ""), failure.get("message", ""))
    by_text = next(
        (code for code, signatures in _FAILURE_SIGNATURES if any(_has(blob, sig) for sig in signatures)),
        "internal_error",
    )
    # The status the API sent beats the text, except that a credential failure stays one whatever it quotes.
    if by_text == "auth_failed" and status != 403 or status not in _STATUS_CATEGORY:
        return by_text
    return _STATUS_CATEGORY[status]


class IncompleteList(RuntimeError):
    """A list call answered, but said it left locations out, or could not be followed to its end."""


def service_disabled(exc: BaseException) -> bool:
    """True when the API itself was never enabled on this project.

    GCP 403s with SERVICE_DISABLED rather than answering "no such resources", so
    a project with container.googleapis.com off reads as a failure when it is
    evidence: this project runs no GKE. Pass as `guard(tolerate=...)`.
    """
    text = _error_text(type(exc).__name__, exc)
    return any(
        marker in text
        for marker in (
            "service_disabled",
            "accessnotconfigured",
            "has not been used in project",
            "api is not enabled",
        )
    )


def not_found(exc: BaseException) -> bool:
    """True for a 404: the resource does not exist, which for an optional singleton
    (a policy never set, a database never created) is the answer and not a failure.
    """
    if _credential_error(exc) or isinstance(exc, IncompleteList):
        return False
    status = _http_status(exc)
    if status is not None:
        return status == 404
    text = _error_text(type(exc).__name__, exc)
    return any(_has(text, marker) for marker in ("notfound", "not_found", "404"))


def access_denied(exc: BaseException) -> bool:
    """True for a 403 / permission error that IAM sent.

    Tolerable only for reads *above* the project, which a project-scoped role is
    not granted; project-scoped it is a missing permission the operator must fix.
    False for the 403s that are not a missing role: a token scope the API refuses (GCP_AUTH_SCOPES set too
    narrow), the calling project, billing, quota, a service perimeter, and an API that is not enabled
    (`service_disabled`, which a caller tolerates by name when it means to).
    """
    if _credential_error(exc) or isinstance(exc, IncompleteList):
        return False
    text = _error_text(type(exc).__name__, exc)
    if service_disabled(exc) or any(marker in text for marker in _NOT_AN_IAM_DENIAL):
        return False
    status = _http_status(exc)
    if status is not None:
        return status == 403
    return any(_has(text, marker) for marker in ("permissiondenied", "permission_denied", "forbidden", "403"))


class Collector:
    """Tracks per-call API failures so a partial failure surfaces as exit 1.

    One inaccessible project of five must not exit 0 with quietly-empty data;
    failures drive the exit code, the `partial_failure` flag, and the runner reason.
    """

    def __init__(self, logger: logging.Logger):
        self.logger = logger
        self.failures: List[Dict[str, str]] = []
        self.skipped: List[Dict[str, str]] = []
        self._statuses: List[Optional[int]] = []  # beside `failures`, kept out of the evidence

    def record(self, operation: str, exc: BaseException) -> None:
        self.failures.append(
            {"operation": operation, "type": type(exc).__name__, "message": str(exc)}
        )
        self._statuses.append(None if _credential_error(exc) else _http_status(exc))
        self.logger.error("API call failed: %s (%s: %s)", operation, type(exc).__name__, exc)

    def skip(self, operation: str, exc: BaseException) -> None:
        """Record a call whose failure is itself evidence.

        Kept out of `failures` so it sets neither partial_failure nor the exit
        code, but still written to metadata.skipped_calls — a silently absent
        result is the failure mode this module exists to avoid.
        """
        self.skipped.append(
            {"operation": operation, "type": type(exc).__name__, "message": _one_line(exc)}
        )
        self.logger.warning(
            "Skipping %s — not a collection failure (%s: %s)",
            operation, type(exc).__name__, _one_line(exc, 200),
        )

    def guard(
        self,
        operation: str,
        fn: Callable[[], Any],
        default: Any = None,
        tolerate: Optional[Callable[[BaseException], bool]] = None,
    ) -> Any:
        """Run `fn()`, recording (not raising) any exception; returns `default`.

        A matching `tolerate` (`service_disabled`, `access_denied`) routes to `skip()`.
        """
        try:
            return fn()
        except Exception as exc:  # noqa: BLE001 — boundary: record, don't crash the run
            if tolerate is not None and tolerate(exc):
                self.skip(operation, exc)
            else:
                self.record(operation, exc)
            return default

    @property
    def ok(self) -> bool:
        return not self.failures

    def failure_report(self) -> Tuple[str, str]:
        """The one-line reason + STATUS_CODES category for `report_failure()`.

        A unanimous cause is reported as itself — expired ADC takes down every call,
        and `auth_failed` says more than `partial_failure`. Mixed causes report
        `partial_failure` and leave the detail to the api_failures ledger.
        """
        statuses = self._statuses + [None] * (len(self.failures) - len(self._statuses))
        codes = {_failure_code(f, status) for f, status in zip(self.failures, statuses)}
        code = codes.pop() if len(codes) == 1 else "partial_failure"

        detail = "; ".join(
            f"{f['operation']} ({f['type']}: {f['message'][:_MAX_REPORTED_MESSAGE_CHARS]})"
            for f in self.failures[:_MAX_REPORTED_FAILURES]
        )
        noun = "call" if len(self.failures) == 1 else "calls"
        return _one_line(f"{len(self.failures)} GCP API {noun} failed: {detail}"), code


def resolve_project(collector: Collector) -> Dict[str, Optional[str]]:
    """Resolve the project to collect from.

    Explicit GOOGLE_CLOUD_PROJECT (runner-set from a target) wins; otherwise the
    ADC default project — "collect where deployed".
    """
    explicit = os.environ.get("GOOGLE_CLOUD_PROJECT") or os.environ.get("GCLOUD_PROJECT")
    if explicit:
        return {"project": explicit, "project_source": "target"}

    def _adc_project() -> Optional[str]:
        import google.auth  # lazy

        _creds, project = google.auth.default(scopes=READ_ONLY_SCOPES)
        return project

    project = collector.guard("google.auth.default (resolve project)", _adc_project)
    return {"project": project, "project_source": "adc_default" if project else "unresolved"}


def auth_scopes(default: Optional[List[str]] = None) -> List[str]:
    """The OAuth scopes to ask for: GCP_AUTH_SCOPES when set, else `default`, else read-only.

    GCP_AUTH_SCOPES is the operator's way out when an API refuses the token's scope
    (ACCESS_TOKEN_SCOPE_INSUFFICIENT): a comma or space separated list of scope URLs or
    of their last part, such as cloud-platform.
    """
    override = os.environ.get("GCP_AUTH_SCOPES", "").replace(",", " ").split()
    if override:
        scopes = [s if s.startswith("https://") else _SCOPE_PREFIX + s for s in override]
        if sorted(scopes) != sorted(default or READ_ONLY_SCOPES):
            logging.getLogger("gcp_common").warning(
                "GCP_AUTH_SCOPES replaces this fetcher's scopes %s with %s for every GCP fetcher in the run",
                list(default or READ_ONLY_SCOPES), scopes)
        return scopes
    return list(default or READ_ONLY_SCOPES)


def credentials(scopes: Optional[List[str]] = None):
    """ADC credentials, read-only unless `scopes` names what the API accepts. Lazy import so tests don't need google."""
    import google.auth  # lazy

    creds, _project = google.auth.default(scopes=auth_scopes(scopes))
    return creds


def rest_service(api: str, version: str, creds: Any) -> Any:
    """A discovery client for one Google REST API, for the services this category has no GAPIC client for.

    Built from the API description google-api-python-client ships, so no request leaves before the first call.
    """
    from googleapiclient.discovery import build  # lazy

    return build(api, version, credentials=creds, cache_discovery=False)


def execute(request: Any) -> Any:
    """Run one discovery request, with the retries list_all uses."""
    return request.execute(num_retries=API_RETRIES)


def list_all(request_for_page: Callable[[Optional[str]], Any], items_key: str) -> List[Dict[str, Any]]:
    """Every item of a discovery list method, following nextPageToken to the end.

    `request_for_page(token)` returns the request for one page, e.g.
    `lambda token: service.projects().topics().list(project=parent, pageToken=token)`.
    A page that names unreachable locations raises IncompleteList: its items are only part of the answer.
    """
    items: List[Dict[str, Any]] = []
    token: Optional[str] = None
    seen: set = set()
    while True:
        response = execute(request_for_page(token)) or {}
        unreachable = response.get("unreachable") or response.get("unreachableLocations")
        if unreachable:
            raise IncompleteList(f"the list left out unreachable locations: {', '.join(sorted(map(str, unreachable)))}")
        page = response.get(items_key) or []
        if not isinstance(page, list):
            # e.g. a Compute aggregatedList, whose "items" is a map of scope to items: extend() would add its keys.
            raise TypeError(f"{items_key!r} holds a {type(page).__name__}, not a list: this method needs its own pager")
        items.extend(page)
        token = response.get("nextPageToken")
        if not token:
            return items
        if token in seen:
            raise IncompleteList(f"the list answered page token {token!r} twice, so its end cannot be reached")
        seen.add(token)


def location_ids(locations: Any, project: str) -> List[str]:
    """The location ids an API reports for the project, sorted, for an API that has no all-locations wildcard.

    `locations` is the API's `projects().locations()` resource.
    """
    found = list_all(lambda token: locations.list(name=f"projects/{project}", pageToken=token), "locations")
    ids = [loc.get("locationId") or basename(loc.get("name")) for loc in found]
    if not all(ids):
        raise IncompleteList("the location list holds a location with no id or name")
    return sorted(ids)


def build_payload(
    *,
    project: Optional[str],
    project_source: str,
    collector: Collector,
    results: Dict[str, Any],
    summary: Dict[str, Any],
) -> Dict[str, Any]:
    """Assemble the raw evidence dict the runner will wrap in an envelope.

    The envelope carries no `environment` field, so GCP_ENVIRONMENT goes here.
    """
    metadata: Dict[str, Any] = {
        "project": project,
        "project_source": project_source,
        "environment": os.environ.get("GCP_ENVIRONMENT"),
        "datetime": current_timestamp(),
        # Explicit so a validator can assert on it, not only the envelope status.
        "partial_failure": not collector.ok,
        "api_failures": collector.failures,
    }
    # Absent unless something was tolerated, keeping other payloads byte-for-byte.
    if collector.skipped:
        metadata["skipped_calls"] = collector.skipped
    # Absent unless the operator replaced the fetchers' scopes, so evidence taken with a wider token says so.
    if os.environ.get("GCP_AUTH_SCOPES", "").strip():
        metadata["auth_scopes_override"] = auth_scopes()
    return {"metadata": metadata, "results": results, "summary": summary}


def write_evidence(output_dir: Path, filename: str, evidence: Dict[str, Any]) -> Path:
    """Write the evidence dict deterministically (sorted keys, stable ordering)."""
    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / filename
    with open(path, "w") as f:
        json.dump(evidence, f, indent=2, sort_keys=True, default=str)
    return path


def coverage_percentage(covered: int, total: int) -> int:
    """Integer percentage, matching the AWS fetchers' summary math (0 when empty)."""
    return (covered * 100) // total if total > 0 else 0
