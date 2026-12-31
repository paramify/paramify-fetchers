"""The shared client and entry point for every Elastic fetcher.

A fetcher is a `collect(client, config)` function that returns {"summary": {...}, "<records>": [...]}, plus

    if __name__ == "__main__":
        sys.exit(run(NAME, collect, CONFIG))

A read that fails returns None and is recorded on the client. `collect` still runs to the end: the summary fields
that depend on that read are None, never 0, and the run exits non-zero.

Elasticsearch leaves out, without an error, every index the credential has no privilege on. `cluster_names` reads the
full list from the cluster state, which is not filtered, and `check_complete` compares the two.
"""

from __future__ import annotations

import json
import logging
import math
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

import requests
from dotenv import load_dotenv

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "_lib"))
from fetcher_status import error_text, report_failure  # noqa: E402

logger = logging.getLogger("elastic")

TIMEOUT_SECONDS = (15, 120)  # connect, read
RETRY_STATUS = {429, 500, 502, 503, 504}
MAX_RETRIES = 3
MAX_BACKOFF_SECONDS = 30
HTTP_CODES = {401: "auth_failed", 403: "not_authorized", 429: "rate_limited"}
NAMES_SHOWN = 10
CLUSTER_NAMES_FILTER = ",".join((
    "metadata.indices.*.state", "metadata.indices.*.system", "metadata.indices.*.aliases",
    "metadata.data_stream.data_stream.*.system", "metadata.data_stream.data_stream.*.hidden",
    "metadata.data_stream.data_stream.*.indices.index_name", "metadata.data_stream.data_stream_aliases.*.data_streams"))
UNITS_IN_A_DAY = {"d": 1, "h": 24, "m": 1440, "s": 86400, "ms": 86400e3, "micros": 86400e6, "nanos": 86400e9}

# A fetcher's CONFIG: {metadata key: (env var, default, type)}.
Config = Dict[str, Tuple[str, Any, Callable[[str], Any]]]


def days(value: Any) -> Optional[float]:
    """An Elasticsearch time value such as 30d or 12h, in days. Rounded down, so a value just short of a limit stays short."""
    match = re.fullmatch(r"(\d+(?:\.\d+)?)(d|h|m|s|ms|micros|nanos)", str(value or "").strip())
    return math.floor(float(match[1]) / UNITS_IN_A_DAY[match[2]] * 100) / 100 if match else None


def iso(epoch_ms: Optional[float]) -> Optional[str]:
    if epoch_ms is None:
        return None
    try:
        return datetime.fromtimestamp(epoch_ms / 1000, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, ValueError, OSError):
        return None


def now_ms() -> float:
    return time.time() * 1000


def count(rows: Optional[Iterable[Any]], test: Callable[[Any], Any] = lambda row: True) -> Optional[int]:
    """How many rows pass the test, or None when the rows could not be read."""
    return None if rows is None else sum(bool(test(row)) for row in rows)


def names(rows: Optional[Iterable[dict]], test: Callable[[dict], Any], key: str = "name") -> Optional[List[str]]:
    return None if rows is None else [row[key] for row in rows if test(row)]


def positive_int(text: str) -> int:
    value = int(text)
    if value < 1:
        raise ValueError
    return value


def pattern_list(text: str) -> List[str]:
    return [p for p in re.split(r"[,\s]+", text) if p]


class ElasticClient:
    """GET requests to one Elasticsearch or Kibana."""

    def __init__(self, base_url: str, api_key: Optional[str] = None, basic: Optional[Tuple[str, str]] = None,
                 verify: Any = True):
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()
        self.session.trust_env = False  # a .netrc entry would replace the Authorization header
        self.session.proxies = requests.utils.get_environ_proxies(self.base_url)
        self.session.verify = verify
        if api_key:
            self.session.headers["Authorization"] = f"ApiKey {api_key}"
        elif basic:
            self.session.auth = (basic[0].encode(), basic[1].encode())
        self.tls_verified = self.base_url.startswith("https://") and verify is not False
        if verify is False:
            requests.packages.urllib3.disable_warnings()
        self.failures: List[Dict[str, str]] = []
        self.codes: List[str] = []
        self.not_available: List[Dict[str, str]] = []
        self.stopped: Optional[Tuple[str, str]] = None  # set once no later request can work: (why, code)
        self.serverless = False

    def fail(self, operation: str, type_: str, message: str, code: str) -> None:
        self.failures.append({"operation": operation, "type": type_, "message": message})
        self.codes.append(code)

    def unavailable(self, item: str, reason: str) -> None:
        """This deployment does not have the feature. Its fields are None, and that is not a failure."""
        self.not_available.append({"item": item, "reason": reason})

    def failure_code(self) -> str:
        return self.codes[0] if len(set(self.codes)) == 1 else "partial_failure"

    def get(self, path: str, **params: Any) -> Any:
        """The JSON body, or None when the call failed. 429, 5xx and dropped connections are retried."""
        operation = f"GET {path}"
        if self.stopped:
            self.fail(operation, "Skipped", f"not attempted: {self.stopped[0]}", self.stopped[1])
            return None
        for attempt in range(MAX_RETRIES + 1):
            last = attempt == MAX_RETRIES
            try:
                # A redirect is refused, so the credential never goes to another host.
                resp = self.session.get(self.base_url + path, params=params, timeout=TIMEOUT_SECONDS,
                                        allow_redirects=False)
            except requests.RequestException as exc:
                if isinstance(exc, requests.ConnectionError) and not isinstance(exc, requests.exceptions.SSLError) and not last:
                    time.sleep(2 ** attempt)
                    continue
                self.stopped = (f"{operation} could not connect", "target_unreachable")
                self.fail(operation, type(exc).__name__, error_text(exc), "target_unreachable")
                return None
            if resp.status_code not in RETRY_STATUS or last:
                break
            time.sleep(_backoff(resp, attempt))
        if not 200 <= resp.status_code < 300:
            code = HTTP_CODES.get(resp.status_code, "internal_error")
            if resp.status_code == 401:
                self.stopped = ("the credential was refused", code)
            self.fail(operation, f"HTTP {resp.status_code}", _message(resp), code)
            return None
        try:
            return resp.json()
        except ValueError:
            self.fail(operation, "InvalidJSON", "the response is not JSON; check the URL", "internal_error")
            return None

    def get_optional(self, path: str, item: str, reason: str) -> Any:
        """The JSON body, or None when the credential has no privilege for it. That is recorded, and is not a failure."""
        body = self.get(path)
        if body is None and self.failures[-1]["type"] == "HTTP 403":
            self.failures.pop()
            self.codes.pop()
            self.unavailable(item, reason)
        return body

    def cluster_names(self) -> Optional[Tuple[Dict[str, dict], Dict[str, dict]]]:
        """Every index and data stream in the cluster by name, whatever index privileges the credential has."""
        body = self.get("/_cluster/state/metadata", filter_path=CLUSTER_NAMES_FILTER)
        if body is None:
            return None
        metadata = body.get("metadata") or {}
        indices, streams = metadata.get("indices") or {}, (metadata.get("data_stream") or {}).get("data_stream") or {}
        for alias, entry in ((metadata.get("data_stream") or {}).get("data_stream_aliases") or {}).items():
            for stream in entry.get("data_streams") or []:
                streams[stream].setdefault("aliases", []).append(alias)
        if not indices:
            self.fail("GET /_cluster/state/metadata", "UnexpectedResponse", "no index listed", "internal_error")
            return None
        return indices, streams

    def check_complete(self, what: str, listed: Iterable[str], expected: Optional[Dict[str, dict]]) -> bool:
        """Whether every index or data stream of the cluster is in `listed`. System ones need no access."""
        if expected is None:
            return False
        missing = sorted({n for n, v in expected.items() if not v.get("system")} - set(listed))
        if missing:
            shown = ", ".join(missing[:NAMES_SHOWN]) + (" ..." if len(missing) > NAMES_SHOWN else "")
            self.fail(f"list {what}", "IncompleteCollection",
                      f"{len(missing)} {what} exist that this credential cannot see; it needs monitor and "
                      f"view_index_metadata on *: {shown}", "not_authorized")
        return not missing


def _backoff(resp: requests.Response, attempt: int) -> float:
    try:
        return min(max(float(resp.headers.get("Retry-After") or 2 ** attempt), 0), MAX_BACKOFF_SECONDS)
    except ValueError:
        return 2 ** attempt


def _message(resp: requests.Response) -> str:
    """The reason in an Elasticsearch or Kibana error body."""
    if resp.is_redirect:
        return "the server answered with a redirect, which is not followed; use the final URL"
    try:
        body = resp.json()
        error = body.get("error") if isinstance(body, dict) else None
        text = error.get("reason") if isinstance(error, dict) else body.get("message") or error
    except (ValueError, AttributeError):
        text = None
    return str(text or resp.reason or "no reason given")[:500]


def run(name: str, collect: Callable[[ElasticClient, Dict[str, Any]], Dict[str, Any]], config: Optional[Config] = None,
        kibana: bool = False) -> int:
    """Run one fetcher against the target in the environment and write its evidence. Returns the exit code."""
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")
    load_dotenv()
    try:
        url, client = _client_from_env("ELASTIC_KIBANA_URL" if kibana else "ELASTIC_BASE_URL")
        settings = {key: _setting(*spec) for key, spec in (config or {}).items()}
    except ValueError as exc:
        report_failure(str(exc), "bad_config")
        return 1

    target = _env("ELASTIC_TARGET_NAME") or urlsplit(url).hostname or "unknown"
    version, result = None, {}
    try:
        info = client.get("/api/status" if kibana else "/") or {}
        version = info.get("version") or {}
        client.serverless = version.get("build_flavor") == "serverless"
        result = collect(client, settings)
    except Exception as exc:  # noqa: BLE001 - an unexpected response must still leave evidence and a reason
        logger.exception("collection failed")
        client.fail("collect", type(exc).__name__, error_text(exc), "internal_error")

    evidence = {
        "metadata": {
            "collected_at": iso(now_ms()),
            "target": target,
            "base_url": url,
            "tls_verified": client.tls_verified,
            "elastic_version": (version or {}).get("number"),
            "serverless": client.serverless if version else None,
            **settings,
            **result.pop("metadata", {}),
            "not_available": client.not_available,
            "partial_failure": bool(client.failures),
            "api_failures": client.failures,
        },
        "summary": result.pop("summary", {}),
        **result,
    }
    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / f"{name}_{re.sub(r'[^a-zA-Z0-9_-]', '_', target)}.json"
    path.write_text(json.dumps(evidence, indent=2))
    logger.info("Evidence saved to %s", path)

    if client.failures:
        reason = "; ".join(f"{f['operation']}: {f['message']}" for f in client.failures if f["type"] != "Skipped")
        report_failure(f"{len(client.failures)} collection failure(s): {reason}", client.failure_code())
        return 1
    return 0


def _env(name: str) -> str:
    return os.environ.get(name, "").strip()


def _setting(env: str, default: Any, type_: Callable[[str], Any]) -> Any:
    raw = _env(env)
    if not raw:
        return default
    try:
        return type_(raw)
    except ValueError:
        raise ValueError(f"{env} is not valid: {raw!r}") from None


def _client_from_env(url_env: str) -> Tuple[str, ElasticClient]:
    url = _env(url_env).rstrip("/")
    if not url:
        raise ValueError(f"missing required env var: {url_env}")
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"{url_env} must start with https:// and name a host")
    # urlsplit does not find a password with a / or # in it, so any @ or # is refused.
    if set(url) & set("@?#"):
        raise ValueError(f"{url_env} must not hold a credential or a query; use the secrets instead")
    api_key, user, password = _env("ELASTIC_API_KEY"), _env("ELASTIC_USERNAME"), os.environ.get("ELASTIC_PASSWORD", "")
    if not api_key and not (user and password):
        raise ValueError("set ELASTIC_API_KEY, or ELASTIC_USERNAME and ELASTIC_PASSWORD")
    verify = _env("ELASTIC_CA_BUNDLE") or _env("ELASTIC_VERIFY_SSL").lower() not in ("false", "0", "no")
    return url, ElasticClient(url, api_key or None, None if api_key else (user, password), verify)
