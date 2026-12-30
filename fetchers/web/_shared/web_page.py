"""Shared by the web fetchers: one bounded GET, content-type handling and the run wrapper (HTML to text is in _lib)."""

import codecs
import hashlib
import ipaddress
import json
import logging
import os
import re
import socket
import ssl
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, NamedTuple, Optional, Tuple
from urllib.parse import urlparse

import requests
from dotenv import load_dotenv

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "_lib"))
from fetcher_status import report_failure  # noqa: E402
from html_text import find_last_updated, html_links, html_to_text  # noqa: E402,F401  (re-exported for the web fetchers)

REQUEST_TIMEOUT = 30
MAX_REDIRECTS = 5
MAX_BODY_BYTES = 5 * 1024 * 1024
ACCEPT = "text/html, application/json;q=0.9, text/plain;q=0.8"
HTML_TYPES = {"text/html", "application/xhtml+xml"}
HTTP_CODES = {401: "auth_failed", 403: "not_authorized", 429: "rate_limited"}
LINKED_URLS_PUBLIC_ONLY = True

META_CHARSET = re.compile(rb"""<meta[^>]+charset\s*=\s*["']?([A-Za-z0-9_.:-]+)""", re.IGNORECASE)


class CollectionError(Exception):
    """A failure that ends the invocation: `kind` for the ledger, `code` for the contract."""

    def __init__(self, message: str, kind: str, code: str = "target_unreachable") -> None:
        super().__init__(message)
        self.kind = kind
        self.code = code


def current_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise CollectionError(f"Missing required env var: {name}", "missing_config", "bad_config")
    return value


def env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def check_url(url: str, env: str = "WEB_PAGE_URL") -> str:
    parsed = urlparse(url)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        raise CollectionError(f"{env} is not an http(s) URL: {url!r}", "bad_url", "bad_config")
    return url


def sanitize_for_filename(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]", "_", value)


def media_type(content_type: str) -> Tuple[str, Optional[str]]:
    media, _, params = content_type.partition(";")
    charset = None
    for param in params.split(";"):
        key, _, value = param.partition("=")
        if key.strip().lower() == "charset" and value.strip():
            charset = value.strip().strip("\"'")
    return media.strip().lower(), charset


def _codec(name: Optional[str]) -> Optional[str]:
    if not name:
        return None
    try:
        return codecs.lookup(name).name
    except LookupError:
        return None


def decode_body(body: bytes, charset: Optional[str], is_html: bool) -> str:
    """Header charset, else an HTML <meta charset>, else UTF-8 (replacing bad bytes)."""
    meta = META_CHARSET.search(body[:4096]) if is_html else None
    for candidate in (charset, meta.group(1).decode("ascii") if meta else None):
        codec = _codec(candidate)
        if codec:
            return body.decode(codec, errors="replace")
    return body.decode("utf-8", errors="replace")


def resolves_public(host: str) -> bool:
    """True unless the host resolves to a loopback, private, link-local or other non-global address."""
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return True  # the request itself then fails as a network error
    return all(ipaddress.ip_address(str(info[4][0]).split("%", 1)[0]).is_global for info in infos)


class PublicOnlySession(requests.Session):
    """Refuses each request, redirect hops included, to a host that does not resolve to a public address."""

    def send(self, request: requests.PreparedRequest, **kwargs: Any) -> requests.Response:
        url = str(request.url)
        host = urlparse(url).hostname or ""
        if not resolves_public(host):
            raise CollectionError(
                f"GET {url} refused: {host} resolves to a non-public address", "blocked_address", "bad_config"
            )
        return super().send(request, **kwargs)


def _cert_time(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        return datetime.fromtimestamp(ssl.cert_time_to_seconds(value), timezone.utc)
    except ValueError:
        return None


def _name(rdns: Any) -> Optional[Dict[str, str]]:
    """getpeercert()'s ((('commonName', 'x'),), ...) as {"commonName": "x", ...}."""
    if not rdns:
        return None
    return {key: value for rdn in rdns for key, value in rdn}


def tls_details(sock: Any, verify_ssl: bool, now: Optional[datetime] = None) -> Optional[Dict[str, Any]]:
    """What the TLS connection that served the response showed: protocol, cipher and the server's certificate.

    None for a plain-HTTP connection. Python reads the certificate's fields only when it verified the chain,
    so with verify_ssl off every certificate field but `sha256_fingerprint` is null.
    """
    if not callable(getattr(sock, "getpeercert", None)):  # a plain socket, or none
        return None
    cipher = sock.cipher()
    der = sock.getpeercert(binary_form=True)
    cert = (sock.getpeercert() or {}) if verify_ssl else {}
    not_before, not_after = _cert_time(cert.get("notBefore")), _cert_time(cert.get("notAfter"))
    now = now or datetime.now(timezone.utc)
    iso = "%Y-%m-%dT%H:%M:%SZ"
    return {
        "verified": verify_ssl,
        "protocol": sock.version(),
        "cipher": cipher[0] if cipher else None,
        "certificate": {
            "subject": _name(cert.get("subject")),
            "issuer": _name(cert.get("issuer")),
            "subject_alt_names": [value for kind, value in cert.get("subjectAltName", ()) if kind == "DNS"]
            if cert else None,
            "serial_number": cert.get("serialNumber"),
            "not_before": not_before.strftime(iso) if not_before else None,
            "not_after": not_after.strftime(iso) if not_after else None,
            # Whole days left at collection; the last partial day reads 0, an expired certificate is negative.
            "days_until_expiry": (not_after - now).days if not_after else None,
            "sha256_fingerprint": hashlib.sha256(der).hexdigest() if der else None,
        },
    }


def _response_socket(response: requests.Response) -> Any:
    """The socket behind a streamed response.

    The connection holds it while it can be reused. When the server closes the connection after this
    response (HTTP/1.0, or Connection: close), http.client hands the socket to the response alone, so it is
    read from the response's file object instead.
    """
    sock = getattr(getattr(response.raw, "connection", None), "sock", None)
    if sock is None:
        file = getattr(getattr(response.raw, "_fp", None), "fp", None)
        sock = getattr(getattr(file, "raw", None), "_sock", None)
    return sock


def _response_tls(response: requests.Response, verify_ssl: bool) -> Optional[Dict[str, Any]]:
    """tls_details() of the connection behind a streamed response, read before the body releases it.

    An https response whose details cannot be read gets them as null, never a null `tls` (which means plain HTTP).
    """
    unknown = {"verified": verify_ssl, "protocol": None, "cipher": None, "certificate": None}
    try:
        details = tls_details(_response_socket(response), verify_ssl)
    except (OSError, ValueError, AttributeError) as exc:
        logging.getLogger("web_page").warning("Could not read the TLS details of %s: %s", response.url, exc)
        return unknown
    if details is None and urlparse(response.url).scheme.lower() == "https":
        logging.getLogger("web_page").warning("Could not find the TLS connection that served %s", response.url)
        return unknown
    return details


def fetch(
    url: str,
    verify_ssl: bool,
    record: Dict[str, Any],
    user_agent: str,
    accept: str = ACCEPT,
    public_only: bool = False,
    capture_tls: bool = False,
) -> Tuple[bytes, str]:
    """GET the page; fills `record` with what the response said, even when it fails.

    With `capture_tls`, `record["tls"]` gets tls_details() of the connection that served the final response.
    """
    session = PublicOnlySession() if public_only else requests.Session()
    session.max_redirects = MAX_REDIRECTS
    try:
        response = session.get(
            url,
            headers={"User-Agent": user_agent, "Accept": accept},
            timeout=REQUEST_TIMEOUT,
            verify=verify_ssl,
            stream=True,
        )
    except requests.exceptions.TooManyRedirects as exc:
        raise CollectionError(f"GET {url} redirected more than {MAX_REDIRECTS} times", "too_many_redirects") from exc
    except requests.exceptions.SSLError as exc:
        raise CollectionError(f"GET {url} failed TLS verification: {exc}", "tls_error") from exc
    except requests.exceptions.RequestException as exc:
        raise CollectionError(
            f"GET {url} failed at the network layer: {type(exc).__name__}: {exc}", "network_error"
        ) from exc

    with response:
        record["final_url"] = response.url
        record["redirects"] = [
            {"url": hop.url, "status": hop.status_code, "location": hop.headers.get("Location")}
            for hop in response.history
        ]
        record["http_status"] = response.status_code
        content_type = response.headers.get("Content-Type", "")
        record["content_type"] = content_type or None
        if capture_tls:
            record["tls"] = _response_tls(response, verify_ssl)

        if response.status_code != 200:
            try:
                start = next(response.iter_content(200), b"")
            except requests.exceptions.RequestException:
                start = b""
            raise CollectionError(
                f"GET {url} returned HTTP {response.status_code} (expected 200); "
                f"body starts: {start[:200].decode('utf-8', errors='replace')!r}",
                "http_error",
                HTTP_CODES.get(response.status_code, "target_unreachable"),
            )

        declared = response.headers.get("Content-Length", "")
        if declared.isdigit() and int(declared) > MAX_BODY_BYTES:
            raise CollectionError(
                f"GET {url} declared a {declared}-byte body, over the {MAX_BODY_BYTES}-byte limit", "body_too_large"
            )
        chunks, size = [], 0
        try:
            for chunk in response.iter_content(65536):
                size += len(chunk)
                if size > MAX_BODY_BYTES:
                    raise CollectionError(f"GET {url} body exceeds the {MAX_BODY_BYTES}-byte limit", "body_too_large")
                chunks.append(chunk)
        except requests.exceptions.RequestException as exc:
            raise CollectionError(
                f"GET {url} failed while reading the body: {type(exc).__name__}: {exc}", "network_error"
            ) from exc
    return b"".join(chunks), content_type


def fetch_recorded(
    url: str, verify_ssl: bool, user_agent: str, accept: str = ACCEPT
) -> Tuple[Dict[str, Any], Optional[bytes], str]:
    """fetch() for a linked URL: a failure is recorded in `error`, not raised.

    The URL comes from fetched content, not the operator, so unless LINKED_URLS_PUBLIC_ONLY is
    off it may only reach public addresses: no cloud metadata endpoint or internal host.
    """
    record: Dict[str, Any] = {
        "url": url, "final_url": None, "redirects": [], "http_status": 0, "content_type": None, "error": None,
    }
    try:
        check_url(url, "linked URL")
        body, content_type = fetch(url, verify_ssl, record, user_agent, accept, LINKED_URLS_PUBLIC_ONLY)
    except CollectionError as exc:
        record["error"] = {"type": exc.kind, "message": str(exc)}
        return record, None, record["content_type"] or ""
    return record, body, content_type


class PageContent(NamedTuple):
    text: str
    title: Optional[str]
    is_json: bool
    document: Any
    markup: Optional[str] = None  # the decoded HTML, for an HTML page


def read_content(body: bytes, content_type: str, url: str) -> PageContent:
    """Decode the body by media type. Unsupported types, bad JSON and empty text all fail."""
    media, charset = media_type(content_type)
    is_json = media == "application/json" or media.endswith("+json")
    title, document, markup = None, None, None
    if media in HTML_TYPES:
        markup = decode_body(body, charset, is_html=True)
        text, title = html_to_text(markup)
    elif is_json:
        # RFC 8259: JSON exchanged between systems is UTF-8.
        text = decode_body(body, charset or "utf-8", is_html=False)
        try:
            document = json.loads(text)
        except ValueError as exc:
            raise CollectionError(f"GET {url} served {media} that is not valid JSON: {exc}", "invalid_json") from exc
    elif media == "text/plain":
        text = decode_body(body, charset, is_html=False)
    else:
        raise CollectionError(
            f"GET {url} served content type {content_type or '(none)'!r}; "
            "only HTML, JSON and plain text are supported",
            "unsupported_content_type",
        )
    if not text.strip():
        raise CollectionError(
            f"GET {url} returned no text. A page that renders its text with JavaScript "
            "looks like this, and is out of scope for this fetcher",
            "empty_text",
        )
    return PageContent(text, title, is_json, document, markup)


def write_evidence(output_dir: Path, name: str, target_name: str, evidence: Dict[str, Any]) -> Path:
    path = output_dir / f"{name}_{sanitize_for_filename(target_name)}.json"
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(evidence, handle, indent=2, ensure_ascii=False)
    return path


def run(
    name: str,
    collect: Callable[[str, bool, Dict[str, Any]], Dict[str, Any]],
    failure_fields: Dict[str, Any],
    url_env: str = "WEB_PAGE_URL",
    resolve_url: Callable[[str], str] = lambda url: url,
) -> int:
    """Run one web fetcher for the target in the environment. Returns the exit code.

    The URL comes from `url_env`, is checked to be http(s), then passed through
    `resolve_url`. `collect(url, verify_ssl, record)` returns the evidence dict; `record` holds the
    request fields and is filled in by fetch() as the response arrives. On failure the
    file gets `record`, then the `failure_fields` it lacks, then the contract's failure ledger.
    """
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()
    logger = logging.getLogger(name)

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    output_dir.mkdir(parents=True, exist_ok=True)

    target_name = os.environ.get("WEB_TARGET_NAME", "").strip() or "page"
    record: Dict[str, Any] = {
        "collected_at": current_timestamp(),
        "target_name": target_name,
        "url": os.environ.get(url_env, "").strip(),
        "final_url": None,
        "redirects": [],
        "http_status": 0,
        "content_type": None,
    }

    try:
        target_name = record["target_name"] = get_env("WEB_TARGET_NAME")
        url = record["url"] = resolve_url(check_url(get_env(url_env), url_env))
        evidence = collect(url, env_bool("WEB_VERIFY_SSL", True), record)
        path = write_evidence(output_dir, name, target_name, evidence)
    except CollectionError as exc:
        reason, kind, code = str(exc), exc.kind, exc.code
    except Exception as exc:  # noqa: BLE001 - anything unexpected is still reportable
        reason = f"Unexpected error collecting {record['url']}: {type(exc).__name__}: {exc}"
        kind, code = "internal_error", "internal_error"
    else:
        logger.info("Evidence saved to %s", path)
        return 0

    failure = {
        **record,
        # A field the run already filled (e.g. the TLS details of a page that answered 500) keeps its value.
        **{key: value for key, value in failure_fields.items() if key not in record},
        "metadata": {
            "partial_failure": True,
            "api_failures": [{"operation": f"GET {record['url']}", "type": kind, "message": reason}],
        },
    }
    try:
        path = write_evidence(output_dir, name, target_name, failure)
        logger.info("Evidence saved to %s", path)
    except OSError as exc:
        logger.info("Could not write the failure evidence file: %s", exc)
    report_failure(reason, code)
    return 1
