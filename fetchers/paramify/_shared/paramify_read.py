"""Retried reads of the Paramify REST API, with a failure ledger entry for each read that fails."""

import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import quote

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "_lib"))
import ver_common as vc  # noqa: E402
from fetcher_status import error_text  # noqa: E402

DEFAULT_BASE_URL = "https://app.paramify.com/api/v0"
RETRY_ATTEMPTS = 3
RETRY_STATUSES = (429, 502, 503, 504)
MAX_RETRY_DELAY = 30.0
sleep = time.sleep

_HINTS = {401: "the Paramify API key was rejected", 403: "the API key cannot read this"}
_CODES = {401: "auth_failed", 403: "not_authorized", 429: "rate_limited"}


class ConfigError(Exception):
    pass


class ReadError(Exception):
    def __init__(self, operation: str, type_: str, message: str, status: Optional[int] = None) -> None:
        super().__init__(message)
        self.operation, self.type, self.message, self.status = operation, type_, message, status

    def as_failure(self) -> Dict[str, str]:
        return {"operation": self.operation, "type": self.type, "message": self.message}

    @property
    def code(self) -> str:
        if self.status is None and self.type != "InvalidResponse":
            return "target_unreachable"
        return _CODES.get(self.status or 0, "partial_failure")


class Client:
    def __init__(self) -> None:
        self.token = (os.environ.get("PARAMIFY_API_TOKEN") or os.environ.get("PARAMIFY_UPLOAD_API_TOKEN") or "").strip()
        if not self.token:
            raise ConfigError("Missing required env var: PARAMIFY_API_TOKEN (or PARAMIFY_UPLOAD_API_TOKEN)")
        self.base_url = (os.environ.get("PARAMIFY_API_BASE_URL") or DEFAULT_BASE_URL).rstrip("/")

    def get(self, path: str, params: Optional[Dict[str, Any]] = None, operation: str = "",
            accept: str = "application/json", stream: bool = False) -> requests.Response:
        """The 200 response. Any other answer raises ReadError with the status, after the retries."""
        operation = operation or f"GET {path}"
        for attempt in range(1, RETRY_ATTEMPTS + 1):
            try:
                response = requests.get(f"{self.base_url}{path}", params=params, timeout=vc.http_timeout(), stream=stream,
                                        headers={"Accept": accept, "Authorization": f"Bearer {self.token}"})
            except requests.RequestException as exc:
                raise ReadError(operation, type(exc).__name__, error_text(exc)) from exc
            status = response.status_code
            if status == 200:
                return response
            if status in RETRY_STATUSES and attempt < RETRY_ATTEMPTS:
                sleep(_retry_delay(response.headers.get("Retry-After"), attempt))
                continue
            text = "; ".join(p for p in (_HINTS.get(status, ""), _api_message(response)) if p)
            raise ReadError(operation, f"HTTP {status}", text or "no message", status)
        raise AssertionError("unreachable")

    def get_json(self, path: str, params: Optional[Dict[str, Any]] = None, operation: str = "") -> Dict[str, Any]:
        operation = operation or f"GET {path}"
        try:
            body = self.get(path, params, operation).json()
        except ValueError as exc:
            raise ReadError(operation, "InvalidResponse", "the response body is not JSON") from exc
        if not isinstance(body, dict):
            raise ReadError(operation, "InvalidResponse", "the response body is not an object")
        return body


def _retry_delay(header: Optional[str], attempt: int) -> float:
    try:
        delay = float(header) if header else 2.0 ** attempt
    except ValueError:
        delay = 2.0 ** attempt
    return min(max(delay, 0.0), MAX_RETRY_DELAY)


def _api_message(response: requests.Response) -> str:
    """error.message of the API's error body, else the start of the body."""
    try:
        error = response.json().get("error")
        message = error.get("message") if isinstance(error, dict) else None
    except (ValueError, AttributeError):
        message = None
    return str(message or response.text or "")[:200]


def path_segment(value: str) -> str:
    """The value as one segment of a request path, or "" for one that can't be."""
    text = value.strip()
    return "" if text in (".", "..") else quote(text, safe="")
