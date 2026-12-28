"""A fake Datadog for the settings, keys, people and audit trail fetchers: made-up data, no network.

`Datadog(routes)` answers `(method, path)` from `routes` and records every call. A list pages by
page[number]; a function gets the call and returns the body; an int is an HTTP error status.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import requests

DATADOG = Path(__file__).resolve().parent.parent / "fetchers" / "datadog"
BASE_URL = "https://api.example.invalid"


def ago(days: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def rel(kind: str, *ids: str) -> Dict[str, Any]:
    return {"data": [{"type": kind, "id": i} for i in ids]}


def rel_one(kind: str, ident: Optional[str]) -> Dict[str, Any]:
    return {"data": {"type": kind, "id": ident} if ident else None}


class Response:
    def __init__(self, status: int, body: Any) -> None:
        self.status_code, self._body, self.headers = status, body, {}  # type: ignore[var-annotated]

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise requests.exceptions.HTTPError(f"{self.status_code} Error", response=self)  # type: ignore[arg-type]

    def json(self) -> Any:
        return self._body


class Datadog:
    def __init__(self, routes: Dict[Tuple[str, str], Any], total: Optional[int] = None) -> None:
        self.routes, self.total = routes, total
        self.calls: List[Dict[str, Any]] = []

    def __call__(self, method: str, url: str, headers: Any = None, params: Any = None, json: Any = None,
                 timeout: Any = None) -> Response:
        path = urlparse(url).path
        call = {"method": method, "path": path, "params": dict(params or {}), "body": json}
        self.calls.append(call)
        assert (method, path) in self.routes, f"the fake doesn't serve {method} {path}"
        answer = self.routes[(method, path)]
        if callable(answer):
            answer = answer(call)
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, int):
            return Response(answer, {"errors": ["made up"]})
        if isinstance(answer, list):
            size, page = int(call["params"]["page[size]"]), int(call["params"]["page[number]"])
            count = len(answer) if self.total is None else self.total
            answer = {"data": answer[page * size:(page + 1) * size], "meta": {"page": {"total_filtered_count": count}}}
        return Response(200, answer)


def load(short: str) -> Any:
    spec = importlib.util.spec_from_file_location(f"datadog_{short}_under_test", DATADOG / short / "fetcher.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run(monkeypatch: Any, tmp_path: Path, short: str, fake: Datadog, **env: str) -> Tuple[int, Dict[str, Any], Any]:
    """Run the fetcher's main() against `fake`; returns (exit code, evidence, status file or None)."""
    module = load(short)
    for name in ("DATADOG_READ_ORG_MANAGEMENT", "DATADOG_MAX_ADMIN_USERS", "DATADOG_CHANGES_DAYS",
                 "DATADOG_MAX_KEY_AGE_DAYS", "DATADOG_KEY_UNUSED_DAYS", "DATADOG_USER_INACTIVE_DAYS",
                 "DATADOG_APPROVED_PRIVILEGED_USERS", "DATADOG_PRIVILEGED_PERMISSIONS", "DATADOG_AUDIT_LOOKBACK_DAYS",
                 "DATADOG_AUDIT_EVENTS_LISTED", "DATADOG_AUDIT_EVENT_NAMES", "DATADOG_APPROVED_KEYS"):
        monkeypatch.delenv(name, raising=False)
    settings = {"DATADOG_API_KEY": "test-api-key", "DATADOG_APP_KEY": "test-app-key", "DATADOG_BASE_URL": BASE_URL,
                "EVIDENCE_DIR": str(tmp_path), "FETCHER_STATUS_FILE": str(tmp_path / "status.json"), **env}
    for name, value in settings.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(sys.modules["fetcher_run"], "dotenv_path", lambda: None)
    monkeypatch.setattr(requests, "request", fake)
    status = tmp_path / "status.json"
    status.unlink(missing_ok=True)
    code = module.main()
    evidence = json.loads((tmp_path / f"datadog_{short}.json").read_text())
    return code, evidence, json.loads(status.read_text()) if status.exists() else None
