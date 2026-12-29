"""okta_least_privilege treats an assigned SUPER_ADMIN role as a super admin.

The allowlist used to be the only thing that set is_super_admin. These tests
stub the HTTP client, so they do not need a token or a network.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
CORE = REPO_ROOT / "fetchers" / "okta" / "_shared" / "okta_iam_core.py"


def _user(user_id: str, login: str) -> dict:
    return {
        "id": user_id,
        "status": "ACTIVE",
        "profile": {"login": login, "email": login, "firstName": login.split("@")[0], "lastName": ""},
    }


@pytest.fixture
def fetcher(monkeypatch):
    monkeypatch.setenv("OKTA_ORG_URL", "https://example.okta.com")
    monkeypatch.setenv("OKTA_API_TOKEN", "token")
    monkeypatch.delenv("OKTA_KNOWN_SUPER_ADMINS", raising=False)
    spec = importlib.util.spec_from_file_location("okta_iam_core_roles", CORE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    users = [
        _user("u-super", "ada@example.com"),
        _user("u-readonly", "reader@example.com"),
        _user("u-inactive-role", "old-admin@example.com"),
        _user("u-plain", "pat@example.com"),
    ]
    roles = {
        "/api/v1/users/u-super/roles": [{"type": "SUPER_ADMIN", "status": "ACTIVE", "label": "Super Administrator"}],
        "/api/v1/users/u-readonly/roles": [{"type": "READ_ONLY_ADMIN", "status": "ACTIVE"}],
        "/api/v1/users/u-inactive-role/roles": [{"type": "SUPER_ADMIN", "status": "INACTIVE"}],
        "/api/v1/users/u-plain/roles": [],
    }
    calls: list[str] = []

    class Response:
        def __init__(self, payload: Any, status: int = 200):
            self.status_code = status
            self._payload = payload
            self.content = b"" if payload is None else json.dumps(payload).encode()
            self.headers = {}
            self.text = ""
            self.reason = "OK" if status < 400 else "Error"

        def json(self):
            return self._payload

        def raise_for_status(self):
            if self.status_code >= 400:
                import requests
                raise requests.HTTPError(f"HTTP {self.status_code}")

    def respond(url: str):
        path = urlparse(url).path
        calls.append(path)
        if path == "/api/v1/users":
            return Response(users)
        if path in roles:
            return Response(roles[path])
        return Response([])

    monkeypatch.setattr(module.requests, "get", lambda url, **kw: respond(url))
    monkeypatch.setattr(module.requests, "request", lambda method, url, **kw: respond(url))
    evidence_fetcher = module.OktaIAMEvidenceFetcher(skip_compatibility_check=True)
    return evidence_fetcher, calls


def test_assigned_super_admin_role_is_counted(fetcher):
    evidence_fetcher, calls = fetcher
    evidence = evidence_fetcher.collect_least_privilege()
    summary = evidence["summary"]
    assert summary["super_admin_count"] == 1
    assert summary["super_admins"] == [{"email": "ada@example.com", "name": "ada"}]
    admin = next(a for a in evidence["data"]["admin_users"] if a["id"] == "u-super")
    assert admin["detection_method"] == "assigned_role"
    assert admin["is_super_admin"] is True
    assert "/api/v1/users/u-plain/roles" in calls
    assert evidence_fetcher.client.api_failures == []


def test_refused_role_lookup_is_a_recorded_failure(monkeypatch):
    monkeypatch.setenv("OKTA_ORG_URL", "https://example.okta.com")
    monkeypatch.setenv("OKTA_API_TOKEN", "token")
    monkeypatch.delenv("OKTA_KNOWN_SUPER_ADMINS", raising=False)
    spec = importlib.util.spec_from_file_location("okta_iam_core_roles_denied", CORE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    calls: list[str] = []

    class Response:
        status_code = 403
        content = b""
        headers = {}
        text = ""
        reason = "Forbidden"

        def json(self):
            return {"errorCode": "E0000006", "errorSummary": "You do not have permission"}

        def raise_for_status(self):
            import requests
            raise requests.HTTPError("HTTP 403")

    def respond(url: str):
        path = urlparse(url).path
        calls.append(path)
        if path == "/api/v1/users":
            return type("Ok", (), {
                "status_code": 200,
                "content": b"[]",
                "headers": {},
                "reason": "OK",
                "json": lambda self: [
                    _user("u-a", "a@example.com"),
                    _user("u-b", "b@example.com"),
                ],
                "raise_for_status": lambda self: None,
            })()
        return Response()

    monkeypatch.setattr(module.requests, "get", lambda url, **kw: respond(url))
    monkeypatch.setattr(module.requests, "request", lambda method, url, **kw: respond(url))
    evidence_fetcher = module.OktaIAMEvidenceFetcher(skip_compatibility_check=True)
    evidence = evidence_fetcher.collect_least_privilege()
    assert calls.count("/api/v1/users/u-a/roles") == 1
    assert any(f.get("endpoint") == "/users/u-a/roles" and f.get("status_code") == 403
               for f in evidence_fetcher.client.api_failures)
    assert evidence["summary"]["super_admin_count"] is None


def test_only_deprovisioned_admins_are_left_out(fetcher, monkeypatch):
    evidence_fetcher, _ = fetcher
    client = evidence_fetcher.client
    members = {
        "u-locked": {**_user("u-locked", "locked@example.com"), "status": "LOCKED_OUT"},
        "u-gone": {**_user("u-gone", "gone@example.com"), "status": "DEPROVISIONED"},
    }
    monkeypatch.setattr(client, "list_groups", lambda *a, **kw: [
        {"id": "g-admins", "type": "OKTA_GROUP", "profile": {"name": "Okta Administrators"}},
    ])
    monkeypatch.setattr(client, "list_group_members", lambda group_id, *a, **kw: list(members.values()))
    monkeypatch.setattr(client, "found_user", lambda user_id: members.get(user_id))

    evidence = evidence_fetcher.collect_least_privilege()
    statuses = {admin["id"]: admin["status"] for admin in evidence["data"]["admin_users"]}
    assert statuses == {"u-super": "ACTIVE", "u-locked": "LOCKED_OUT"}
    summary = evidence["summary"]
    assert summary["admin_users_count"] == 2
    assert summary["other_admin_count"] == 1
    assert summary["other_admins"] == [{"email": "locked@example.com", "name": "locked"}]
